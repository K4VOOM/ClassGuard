import argparse
import asyncio
import hashlib
import json
import logging
import queue
import secrets
import time
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal
from uuid import UUID, uuid4

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from websockets.asyncio.server import ServerConnection, serve
from websockets.exceptions import ConnectionClosed

from classguard.core.crypto import (
    key_id,
    load_private_key,
    load_public_key,
    sign_envelope,
    verify_envelope,
)
from classguard.core.protocol import (
    _is_handshake_envelope,
    _is_nonce,
    _is_session_envelope,
    make_envelope,
)
from classguard.teacher.beacon import (
    DEFAULT_BROADCAST_ADDRESS,
    BeaconBroadcaster,
)

logger = logging.getLogger(__name__)

HEARTBEAT_TIMEOUT_SECONDS = 15.0
HELLO_TIMEOUT_SECONDS = 10.0


@dataclass
class ClientSession:
    connection: ServerConnection
    device_uuid: str
    pc_id: str
    agent_public_key: Ed25519PublicKey
    conn_id: str
    last_heartbeat: float
    recv_seq: int = 0
    send_seq: int = 0
    online: bool = False
    send_lock: asyncio.Lock = field(default_factory=asyncio.Lock)


@dataclass(frozen=True)
class DeviceState:
    device_uuid: str
    pc_id: str | None
    online: bool
    status_since: float | None


@dataclass(frozen=True)
class ServerEvent:
    kind: Literal["snapshot", "device", "started", "start_failed", "stopped"]
    devices: tuple[DeviceState, ...] = ()
    device: DeviceState | None = None
    reason: str | None = None


class TeacherServer:
    def __init__(
        self,
        teacher_id: str,
        ws_port: int = 8765,
        *,
        host: str = "0.0.0.0",
        heartbeat_timeout: float = HEARTBEAT_TIMEOUT_SECONDS,
        private_key: Ed25519PrivateKey,
        agent_public_keys_dir: Path,
        events: queue.Queue[ServerEvent] | None = None,
    ) -> None:
        self.teacher_id = teacher_id
        self.host = host
        self.port = ws_port
        self.heartbeat_timeout = heartbeat_timeout
        self.private_key = private_key
        self.agent_public_keys_dir = agent_public_keys_dir
        self.sessions: dict[str, ClientSession] = {}
        self.devices = self._load_known_devices()
        self.events = events if events is not None else queue.Queue()
        self.started = asyncio.Event()

    async def run(self) -> None:
        server = await serve(
            self._handle_connection,
            self.host,
            self.port,
        )
        try:
            if server.sockets:
                self.port = server.sockets[0].getsockname()[1]
            self.started.set()
            await asyncio.Future()
        finally:
            server.close()
            await server.wait_closed()

    def _load_known_devices(self) -> dict[str, DeviceState]:
        devices: dict[str, DeviceState] = {}
        for key_path in sorted(self.agent_public_keys_dir.glob("*.pub")):
            device_uuid = key_path.stem
            try:
                if str(UUID(device_uuid)) != device_uuid:
                    raise ValueError("filename isn't a canonical UUID")
                load_public_key(key_path.read_bytes())
            except (OSError, ValueError) as exc:
                logger.warning(
                    "Skipping invalid agent public key %s: %s",
                    key_path,
                    exc,
                )
                continue
            devices[device_uuid] = DeviceState(
                device_uuid=device_uuid,
                pc_id=None,
                online=False,
                status_since=None,
            )
        return devices

    def request_snapshot(self) -> None:
        self.events.put_nowait(
            ServerEvent(
                kind="snapshot",
                devices=tuple(
                    self.devices[device_uuid]
                        for device_uuid in sorted(self.devices)
                ),
            ),
        )

    def _publish_device(self, device: DeviceState) -> None:
        self.devices[device.device_uuid] = device
        self.events.put_nowait(ServerEvent(kind="device", device=device))

    async def _handle_connection(self, connection: ServerConnection) -> None:
        session: ClientSession | None = None
        try:
            try:
                raw_hello = await asyncio.wait_for(
                    connection.recv(),
                    timeout=HELLO_TIMEOUT_SECONDS,
                )
            except TimeoutError:
                await connection.close(code=4000, reason="HELLO required")
                return

            hello = self._decode_message(raw_hello)
            payload = hello.get("payload")
            if (
                not isinstance(payload, dict)
                or not isinstance(payload.get("device_uuid"), str)
                or not payload["device_uuid"]
                or not _is_handshake_envelope(
                    hello,
                    message_type="HELLO",
                    sender=payload["device_uuid"],
                    recipient=self.teacher_id,
                )
            ):
                logger.warning("Rejected WebSocket without valid HELLO")
                await connection.close(code=4000, reason="Invalid HELLO")
                return

            device_uuid = payload["device_uuid"]
            try:
                canonical_uuid = str(UUID(device_uuid))
            except ValueError:
                await connection.close(code=4000, reason="Invalid device UUID")
                return
            if canonical_uuid != device_uuid:
                await connection.close(code=4000, reason="Invalid device UUID")
                return

            pc_id = payload.get("pc_id")
            client_nonce = payload.get("client_nonce")
            if (
                not isinstance(pc_id, str)
                or not pc_id
                or payload.get("channel") != "main"
                or not _is_nonce(client_nonce)
            ):
                await connection.close(code=4000, reason="Invalid HELLO payload")
                return

            agent_key_path = self.agent_public_keys_dir / f"{device_uuid}.pub"
            try:
                agent_public_key = load_public_key(agent_key_path.read_bytes())
            except (OSError, ValueError) as exc:
                logger.warning(
                    "No valid public key for device %s: %s",
                    device_uuid,
                    exc,
                )
                await connection.close(code=4001, reason="Unknown device key")
                return

            if not verify_envelope(
                hello,
                agent_public_key,
                expected_key_id=key_id(agent_public_key),
            ):
                logger.warning(
                    "Rejected HELLO with invalid signature from %s",
                    device_uuid,
                )
                await connection.close(code=4001, reason="Invalid HELLO signature")
                return

            server_nonce = secrets.token_hex(32)
            hello_ack = self._signed_message(
                "HELLO_ACK",
                device_uuid,
                {
                    "client_nonce": client_nonce,
                    "server_nonce": server_nonce,
                    "in_session": False,
                    "session_id": None,
                    "policy_ver": "dev",
                },
            )
            await asyncio.wait_for(
                connection.send(hello_ack),
                timeout=HELLO_TIMEOUT_SECONDS,
            )

            try:
                raw_confirm = await asyncio.wait_for(
                    connection.recv(),
                    timeout=HELLO_TIMEOUT_SECONDS,
                )
            except TimeoutError:
                await connection.close(code=4000, reason="HELLO_CONFIRM required")
                return
            confirm = self._decode_message(raw_confirm)
            confirm_payload = confirm.get("payload")
            if (
                not _is_handshake_envelope(
                    confirm,
                    message_type="HELLO_CONFIRM",
                    sender=device_uuid,
                    recipient=self.teacher_id,
                )
                or not verify_envelope(
                    confirm,
                    agent_public_key,
                    expected_key_id=key_id(agent_public_key),
                )
                or not isinstance(confirm_payload, dict)
                or confirm_payload.get("client_nonce") != client_nonce
                or confirm_payload.get("server_nonce") != server_nonce
            ):
                logger.warning("Rejected HELLO_CONFIRM from device %s", device_uuid)
                await connection.close(code=4001, reason="Invalid HELLO_CONFIRM")
                return

            conn_id = hashlib.sha256(
                f"{client_nonce}:{server_nonce}".encode("utf-8"),
            ).hexdigest()
            session = ClientSession(
                connection=connection,
                device_uuid=device_uuid,
                pc_id=pc_id,
                agent_public_key=agent_public_key,
                conn_id=conn_id,
                last_heartbeat=time.monotonic(),
            )
            previous_device = self.devices.get(device_uuid)
            device = DeviceState(
                device_uuid=device_uuid,
                pc_id=pc_id,
                online=previous_device.online if previous_device else False,
                status_since=(
                    previous_device.status_since
                    if previous_device
                    else None
                ),
            )
            if device != previous_device:
                self._publish_device(device)
            previous = self.sessions.get(device_uuid)
            self.sessions[device_uuid] = session
            logger.info("Device %s connected", pc_id)
            if previous is not None and previous.connection is not connection:
                await previous.connection.close(
                    code=4001,
                    reason="Replaced by a newer connection",
                )

            await self._read_session_messages(session)
        except ConnectionClosed:
            pass
        except TimeoutError:
            await connection.close(code=4003, reason="Heartbeat timeout")
        except ValueError as exc:
            logger.warning("Invalid message from agent: %s", exc)
            await connection.close(code=4002, reason="Invalid message")
        finally:
            if session is not None and self.sessions.get(
                    session.device_uuid,
            ) is session:
                del self.sessions[session.device_uuid]
                logger.info("Device %s is offline", session.pc_id)
                device = self.devices[session.device_uuid]
                if device.online:
                    self._publish_device(
                        DeviceState(
                            device_uuid=session.device_uuid,
                            pc_id=session.pc_id,
                            online=False,
                            status_since=time.time(),
                        ),
                    )

    async def _read_session_messages(self, session: ClientSession) -> None:
        while True:
            remaining = self.heartbeat_timeout - (
                    time.monotonic() - session.last_heartbeat
            )
            if remaining <= 0:
                return
            try:
                raw_message = await asyncio.wait_for(
                    session.connection.recv(),
                    timeout=remaining,
                )
            except TimeoutError:
                return

            message = self._decode_message(raw_message)
            if message.get("type") != "HEARTBEAT":
                logger.warning(
                    "Device %s sent unsupported message type %r",
                    session.pc_id,
                    message.get("type"),
                )
                await session.connection.close(
                    code=4002,
                    reason="Unsupported message type",
                )
                return
            payload = message.get("payload")
            if (
                    not _is_session_envelope(
                        message,
                        message_type="HEARTBEAT",
                        sender=session.device_uuid,
                        recipient=self.teacher_id,
                        conn_id=session.conn_id,
                        seq=session.recv_seq + 1,
                    )
                    or not verify_envelope(
                message,
                session.agent_public_key,
                expected_key_id=key_id(session.agent_public_key),
            )
                    or not isinstance(payload, dict)
            ):
                logger.warning(
                    "Device %s sent invalid HEARTBEAT",
                    session.pc_id,
                )
                await session.connection.close(
                    code=4002,
                    reason="Invalid HEARTBEAT",
                )
                return

            session.recv_seq = message["seq"]
            session.last_heartbeat = time.monotonic()
            if not session.online:
                session.online = True
                logger.info("Device %s is online", session.pc_id)
                current_device = self.devices[session.device_uuid]
                if not current_device.online:
                    self._publish_device(
                        DeviceState(
                            device_uuid=session.device_uuid,
                            pc_id=session.pc_id,
                            online=True,
                            status_since=time.time(),
                        ),
                    )

            async with session.send_lock:
                session.send_seq += 1
                ack = self._heartbeat_ack(
                    session.device_uuid,
                    session.conn_id,
                    session.send_seq,
                )
                await session.connection.send(ack)

    def _signed_message(
        self,
        message_type: str,
        device_uuid: str,
        payload: dict[str, object],
        *,
        conn_id: str | None = None,
        seq: int | None = None,
    ) -> str:
        envelope = make_envelope(
            message_type=message_type,
            msg_id=str(uuid4()),
            nonce=secrets.token_hex(16),
            sender=self.teacher_id,
            recipient=device_uuid,
            payload=payload,
            conn_id=conn_id,
            seq=seq,
        )
        return json.dumps(
            sign_envelope(envelope, self.private_key),
            separators=(",", ":"),
        )

    def _heartbeat_ack(self, device_uuid: str, conn_id: str, seq: int) -> str:
        return self._signed_message(
            "HEARTBEAT_ACK",
            device_uuid,
            {
                "server_ts": int(time.time()),
                "policy_ver": "dev",
            },
            conn_id=conn_id,
            seq=seq,
        )

    @staticmethod
    def _decode_message(raw: str | bytes) -> dict:
        if not isinstance(raw, str):
            raise ValueError("Expected a JSON text message")
        try:
            message = json.loads(raw)
        except (json.JSONDecodeError, RecursionError) as exc:
            raise ValueError("Received invalid JSON") from exc
        if not isinstance(message, dict):
            raise ValueError("Expected a JSON object")
        return message


async def _run_teacher(
    *,
    teacher_id: str,
    ws_port: int,
    broadcast_address: str,
    private_key: Ed25519PrivateKey,
    agent_public_keys_dir: Path,
) -> None:
    server = TeacherServer(
        teacher_id,
        ws_port,
        private_key=private_key,
        agent_public_keys_dir=agent_public_keys_dir,
    )
    broadcaster = BeaconBroadcaster(
        teacher_id,
        ws_port,
        broadcast_address=broadcast_address,
    )
    async with asyncio.TaskGroup() as tasks:
        tasks.create_task(server.run(), name="teacher-websocket-server")
        tasks.create_task(broadcaster.run(), name="teacher-discovery-beacon")


def main(argv: Sequence[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="Run the ClassGuard teacher server")
    parser.add_argument("--teacher-id", required=True)
    parser.add_argument("--ws-port", type=int, default=8765)
    parser.add_argument("--private-key", required=True, type=Path)
    parser.add_argument("--agent-public-keys-dir", required=True, type=Path)
    parser.add_argument(
        "--broadcast-address",
        default=DEFAULT_BROADCAST_ADDRESS,
    )
    args = parser.parse_args(argv)

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    try:
        private_key = load_private_key(args.private_key)
    except (OSError, ValueError) as exc:
        parser.error(f"Could not load teacher private key: {exc}")

    if not args.agent_public_keys_dir.is_dir():
        parser.error(
            f"Agent public-key directory does not exist: {args.agent_public_keys_dir}",
        )

    try:
        asyncio.run(
            _run_teacher(
                teacher_id=args.teacher_id,
                ws_port=args.ws_port,
                broadcast_address=args.broadcast_address,
                private_key=private_key,
                agent_public_keys_dir=args.agent_public_keys_dir,
            ),
        )
    except KeyboardInterrupt:
        logger.info("Stopped teacher server")


if __name__ == "__main__":
    main()
