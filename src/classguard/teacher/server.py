import argparse
import asyncio
import hashlib
import json
import logging
import secrets
import time
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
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
from classguard.core.protocol import PROTOCOL_FORMAT_VERSION, make_envelope
from classguard.teacher.beacon import (
    DEFAULT_BROADCAST_ADDRESS,
    BeaconBroadcaster,
)

logger = logging.getLogger(__name__)

HEARTBEAT_TIMEOUT_SECONDS = 15.0
HELLO_TIMEOUT_SECONDS = 10.0


def _is_nonce(value: object) -> bool:
    if not isinstance(value, str) or len(value) != 64:
        return False
    try:
        return len(bytes.fromhex(value)) == 32
    except ValueError:
        return False


def _is_handshake_envelope(
    envelope: dict,
    *,
    message_type: str,
    sender: str,
    recipient: str,
) -> bool:
    timestamp = envelope.get("ts")
    return (
        envelope.get("v") == PROTOCOL_FORMAT_VERSION
        and envelope.get("type") == message_type
        and isinstance(envelope.get("msg_id"), str)
        and bool(envelope["msg_id"])
        and isinstance(timestamp, int)
        and not isinstance(timestamp, bool)
        and isinstance(envelope.get("nonce"), str)
        and bool(envelope["nonce"])
        and envelope.get("from") == sender
        and envelope.get("to") == recipient
        and isinstance(envelope.get("auth"), dict)
        and isinstance(envelope.get("payload"), dict)
        and "conn_id" not in envelope
        and "seq" not in envelope
    )


def _is_session_envelope(
    envelope: dict,
    *,
    message_type: str,
    sender: str,
    recipient: str,
    conn_id: str,
    seq: int,
) -> bool:
    timestamp = envelope.get("ts")
    actual_seq = envelope.get("seq")
    return (
        envelope.get("v") == PROTOCOL_FORMAT_VERSION
        and envelope.get("type") == message_type
        and isinstance(envelope.get("msg_id"), str)
        and bool(envelope["msg_id"])
        and isinstance(timestamp, int)
        and not isinstance(timestamp, bool)
        and isinstance(envelope.get("nonce"), str)
        and bool(envelope["nonce"])
        and envelope.get("from") == sender
        and envelope.get("to") == recipient
        and isinstance(envelope.get("auth"), dict)
        and isinstance(envelope.get("payload"), dict)
        and envelope.get("conn_id") == conn_id
        and isinstance(actual_seq, int)
        and not isinstance(actual_seq, bool)
        and actual_seq == seq
    )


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
    ) -> None:
        self.teacher_id = teacher_id
        self.host = host
        self.port = ws_port
        self.heartbeat_timeout = heartbeat_timeout
        self.private_key = private_key
        self.agent_public_keys_dir = agent_public_keys_dir
        self.sessions: dict[str, ClientSession] = {}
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
                logger.warning("Відхилив WebSocket без коректного HELLO")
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
                    "Немає коректного публічного ключа для ПК %s: %s",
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
                logger.warning("Відхилив HELLO з недійсним підписом від %s", device_uuid)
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
                logger.warning("Відхилив HELLO_CONFIRM від ПК %s", device_uuid)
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
            previous = self.sessions.get(device_uuid)
            self.sessions[device_uuid] = session
            logger.info("ПК %s підключився", pc_id)
            if previous is not None and previous.connection is not connection:
                await previous.connection.close(
                    code=4001,
                    reason="Replaced by a newer connection",
                )

            while True:
                remaining = self.heartbeat_timeout - (
                    time.monotonic() - session.last_heartbeat
                )
                if remaining <= 0:
                    return
                try:
                    raw_heartbeat = await asyncio.wait_for(
                        connection.recv(),
                        timeout=remaining,
                    )
                except TimeoutError:
                    return

                heartbeat = self._decode_message(raw_heartbeat)
                heartbeat_payload = heartbeat.get("payload")
                if (
                    not _is_session_envelope(
                        heartbeat,
                        message_type="HEARTBEAT",
                        sender=device_uuid,
                        recipient=self.teacher_id,
                        conn_id=session.conn_id,
                        seq=session.recv_seq + 1,
                    )
                    or not verify_envelope(
                        heartbeat,
                        session.agent_public_key,
                        expected_key_id=key_id(session.agent_public_key),
                    )
                    or not isinstance(heartbeat_payload, dict)
                ):
                    logger.warning(
                        "ПК %s надіслав некоректний HEARTBEAT",
                        session.pc_id,
                    )
                    await connection.close(code=4002, reason="Invalid HEARTBEAT")
                    return

                session.recv_seq = heartbeat["seq"]
                session.last_heartbeat = time.monotonic()
                if not session.online:
                    session.online = True
                    logger.info("ПК %s онлайн", pc_id)
                session.send_seq += 1
                await connection.send(
                    self._heartbeat_ack(
                        device_uuid,
                        session.conn_id,
                        session.send_seq,
                    ),
                )
        except ConnectionClosed:
            pass
        except TimeoutError:
            await connection.close(code=4003, reason="Heartbeat timeout")
        except ValueError as exc:
            logger.warning("Некоректне повідомлення від агента: %s", exc)
            await connection.close(code=4002, reason="Invalid message")
        finally:
            if session is not None and self.sessions.get(
                session.device_uuid,
            ) is session:
                del self.sessions[session.device_uuid]
                logger.info("ПК %s офлайн", session.pc_id)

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
        logger.info("Зупинив сервер учителя")


if __name__ == "__main__":
    main()
