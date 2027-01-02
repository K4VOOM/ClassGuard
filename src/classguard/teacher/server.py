import argparse
import asyncio
import hashlib
import json
import logging
import queue
import secrets
import time
from collections.abc import Coroutine, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal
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
from classguard.lesson import LessonState
from classguard.teacher.beacon import (
    DEFAULT_BROADCAST_ADDRESS,
    BeaconBroadcaster,
)

logger = logging.getLogger(__name__)

HEARTBEAT_TIMEOUT_SECONDS = 15.0
HELLO_TIMEOUT_SECONDS = 10.0
COMMAND_RESPONSE_TIMEOUT_SECONDS = 5.0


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
    hello_ack_session_id: str | None = None
    lesson_start_session_id: str | None = None


@dataclass(frozen=True)
class CommandResult:
    device_uuid: str
    msg_id: str | None
    command_type: str
    status: Literal["acknowledged", "error", "no_response", "offline"]
    code: str | None = None
    detail: str | None = None


@dataclass
class PendingCommand:
    device_uuid: str
    command_type: str
    timeout_task: asyncio.Task[None] | None = None


@dataclass(frozen=True)
class DeviceState:
    device_uuid: str
    pc_id: str | None
    online: bool
    status_since: float | None


@dataclass(frozen=True)
class ServerEvent:
    kind: Literal[
        "snapshot",
        "device",
        "started",
        "start_failed",
        "stopped",
        "lesson_started",
        "lesson_ended",
        "lesson_error",
        "command_result",
    ]
    devices: tuple[DeviceState, ...] = ()
    device: DeviceState | None = None
    reason: str | None = None
    session_id: str | None = None
    command_result: CommandResult | None = None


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
        self.lesson = LessonState()
        self.lesson_devices: frozenset[str] = frozenset()
        self.pending_commands: dict[str, PendingCommand] = {}
        self._command_tasks: set[asyncio.Task[None]] = set()
        self._lesson_expiry_task: asyncio.Task[None] | None = None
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
            await self._stop_command_tasks()

    def start_lesson(
        self,
        device_uuids: Sequence[str],
        max_duration_sec: int,
    ) -> str:
        if self.lesson.is_active:
            raise ValueError("A lesson is already active")
        targets = frozenset(device_uuids)
        if not targets or any(
                not isinstance(device_uuid, str) or not device_uuid
                        for device_uuid in targets
        ):
            raise ValueError("Select at least one valid device")
        self._cancel_lesson_expiry()
        session_id = str(uuid4())
        self.lesson.start(session_id, max_duration_sec)
        self.lesson_devices = targets
        self._lesson_expiry_task = asyncio.create_task(
            self._expire_lesson(session_id, max_duration_sec),
            name=f"teacher-lesson-expiry-{session_id}",
        )
        self.events.put_nowait(
            ServerEvent(kind="lesson_started", session_id=session_id),
        )
        for device_uuid in targets:
            session = self.sessions.get(device_uuid)
            if session is None:
                self._publish_command_result(
                    CommandResult(
                        device_uuid=device_uuid,
                        msg_id=None,
                        command_type="SESSION_START",
                        status="offline",
                        detail="Device is offline",
                    ),
                )
            elif session.online:
                self._schedule_command(
                    self._send_lesson_start(session, session_id),
                )
        return session_id

    def end_lesson(self, session_id: str, reason: str = "teacher_ended") -> bool:
        active_session_id = self.lesson.active_session_id
        if active_session_id != session_id:
            if active_session_id is None:
                return False
            raise ValueError("session_id does not match the active lesson")
        targets = self.lesson_devices
        self.lesson.end(session_id)
        self._cancel_lesson_expiry()
        self.lesson_devices = frozenset()
        self.events.put_nowait(
            ServerEvent(kind="lesson_ended", session_id=session_id),
        )
        for device_uuid in targets:
            session = self.sessions.get(device_uuid)
            if session is not None and session.online:
                self._schedule_command(
                    self._send_session_command(
                        session,
                        "SESSION_END",
                        {"session_id": session_id, "reason": reason},
                    ),
                )
        return True

    async def _expire_lesson(self, session_id: str, duration: int) -> None:
        await asyncio.sleep(duration)
        end_result = self.lesson.end(session_id)
        if end_result in ("ended", "no_active_lesson"):
            self.lesson_devices = frozenset()
            self._lesson_expiry_task = None
            self.events.put_nowait(
                ServerEvent(kind="lesson_ended", session_id=session_id),
            )

    def _cancel_lesson_expiry(self) -> None:
        task = self._lesson_expiry_task
        self._lesson_expiry_task = None
        if task is not None and not task.done():
            task.cancel()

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
            lesson_id = self.lesson.active_session_id
            in_session = (
                lesson_id is not None and device_uuid in self.lesson_devices
            )
            if lesson_id is None:
                self.lesson_devices = frozenset()
            hello_ack = self._signed_message(
                "HELLO_ACK",
                device_uuid,
                {
                    "client_nonce": client_nonce,
                    "server_nonce": server_nonce,
                    "in_session": in_session,
                    "session_id": lesson_id if in_session else None,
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
                hello_ack_session_id=lesson_id if in_session else None,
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
            message = self._validate_session_message(session, message)
            session.recv_seq = message["seq"]
            message_type = message["type"]
            if message_type in ("CMD_ACK", "CMD_ERR"):
                self._process_command_response(session, message)
                continue
            if message_type != "HEARTBEAT":
                raise ValueError(
                    f"Unsupported session message type: {message_type!r}",
                )
            first_heartbeat = not session.online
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

            await self._send_session_message(
                session,
                "HEARTBEAT_ACK",
                {
                    "server_ts": int(time.time()),
                    "policy_ver": "dev",
                },
            )
            if first_heartbeat:
                active_lesson_id = self.lesson.active_session_id
                if (
                        session.hello_ack_session_id is not None
                        and (
                        active_lesson_id != session.hello_ack_session_id
                        or session.device_uuid not in self.lesson_devices
                )
                ):
                    await self._send_session_command(
                        session,
                        "SESSION_END",
                        {
                            "session_id": session.hello_ack_session_id,
                            "reason": "teacher_state_changed_during_handshake",
                        },
                    )
                if (
                        active_lesson_id is not None
                        and session.device_uuid in self.lesson_devices
                ):
                    await self._send_lesson_start(session, active_lesson_id)

    async def _send_lesson_start(
        self,
        session: ClientSession,
        session_id: str,
    ) -> None:
        if (
                self.lesson.active_session_id != session_id
                or session.device_uuid not in self.lesson_devices
                or session.lesson_start_session_id == session_id
        ):
            return
        remaining = self.lesson.remaining_seconds
        if remaining is None or remaining < 1:
            return
        session.lesson_start_session_id = session_id
        await self._send_session_command(
            session,
            "SESSION_START",
            {
                "session_id": session_id,
                "max_duration_sec": remaining,
            },
        )

    async def _send_session_command(
        self,
        session: ClientSession,
        message_type: str,
        payload: dict[str, object],
    ) -> str:
        msg_id = str(uuid4())
        pending = PendingCommand(session.device_uuid, message_type)
        self.pending_commands[msg_id] = pending
        pending.timeout_task = asyncio.create_task(
            self._expire_pending_command(msg_id),
            name=f"teacher-command-timeout-{msg_id}",
        )
        self._command_tasks.add(pending.timeout_task)
        pending.timeout_task.add_done_callback(self._command_task_done)
        try:
            await self._send_session_message(
                session,
                message_type,
                payload,
                msg_id=msg_id,
            )
        except (ConnectionClosed, OSError) as exc:
            self._finish_pending_command(
                msg_id,
                CommandResult(
                    device_uuid=session.device_uuid,
                    msg_id=msg_id,
                    command_type=message_type,
                    status="error",
                    code="send_failed",
                    detail=str(exc) or type(exc).__name__,
                ),
            )
        return msg_id

    async def _send_session_message(
        self,
        session: ClientSession,
        message_type: str,
        payload: dict[str, object],
        *,
        msg_id: str | None = None,
    ) -> None:
        async with session.send_lock:
            session.send_seq += 1
            raw_message = self._signed_message(
                message_type,
                session.device_uuid,
                payload,
                conn_id=session.conn_id,
                seq=session.send_seq,
                msg_id=msg_id,
            )
            await session.connection.send(raw_message)

    def _process_command_response(
        self,
        session: ClientSession,
        message: dict,
    ) -> None:
        payload = message["payload"]
        ref_msg_id = payload.get("ref_msg_id")
        if not isinstance(ref_msg_id, str):
            logger.warning(
                "Device %s sent a command response without ref_msg_id",
                session.pc_id,
            )
            return
        pending = self.pending_commands.get(ref_msg_id)
        if pending is None:
            logger.debug(
                "Ignoring late or duplicate response %s from %s",
                ref_msg_id,
                session.pc_id,
            )
            return
        if pending.device_uuid != session.device_uuid:
            logger.warning(
                "Ignoring response %s from the wrong device %s",
                ref_msg_id,
                session.pc_id,
            )
            return
        status = (
            "acknowledged"
            if message["type"] == "CMD_ACK"
            else "error"
        )
        result = CommandResult(
            device_uuid=session.device_uuid,
            msg_id=ref_msg_id,
            command_type=pending.command_type,
            status=status,
            code=payload.get("code") if isinstance(payload.get("code"), str) else None,
            detail=(
                payload.get("detail")
                if isinstance(payload.get("detail"), str)
                else None
            ),
        )
        self._finish_pending_command(ref_msg_id, result)

    async def _expire_pending_command(self, msg_id: str) -> None:
        await asyncio.sleep(COMMAND_RESPONSE_TIMEOUT_SECONDS)
        pending = self.pending_commands.get(msg_id)
        if pending is not None:
            self._finish_pending_command(
                msg_id,
                CommandResult(
                    device_uuid=pending.device_uuid,
                    msg_id=msg_id,
                    command_type=pending.command_type,
                    status="no_response",
                    detail="No response before timeout",
                ),
            )

    def _finish_pending_command(
        self,
        msg_id: str,
        result: CommandResult,
    ) -> None:
        pending = self.pending_commands.pop(msg_id, None)
        if pending is None:
            return
        timeout_task = pending.timeout_task
        if (
                timeout_task is not None
                and timeout_task is not asyncio.current_task()
                and not timeout_task.done()
        ):
            timeout_task.cancel()
        self._publish_command_result(result)

    def _publish_command_result(self, result: CommandResult) -> None:
        self.events.put_nowait(
            ServerEvent(kind="command_result", command_result=result),
        )

    def _schedule_command(
        self,
        coroutine: Coroutine[Any, Any, Any],
    ) -> None:
        task = asyncio.create_task(coroutine)
        self._command_tasks.add(task)
        task.add_done_callback(self._command_task_done)

    def _command_task_done(self, task: asyncio.Task[None]) -> None:
        self._command_tasks.discard(task)
        if task.cancelled():
            return
        error = task.exception()
        if error is not None:
            logger.error(
                "Teacher command task failed",
                exc_info=(type(error), error, error.__traceback__),
            )

    async def _stop_command_tasks(self) -> None:
        expiry_task = self._lesson_expiry_task
        self._cancel_lesson_expiry()
        tasks = tuple(self._command_tasks) + (
            (expiry_task,) if expiry_task is not None else ()
        )
        for task in tasks:
            if not task.done():
                task.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)
        self._command_tasks.clear()
        self.pending_commands.clear()

    def _validate_session_message(
        self,
        session: ClientSession,
        message: dict,
    ) -> dict:
        message_type = message.get("type")
        if (
                not isinstance(message_type, str)
                or not _is_session_envelope(
            message,
            message_type=message_type,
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
        ):
            raise ValueError("Received an invalid session message")
        return message

    def _signed_message(
        self,
        message_type: str,
        device_uuid: str,
        payload: dict[str, object],
        *,
        conn_id: str | None = None,
        seq: int | None = None,
        msg_id: str | None = None,
    ) -> str:
        envelope = make_envelope(
            message_type=message_type,
            msg_id=msg_id or str(uuid4()),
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
