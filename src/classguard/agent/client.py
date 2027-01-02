import argparse
import asyncio
import hashlib
import json
import logging
import os
import secrets
import socket
import sys
import time
from collections.abc import Coroutine, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from websockets.asyncio.client import ClientConnection, connect
from websockets.exceptions import WebSocketException

from classguard.agent.candidates import CandidateRound, CandidateStore
from classguard.agent.listener import DiscoveredTeacher, TeacherListener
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

logger = logging.getLogger(__name__)

HEARTBEAT_INTERVAL_SECONDS = 5.0
HEARTBEAT_ACK_TIMEOUT_SECONDS = 15.0
INITIAL_HEARTBEAT_ACK_TIMEOUT_SECONDS = 5.0
CONNECT_TIMEOUT_SECONDS = 5.0
HANDSHAKE_TIMEOUT_SECONDS = 10.0
PREFERRED_ATTEMPT_TIMEOUT_SECONDS = 3.0
CANDIDATE_RACE_TIMEOUT_SECONDS = 4.0
WEBSOCKET_CLEANUP_TIMEOUT_SECONDS = 0.25
RETRY_DELAYS_SECONDS = (2.0, 4.0, 8.0, 12.0, 16.0)
ONGOING_RETRY_DELAY_SECONDS = 12.0


@dataclass
class AuthenticatedConnection:
    websocket: ClientConnection
    conn_id: str
    send_seq: int = 0
    recv_seq: int = 0
    heartbeat_acknowledged: bool = False
    send_lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    last_heartbeat_ack_at: float | None = None
    reader_task: asyncio.Task[None] | None = None
    heartbeat_task: asyncio.Task[None] | None = None


@dataclass
class PendingHandshake:
    websocket: ClientConnection
    teacher: DiscoveredTeacher
    client_nonce: str
    server_nonce: str
    teacher_in_session: bool = False
    teacher_session_id: str | None = None


def default_device_uuid_path() -> Path:
    if os.name == "nt":
        data_dir = Path(
            os.environ.get(
                "LOCALAPPDATA",
                Path.home() / "AppData" / "Local",
            ),
        )
        return data_dir / "ClassGuard" / "device_uuid"
    if sys.platform == "darwin":
        return (
                Path.home()
                / "Library"
                / "Application Support"
                / "ClassGuard"
                / "device_uuid"
        )

    state_dir = os.environ.get("XDG_STATE_HOME")
    base_dir = Path(state_dir) if state_dir else Path.home() / ".local" / "state"
    return base_dir / "classguard" / "device_uuid"


def load_or_create_device_uuid(path: Path | None = None) -> str:
    uuid_path = path or default_device_uuid_path()
    uuid_path.parent.mkdir(parents=True, exist_ok=True)

    try:
        with uuid_path.open("x", encoding="utf-8") as file:
            device_uuid = str(uuid4())
            file.write(f"{device_uuid}\n")
            return device_uuid
    except FileExistsError:
        try:
            return str(UUID(uuid_path.read_text(encoding="utf-8").strip()))
        except ValueError as exc:
            raise ValueError(f"Invalid device UUID in {uuid_path}") from exc


class AgentClient:
    def __init__(
        self,
        beacons: asyncio.Queue[DiscoveredTeacher],
        *,
        private_key: Ed25519PrivateKey,
        teacher_public_key: Ed25519PublicKey,
        device_uuid: str | None = None,
        pc_id: str | None = None,
        teacher_id: str | None = None,
    ) -> None:
        self.beacons = beacons
        self.private_key = private_key
        self.teacher_public_key = teacher_public_key
        self.device_uuid = device_uuid if device_uuid is not None else str(uuid4())
        self.pc_id = pc_id or socket.gethostname()
        self.teacher_id = teacher_id
        self.lesson = LessonState()
        self.candidates = CandidateStore()
        self._candidate_available = asyncio.Event()
        self._retry_index = 0
        self._cleanup_tasks: set[asyncio.Task[None]] = set()

    async def run(self) -> None:
        address_watcher = asyncio.create_task(self._watch_addresses())
        try:
            while True:
                candidate_round = await self._next_round()
                connection_result = await self._attempt_round(candidate_round)
                if connection_result is None:
                    delay = self._retry_delay(self._retry_index)
                    self._retry_index += 1
                    await asyncio.sleep(delay)
                    continue

                session, teacher = connection_result
                logger.info(
                    "Connected to teacher %s at %s:%d",
                    teacher.teacher_id,
                    teacher.ip,
                    teacher.ws_port,
                )
                connection_lost = False
                try:
                    await self._heartbeat_session(
                        session,
                        teacher,
                    )
                except (
                        OSError,
                        TimeoutError,
                        ValueError,
                        WebSocketException,
                ) as exc:
                    logger.warning(
                        "Connection to teacher %s lost: %s",
                        teacher.teacher_id,
                        exc,
                    )
                    connection_lost = True
                finally:
                    await self._close_websocket(session.websocket)
                if connection_lost:
                    delay = self._retry_delay(self._retry_index)
                    self._retry_index += 1
                    await asyncio.sleep(delay)
        finally:
            address_watcher.cancel()
            await asyncio.gather(address_watcher, return_exceptions=True)
            await self._stop_cleanup_tasks()

    async def _watch_addresses(self) -> None:
        while True:
            teacher = await self.beacons.get()
            if self.teacher_id is not None and teacher.teacher_id != self.teacher_id:
                logger.debug(
                    "Ignoring beacon from teacher %s; pinned teacher is %s",
                    teacher.teacher_id,
                    self.teacher_id,
                )
                continue

            if self.candidates.add_beacon(teacher, teacher.last_seen):
                self._candidate_available.set()

    async def _next_round(self) -> CandidateRound:
        while True:
            self._candidate_available.clear()
            candidate_round = self.candidates.begin_round(time.monotonic())
            if (
                    candidate_round.preferred is not None
                    or candidate_round.candidates
            ):
                return candidate_round
            await self._candidate_available.wait()

    async def _attempt_round(
        self,
        candidate_round: CandidateRound,
    ) -> tuple[AuthenticatedConnection, DiscoveredTeacher] | None:
        if candidate_round.preferred is not None:
            result = await self._attempt_candidates(
                (candidate_round.preferred,),
                timeout=PREFERRED_ATTEMPT_TIMEOUT_SECONDS,
                total_timeout=PREFERRED_ATTEMPT_TIMEOUT_SECONDS,
            )
            if result is not None:
                return result

        if candidate_round.candidates:
            return await self._attempt_candidates(
                candidate_round.candidates,
                timeout=CANDIDATE_RACE_TIMEOUT_SECONDS,
            )
        return None

    async def _attempt_candidates(
        self,
        teachers: tuple[DiscoveredTeacher, ...],
        *,
        timeout: float,
        total_timeout: float | None = None,
    ) -> tuple[AuthenticatedConnection, DiscoveredTeacher] | None:
        pending: PendingHandshake | None = None
        deadline = (
            asyncio.get_running_loop().time() + total_timeout
            if total_timeout is not None
            else None
        )
        try:
            async with asyncio.timeout(timeout):
                pending = await self._first_valid_hello_ack(teachers)
            if pending is None:
                return None

            if deadline is None:
                heartbeat_timeout = INITIAL_HEARTBEAT_ACK_TIMEOUT_SECONDS
            else:
                remaining = deadline - asyncio.get_running_loop().time()
                if remaining <= 0:
                    raise TimeoutError("Preferred teacher attempt timed out")
                heartbeat_timeout = min(
                    INITIAL_HEARTBEAT_ACK_TIMEOUT_SECONDS,
                    remaining,
                )
            async with asyncio.timeout(heartbeat_timeout):
                session = await self._complete_handshake(pending)

            teacher = pending.teacher
            pending = None
            self.candidates.mark_successful(teacher, time.monotonic())
            if self.teacher_id is None:
                self.teacher_id = teacher.teacher_id
                self.candidates.discard_other_teachers(self.teacher_id)
            return session, teacher
        except (OSError, TimeoutError, ValueError, WebSocketException) as exc:
            if pending is not None:
                self.candidates.defer_after_hello_ack(pending.teacher)
            logger.info("Teacher connection attempt failed: %s", exc)
            return None
        finally:
            if pending is not None:
                await self._close_websocket(pending.websocket)

    async def _first_valid_hello_ack(
        self,
        teachers: tuple[DiscoveredTeacher, ...],
    ) -> PendingHandshake | None:
        tasks = {
            asyncio.create_task(self._prepare_handshake(teacher)): index
            for index, teacher in enumerate(teachers)
        }
        pending_tasks = set(tasks)
        winner: PendingHandshake | None = None
        winner_task: asyncio.Task[PendingHandshake] | None = None
        try:
            while pending_tasks:
                completed, pending_tasks = await asyncio.wait(
                    pending_tasks,
                    return_when=asyncio.FIRST_COMPLETED,
                )
                for task in sorted(completed, key=tasks.__getitem__):
                    try:
                        candidate = task.result()
                    except (
                            OSError,
                            TimeoutError,
                            ValueError,
                            WebSocketException,
                    ) as exc:
                        logger.debug("Candidate failed HELLO: %s", exc)
                        continue
                    winner = candidate
                    winner_task = task
                    break
                if winner is not None:
                    return winner
            return None
        finally:
            for task in tasks:
                if task is not winner_task:
                    task.cancel()
            self._track_cleanup_task(
                self._drain_race_tasks(tasks, winner_task, winner),
            )

    async def _drain_race_tasks(
        self,
        tasks: dict[asyncio.Task[PendingHandshake], int],
        winner_task: asyncio.Task[PendingHandshake] | None,
        winner: PendingHandshake | None,
    ) -> None:
        results = await asyncio.gather(*tasks, return_exceptions=True)
        losers: list[ClientConnection] = []
        for task, result in zip(tasks, results):
            if (
                    isinstance(result, PendingHandshake)
                    and task is not winner_task
                    and result is not winner
            ):
                losers.append(result.websocket)
        if losers:
            await asyncio.gather(
                *(self._close_websocket(websocket) for websocket in losers),
            )

    def _track_cleanup_task(
        self,
        coroutine: Coroutine[Any, Any, None],
    ) -> None:
        task = asyncio.create_task(coroutine)
        self._cleanup_tasks.add(task)
        task.add_done_callback(self._cleanup_task_finished)

    def _cleanup_task_finished(self, task: asyncio.Task[None]) -> None:
        self._cleanup_tasks.discard(task)
        if task.cancelled():
            return
        error = task.exception()
        if error is not None:
            logger.error(
                "WebSocket candidate cleanup failed",
                exc_info=(type(error), error, error.__traceback__),
            )

    async def _stop_cleanup_tasks(self) -> None:
        tasks = tuple(self._cleanup_tasks)
        for task in tasks:
            task.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)

    async def _close_websocket(self, websocket: ClientConnection) -> None:
        try:
            async with asyncio.timeout(WEBSOCKET_CLEANUP_TIMEOUT_SECONDS):
                await websocket.close()
        except TimeoutError:
            logger.debug("WebSocket close handshake timed out; aborting transport")
            self._abort_websocket_transport(websocket)
        except asyncio.CancelledError:
            self._abort_websocket_transport(websocket)
            raise
        except (OSError, WebSocketException) as exc:
            logger.debug("WebSocket close failed; aborting transport: %s", exc)
            self._abort_websocket_transport(websocket)

    @staticmethod
    def _abort_websocket_transport(websocket: ClientConnection) -> None:
        transport = getattr(websocket, "transport", None)
        if transport is not None:
            transport.abort()

    async def _prepare_handshake(
        self,
        teacher: DiscoveredTeacher,
    ) -> PendingHandshake:
        websocket = await connect(
            f"ws://{teacher.ip}:{teacher.ws_port}",
            open_timeout=CONNECT_TIMEOUT_SECONDS,
            proxy=None,
        )
        handed_off = False
        try:
            client_nonce = secrets.token_hex(32)
            hello = self._message(
                "HELLO",
                teacher.teacher_id,
                {
                    "device_uuid": self.device_uuid,
                    "pc_id": self.pc_id,
                    "client_nonce": client_nonce,
                    "channel": "main",
                },
            )
            await asyncio.wait_for(
                websocket.send(hello),
                timeout=HANDSHAKE_TIMEOUT_SECONDS,
            )
            raw_ack = await asyncio.wait_for(
                websocket.recv(),
                timeout=HANDSHAKE_TIMEOUT_SECONDS,
            )
            ack = self._decode_message(raw_ack)
            if not _is_handshake_envelope(
                ack,
                message_type="HELLO_ACK",
                sender=teacher.teacher_id,
                recipient=self.device_uuid,
            ):
                raise ValueError("Received an invalid HELLO_ACK envelope")
            if not verify_envelope(
                ack,
                self.teacher_public_key,
                expected_key_id=key_id(self.teacher_public_key),
            ):
                raise ValueError("HELLO_ACK signature verification failed")

            ack_payload = ack.get("payload")
            if (
                not isinstance(ack_payload, dict)
                or ack_payload.get("client_nonce") != client_nonce
                or not _is_nonce(ack_payload.get("server_nonce"))
            ):
                raise ValueError("HELLO_ACK has invalid handshake nonces")
            teacher_in_session = ack_payload.get("in_session")
            teacher_session_id = ack_payload.get("session_id")
            if (
                    not isinstance(teacher_in_session, bool)
                    or (
                    teacher_in_session
                    and (
                            not isinstance(teacher_session_id, str)
                            or not teacher_session_id
                    )
            )
                    or (
                    not teacher_in_session
                    and teacher_session_id is not None
            )
            ):
                raise ValueError("HELLO_ACK has invalid lesson state")

            pending = PendingHandshake(
                websocket=websocket,
                teacher=teacher,
                client_nonce=client_nonce,
                server_nonce=ack_payload["server_nonce"],
                teacher_in_session=teacher_in_session,
                teacher_session_id=teacher_session_id,
            )
            handed_off = True
            return pending
        finally:
            if not handed_off:
                await self._close_websocket(websocket)

    async def _complete_handshake(
        self,
        pending: PendingHandshake,
    ) -> AuthenticatedConnection:
        confirm = self._message(
            "HELLO_CONFIRM",
            pending.teacher.teacher_id,
            {
                "client_nonce": pending.client_nonce,
                "server_nonce": pending.server_nonce,
            },
        )
        await pending.websocket.send(confirm)
        conn_id = hashlib.sha256(
            f"{pending.client_nonce}:{pending.server_nonce}".encode("utf-8"),
        ).hexdigest()
        session = AuthenticatedConnection(pending.websocket, conn_id)
        await self._exchange_heartbeat(
            session,
            pending.teacher,
            timeout=INITIAL_HEARTBEAT_ACK_TIMEOUT_SECONDS,
        )
        self.lesson.reconcile(
            pending.teacher_in_session,
            pending.teacher_session_id,
        )
        return session

    def _start_session_tasks(
        self,
        session: AuthenticatedConnection,
        teacher: DiscoveredTeacher,
    ) -> None:
        if session.reader_task is not None:
            return
        session.reader_task = asyncio.create_task(
            self._read_session_messages(session, teacher),
            name=f"agent-reader-{teacher.teacher_id}",
        )
        session.heartbeat_task = asyncio.create_task(
            self._send_heartbeats(session, teacher),
            name=f"agent-heartbeat-{teacher.teacher_id}",
        )

    async def _heartbeat_session(
        self,
        session: AuthenticatedConnection,
        teacher: DiscoveredTeacher,
    ) -> None:
        self._start_session_tasks(session, teacher)
        try:
            reader_task = session.reader_task
            heartbeat_task = session.heartbeat_task
            assert reader_task is not None
            assert heartbeat_task is not None
            tasks = (reader_task, heartbeat_task)
            done, _ = await asyncio.wait(
                tasks,
                return_when=asyncio.FIRST_COMPLETED,
            )
            for completed in done:
                completed.result()
            raise WebSocketException("Session task exited unexpectedly")
        finally:
            await self._stop_session_tasks(session)

    async def _exchange_heartbeat(
        self,
        session: AuthenticatedConnection,
        teacher: DiscoveredTeacher,
        *,
        timeout: float | None = None,
    ) -> None:
        if timeout is None:
            timeout = HEARTBEAT_ACK_TIMEOUT_SECONDS
        await self._send_session_message(
            session,
            teacher,
            "HEARTBEAT",
            self._heartbeat_payload(),
        )
        try:
            raw_ack = await asyncio.wait_for(
                session.websocket.recv(),
                timeout=timeout,
            )
        except TimeoutError as exc:
            raise TimeoutError(
                "No HEARTBEAT_ACK received within "
                f"{timeout:g} seconds",
            ) from exc

        await self._process_session_message(session, teacher, raw_ack)

    def _heartbeat_payload(self) -> dict[str, object]:
        return {
            "status": "online",
            "in_session": self.lesson.is_active,
        }

    async def _send_session_message(
        self,
        session: AuthenticatedConnection,
        teacher: DiscoveredTeacher,
        message_type: str,
        payload: dict[str, object],
    ) -> None:
        async with session.send_lock:
            session.send_seq += 1
            message = self._message(
                message_type,
                teacher.teacher_id,
                payload,
                conn_id=session.conn_id,
                seq=session.send_seq,
            )
            await session.websocket.send(message)

    async def _send_heartbeats(
        self,
        session: AuthenticatedConnection,
        teacher: DiscoveredTeacher,
    ) -> None:
        while True:
            await asyncio.sleep(HEARTBEAT_INTERVAL_SECONDS)
            last_ack_at = session.last_heartbeat_ack_at
            if (
                    last_ack_at is None
                    or time.monotonic() - last_ack_at
                    > HEARTBEAT_ACK_TIMEOUT_SECONDS
            ):
                raise TimeoutError(
                    "No HEARTBEAT_ACK received within "
                    f"{HEARTBEAT_ACK_TIMEOUT_SECONDS:g} seconds",
                )
            await self._send_session_message(
                session,
                teacher,
                "HEARTBEAT",
                self._heartbeat_payload(),
            )

    async def _read_session_messages(
        self,
        session: AuthenticatedConnection,
        teacher: DiscoveredTeacher,
    ) -> None:
        while True:
            raw_message = await session.websocket.recv()
            await self._process_session_message(session, teacher, raw_message)

    async def _process_session_message(
        self,
        session: AuthenticatedConnection,
        teacher: DiscoveredTeacher,
        raw_message: str | bytes | dict,
    ) -> None:
        message = self._validate_session_message(
            session,
            teacher,
            raw_message,
        )
        session.recv_seq = message["seq"]
        message_type = message["type"]
        if message_type == "HEARTBEAT_ACK":
            self._process_heartbeat_ack(session)
            return
        if message_type == "SESSION_START":
            await self._handle_session_start(session, teacher, message)
            return
        if message_type == "SESSION_END":
            await self._handle_session_end(session, teacher, message)
            return
        raise ValueError(f"Unsupported session message type: {message_type!r}")

    def _validate_session_message(
        self,
        session: AuthenticatedConnection,
        teacher: DiscoveredTeacher,
        raw_message: str | bytes | dict,
    ) -> dict:
        message = (
            raw_message
            if isinstance(raw_message, dict)
            else self._decode_message(raw_message)
        )
        message_type = message.get("type")
        if (
                not isinstance(message_type, str)
                or not _is_session_envelope(
            message,
            message_type=message_type,
            sender=teacher.teacher_id,
            recipient=self.device_uuid,
            conn_id=session.conn_id,
            seq=session.recv_seq + 1,
        )
                or not verify_envelope(
            message,
            self.teacher_public_key,
            expected_key_id=key_id(self.teacher_public_key),
        )
        ):
            raise ValueError("Received an invalid session message")
        return message

    def _process_heartbeat_ack(self, session: AuthenticatedConnection) -> None:
        session.last_heartbeat_ack_at = time.monotonic()
        if not session.heartbeat_acknowledged:
            session.heartbeat_acknowledged = True
            self._retry_index = 0

    async def _handle_session_start(
        self,
        session: AuthenticatedConnection,
        teacher: DiscoveredTeacher,
        message: dict,
    ) -> None:
        payload = message["payload"]
        session_id = payload.get("session_id")
        duration = payload.get("max_duration_sec")
        try:
            if not isinstance(session_id, str) or not session_id:
                raise ValueError("session_id must be a non-empty string")
            if not isinstance(duration, int) or isinstance(duration, bool):
                raise ValueError("max_duration_sec must be an integer")
            result = self.lesson.start(session_id, duration)
        except ValueError as exc:
            await self._send_command_response(
                session,
                teacher,
                message["msg_id"],
                error_code="invalid_session_start",
                detail=str(exc),
            )
            return

        if result == "conflict":
            await self._send_command_response(
                session,
                teacher,
                message["msg_id"],
                error_code="lesson_already_active",
                detail="A different lesson is already active",
            )
            return
        await self._send_command_response(
            session,
            teacher,
            message["msg_id"],
            detail=result,
        )

    async def _handle_session_end(
        self,
        session: AuthenticatedConnection,
        teacher: DiscoveredTeacher,
        message: dict,
    ) -> None:
        session_id = message["payload"].get("session_id")
        if not isinstance(session_id, str) or not session_id:
            await self._send_command_response(
                session,
                teacher,
                message["msg_id"],
                error_code="invalid_session_end",
                detail="session_id must be a non-empty string",
            )
            return

        result = self.lesson.end(session_id)
        if result == "conflict":
            await self._send_command_response(
                session,
                teacher,
                message["msg_id"],
                error_code="session_id_mismatch",
                detail="The active lesson has a different session_id",
            )
            return
        await self._send_command_response(
            session,
            teacher,
            message["msg_id"],
            detail=result,
        )

    async def _send_command_response(
        self,
        session: AuthenticatedConnection,
        teacher: DiscoveredTeacher,
        ref_msg_id: str,
        *,
        error_code: str | None = None,
        detail: str,
    ) -> None:
        message_type = "CMD_ERR" if error_code is not None else "CMD_ACK"
        payload: dict[str, object] = {
            "ref_msg_id": ref_msg_id,
            "detail": detail,
        }
        if error_code is not None:
            payload["code"] = error_code
        await self._send_session_message(
            session,
            teacher,
            message_type,
            payload,
        )

    @staticmethod
    async def _stop_session_tasks(session: AuthenticatedConnection) -> None:
        tasks = tuple(
            task
                for task in (session.reader_task, session.heartbeat_task)
                if task is not None
        )
        for task in tasks:
            if not task.done():
                task.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)

    def _message(
        self,
        message_type: str,
        teacher_id: str,
        payload: dict[str, object],
        *,
        conn_id: str | None = None,
        seq: int | None = None,
    ) -> str:
        envelope = make_envelope(
            message_type=message_type,
            msg_id=str(uuid4()),
            nonce=secrets.token_hex(16),
            sender=self.device_uuid,
            recipient=teacher_id,
            payload=payload,
            conn_id=conn_id,
            seq=seq,
        )
        return json.dumps(
            sign_envelope(envelope, self.private_key),
            ensure_ascii=False,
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

    @staticmethod
    def _address_key(teacher: DiscoveredTeacher) -> tuple[str, str, int]:
        return teacher.teacher_id, teacher.ip, teacher.ws_port

    @staticmethod
    def _retry_delay(retry_index: int) -> float:
        if retry_index < len(RETRY_DELAYS_SECONDS):
            return RETRY_DELAYS_SECONDS[retry_index]
        return ONGOING_RETRY_DELAY_SECONDS


async def _run_agent(
    *,
    bind_host: str,
    device_uuid: str,
    private_key: Ed25519PrivateKey,
    teacher_public_key: Ed25519PublicKey,
    pc_id: str | None,
    teacher_id: str | None,
) -> None:
    listener = TeacherListener(bind_host=bind_host)
    client = AgentClient(
        listener.beacons,
        private_key=private_key,
        teacher_public_key=teacher_public_key,
        device_uuid=device_uuid,
        pc_id=pc_id,
        teacher_id=teacher_id,
    )
    async with asyncio.TaskGroup() as tasks:
        tasks.create_task(listener.run(), name="teacher-discovery-listener")
        tasks.create_task(client.run(), name="teacher-websocket-client")


def main(argv: Sequence[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="Run the ClassGuard agent")
    parser.add_argument("--bind-host", default="0.0.0.0")
    parser.add_argument("--device-uuid")
    parser.add_argument("--pc-id")
    parser.add_argument("--private-key", required=True, type=Path)
    parser.add_argument("--teacher-public-key", required=True, type=Path)
    parser.add_argument(
        "--teacher-id",
        help="Only connect to this teacher; otherwise pin to the first discovered "
             "teacher",
    )
    args = parser.parse_args(argv)

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    try:
        device_uuid = (
            str(UUID(args.device_uuid))
            if args.device_uuid is not None
            else load_or_create_device_uuid()
        )
    except ValueError as exc:
        parser.error(str(exc))

    try:
        private_key = load_private_key(args.private_key)
        teacher_public_key = load_public_key(args.teacher_public_key.read_bytes())
    except (OSError, ValueError) as exc:
        parser.error(f"Could not load key file: {exc}")

    try:
        asyncio.run(
            _run_agent(
                bind_host=args.bind_host,
                device_uuid=device_uuid,
                private_key=private_key,
                teacher_public_key=teacher_public_key,
                pc_id=args.pc_id,
                teacher_id=args.teacher_id,
            ),
        )
    except KeyboardInterrupt:
        logger.info("Stopped agent")


if __name__ == "__main__":
    main()