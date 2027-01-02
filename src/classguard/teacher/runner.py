import asyncio
import logging
import queue
import threading
from collections.abc import Sequence
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from classguard.teacher.beacon import (
    DEFAULT_BROADCAST_ADDRESS,
    BeaconBroadcaster,
)
from classguard.teacher.server import ServerEvent, TeacherServer

logger = logging.getLogger(__name__)

STARTUP_TIMEOUT_SECONDS = 10.0


class TeacherServerThread:
    def __init__(
        self,
        *,
        teacher_id: str,
        ws_port: int,
        broadcast_address: str = DEFAULT_BROADCAST_ADDRESS,
        private_key: Ed25519PrivateKey,
        agent_public_keys_dir: Path,
        startup_timeout: float = STARTUP_TIMEOUT_SECONDS,
    ) -> None:
        self.events: queue.Queue[ServerEvent] = queue.Queue()
        self._teacher_id = teacher_id
        self._ws_port = ws_port
        self._broadcast_address = broadcast_address
        self._private_key = private_key
        self._agent_public_keys_dir = agent_public_keys_dir
        self._startup_timeout = startup_timeout
        self._thread = threading.Thread(
            target=self._thread_main,
            name="classguard-teacher-server",
        )
        self._lock = threading.Lock()
        self._loop: asyncio.AbstractEventLoop | None = None
        self._stop_event: asyncio.Event | None = None
        self._server: TeacherServer | None = None
        self._stop_requested = threading.Event()
        self._startup_complete = False
        self._final_event_sent = False

    @property
    def is_alive(self) -> bool:
        return self._thread.is_alive()

    def start(self) -> None:
        self._thread.start()

    def request_snapshot(self) -> bool:
        with self._lock:
            loop = self._loop
            server = self._server
        if loop is None or server is None or not loop.is_running():
            return False
        try:
            loop.call_soon_threadsafe(server.request_snapshot)
        except RuntimeError:
            return False
        return True

    def start_lesson(
        self,
        device_uuids: Sequence[str],
        max_duration_sec: int,
    ) -> bool:
        with self._lock:
            loop = self._loop
            server = self._server
        if loop is None or server is None or not loop.is_running():
            return False
        try:
            loop.call_soon_threadsafe(
                self._start_lesson_on_loop,
                server,
                tuple(device_uuids),
                max_duration_sec,
            )
        except RuntimeError:
            return False
        return True

    def end_lesson(self, session_id: str, reason: str = "teacher_ended") -> bool:
        with self._lock:
            loop = self._loop
            server = self._server
        if loop is None or server is None or not loop.is_running():
            return False
        try:
            loop.call_soon_threadsafe(
                self._end_lesson_on_loop,
                server,
                session_id,
                reason,
            )
        except RuntimeError:
            return False
        return True

    def stop(self) -> bool:
        self._stop_requested.set()
        with self._lock:
            loop = self._loop
            stop_event = self._stop_event
        if loop is None or stop_event is None or not loop.is_running():
            return False
        try:
            loop.call_soon_threadsafe(stop_event.set)
        except RuntimeError:
            return False
        return True

    def join(self, timeout: float | None = None) -> None:
        self._thread.join(timeout)

    def _start_lesson_on_loop(
        self,
        server: TeacherServer,
        device_uuids: tuple[str, ...],
        max_duration_sec: int,
    ) -> None:
        try:
            server.start_lesson(device_uuids, max_duration_sec)
        except ValueError as exc:
            self.events.put_nowait(
                ServerEvent(kind="lesson_error", reason=str(exc)),
            )

    def _end_lesson_on_loop(
        self,
        server: TeacherServer,
        session_id: str,
        reason: str,
    ) -> None:
        try:
            server.end_lesson(session_id, reason)
        except ValueError as exc:
            self.events.put_nowait(
                ServerEvent(kind="lesson_error", reason=str(exc)),
            )

    def _thread_main(self) -> None:
        final_kind = "stopped"
        reason = None
        try:
            asyncio.run(self._run())
        except BaseException as exc:
            reason = _exception_reason(exc)
            with self._lock:
                final_kind = (
                    "stopped" if self._startup_complete else "start_failed"
                )
            logger.error(
                "Teacher server thread ended with %s",
                reason,
                exc_info=(type(exc), exc, exc.__traceback__),
            )
        finally:
            with self._lock:
                self._loop = None
                should_publish = not self._final_event_sent
                self._final_event_sent = True
            if should_publish:
                self.events.put_nowait(
                    ServerEvent(kind=final_kind, reason=reason),
                )

    async def _run(self) -> None:
        loop = asyncio.get_running_loop()
        stop_event = asyncio.Event()
        server = TeacherServer(
            self._teacher_id,
            self._ws_port,
            private_key=self._private_key,
            agent_public_keys_dir=self._agent_public_keys_dir,
            events=self.events,
        )
        broadcaster = BeaconBroadcaster(
            self._teacher_id,
            self._ws_port,
            broadcast_address=self._broadcast_address,
        )
        with self._lock:
            self._loop = loop
            self._stop_event = stop_event
            self._server = server
            if self._stop_requested.is_set():
                stop_event.set()

        async def wait_until_ready() -> None:
            async with asyncio.timeout(self._startup_timeout):
                await server.started.wait()
                await broadcaster.started.wait()

        async with asyncio.TaskGroup() as tasks:
            server_task = tasks.create_task(
                server.run(),
                name="teacher-websocket-server",
            )
            beacon_task = tasks.create_task(
                broadcaster.run(),
                name="teacher-discovery-beacon",
            )
            ready_task = tasks.create_task(
                wait_until_ready(),
                name="teacher-startup-readiness",
            )
            stop_task = tasks.create_task(
                stop_event.wait(),
                name="teacher-stop-request",
            )

            completed, _ = await asyncio.wait(
                (server_task, beacon_task, ready_task, stop_task),
                return_when=asyncio.FIRST_COMPLETED,
            )
            if stop_task in completed:
                server_task.cancel()
                beacon_task.cancel()
                ready_task.cancel()
                return

            if ready_task in completed:
                ready_task.result()
                with self._lock:
                    self._startup_complete = True
                self.events.put_nowait(ServerEvent(kind="started"))
                completed, _ = await asyncio.wait(
                    (server_task, beacon_task, stop_task),
                    return_when=asyncio.FIRST_COMPLETED,
                )
                if stop_task in completed:
                    server_task.cancel()
                    beacon_task.cancel()
                    return

            completed_task = next(
                task
                    for task in completed
                    if task in (server_task, beacon_task)
            )
            completed_task.result()
            raise RuntimeError(
                f"{completed_task.get_name()} exited unexpectedly",
            )


def _exception_reason(exc: BaseException) -> str:
    errors = _leaf_exceptions(exc)
    if not errors:
        errors = [exc]
    return "; ".join(
        f"{type(error).__name__}: {error}" if str(error) else type(error).__name__
            for error in errors
    )


def _leaf_exceptions(exc: BaseException) -> list[BaseException]:
    if isinstance(exc, BaseExceptionGroup):
        return [
            leaf
            for nested in exc.exceptions
            for leaf in _leaf_exceptions(nested)
            if not isinstance(leaf, asyncio.CancelledError)
        ]
    return [exc]
