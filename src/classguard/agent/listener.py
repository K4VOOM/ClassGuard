import argparse
import asyncio
import logging
import math
import socket
import time
from collections.abc import Sequence
from dataclasses import dataclass

from classguard.core.discovery import parse_discovery_beacon
from classguard.core.protocol import DISCOVERY_PORT

logger = logging.getLogger(__name__)

TEACHER_TIMEOUT_SECONDS = 15.0
EXPIRATION_INTERVAL_SECONDS = 1.0
DISCOVERY_QUEUE_LIMIT = 64
MAX_TRACKED_TEACHERS = 64


@dataclass(frozen=True)
class DiscoveredTeacher:
    teacher_id: str
    ip: str
    ws_port: int
    last_seen: float


class DiscoveryProtocol(asyncio.DatagramProtocol):
    def __init__(
        self,
        listener: "TeacherListener",
        connection_closed: asyncio.Future[None],
    ) -> None:
        self.listener = listener
        self.connection_closed = connection_closed
        self.transport: asyncio.BaseTransport | None = None
        self._closing = False

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport

    def datagram_received(self, data: bytes, address: tuple[str, int]) -> None:
        beacon = parse_discovery_beacon(data, address[0])
        if beacon is None:
            return

        now = time.monotonic()
        updated_teacher = self.listener._remember_teacher(beacon, now)
        if updated_teacher is not None:
            self.listener._queue_latest(self.listener.updates, updated_teacher)
        self.listener._queue_latest(
            self.listener.beacons,
            DiscoveredTeacher(
                teacher_id=beacon["teacher_id"],
                ip=beacon["ip"],
                ws_port=beacon["ws_port"],
                last_seen=now,
            ),
        )

    def error_received(self, exc: Exception) -> None:
        logger.warning("UDP discovery receive error: %s", exc)

    def connection_lost(self, exc: Exception | None) -> None:
        if self._closing:
            return

        if exc is None:
            error = RuntimeError("UDP discovery transport closed unexpectedly")
            logger.error("%s", error)
        else:
            error = exc
            logger.error("UDP discovery transport lost: %s", exc)

        if not self.connection_closed.done():
            self.connection_closed.set_exception(error)

    def mark_closing(self) -> None:
        self._closing = True


class TeacherListener:
    def __init__(
        self,
        *,
        bind_host: str = "0.0.0.0",
        teacher_timeout: float = TEACHER_TIMEOUT_SECONDS,
    ) -> None:
        if (
                isinstance(teacher_timeout, bool)
                or not isinstance(teacher_timeout, (int, float))
                or not math.isfinite(teacher_timeout)
                or teacher_timeout <= 0
        ):
            raise ValueError("teacher_timeout must be positive")

        self.bind_host = bind_host
        self.teacher_timeout = teacher_timeout
        self.teachers: dict[str, DiscoveredTeacher] = {}
        self.updates: asyncio.Queue[DiscoveredTeacher] = asyncio.Queue(
            maxsize=DISCOVERY_QUEUE_LIMIT,
        )
        self.beacons: asyncio.Queue[DiscoveredTeacher] = asyncio.Queue(
            maxsize=DISCOVERY_QUEUE_LIMIT,
        )

    @staticmethod
    def _queue_latest(
        queue: asyncio.Queue[DiscoveredTeacher],
        teacher: DiscoveredTeacher,
    ) -> None:
        if queue.full():
            queue.get_nowait()
        queue.put_nowait(teacher)

    async def run(self) -> None:
        loop = asyncio.get_running_loop()
        reported_socket_error = False
        while True:
            connection_closed = loop.create_future()
            protocol = DiscoveryProtocol(self, connection_closed)
            try:
                transport, _ = await loop.create_datagram_endpoint(
                    lambda: protocol,
                    local_addr=(self.bind_host, DISCOVERY_PORT),
                    family=socket.AF_INET,
                )
            except OSError:
                if not reported_socket_error:
                    logger.warning(
                        "UDP discovery listener failed; retrying",
                        exc_info=True,
                    )
                    reported_socket_error = True
                await asyncio.sleep(EXPIRATION_INTERVAL_SECONDS)
            else:
                break

        logger.info(
            "Слухаю маяки на %s:%d",
            self.bind_host,
            DISCOVERY_PORT,
        )
        expiration_task = asyncio.create_task(self._expire_loop())
        try:
            await connection_closed
        finally:
            expiration_task.cancel()
            try:
                await expiration_task
            except asyncio.CancelledError:
                pass
            finally:
                protocol.mark_closing()
                transport.close()

    async def _expire_loop(self) -> None:
        while True:
            await asyncio.sleep(EXPIRATION_INTERVAL_SECONDS)
            self._expire_teachers(time.monotonic())

    def _remember_teacher(
        self,
        beacon: dict,
        now: float,
    ) -> DiscoveredTeacher | None:
        teacher_id = beacon["teacher_id"]
        teacher = DiscoveredTeacher(
            teacher_id=teacher_id,
            ip=beacon["ip"],
            ws_port=beacon["ws_port"],
            last_seen=now,
        )
        previous = self.teachers.get(teacher_id)
        if previous is None and len(self.teachers) >= MAX_TRACKED_TEACHERS:
            oldest_id = min(
                self.teachers,
                key=lambda item: (self.teachers[item].last_seen, item),
            )
            del self.teachers[oldest_id]
        self.teachers[teacher_id] = teacher

        if previous is None:
            logger.info(
                "Знайшов учителя %s за адресою %s:%d",
                teacher.teacher_id,
                teacher.ip,
                teacher.ws_port,
            )
            return teacher
        elif (previous.ip, previous.ws_port) != (teacher.ip, teacher.ws_port):
            logger.info(
                "Адреса вчителя %s змінилася: було %s:%d, стало %s:%d",
                teacher.teacher_id,
                previous.ip,
                previous.ws_port,
                teacher.ip,
                teacher.ws_port,
            )
            return teacher

        return None

    def _expire_teachers(self, now: float) -> None:
        expired_ids = [
            teacher_id
            for teacher_id, teacher in self.teachers.items()
            if now - teacher.last_seen >= self.teacher_timeout
        ]
        for teacher_id in expired_ids:
            del self.teachers[teacher_id]
            logger.info("Маяк учителя %s зник", teacher_id)


def main(argv: Sequence[str] | None = None) -> None:
    parser = argparse.ArgumentParser(
        description="Listen for ClassGuard teacher beacons",
    )
    parser.add_argument("--bind-host", default="0.0.0.0")
    parser.add_argument(
        "--teacher-timeout",
        type=float,
        default=TEACHER_TIMEOUT_SECONDS,
    )
    args = parser.parse_args(argv)

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    try:
        listener = TeacherListener(
            bind_host=args.bind_host,
            teacher_timeout=args.teacher_timeout,
        )
    except ValueError as exc:
        parser.error(str(exc))

    try:
        asyncio.run(listener.run())
    except KeyboardInterrupt:
        logger.info("Зупинив пошук маяків")


if __name__ == "__main__":
    main()
