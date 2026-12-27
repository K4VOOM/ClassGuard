import argparse
import logging
import math
import socket
import threading
import time
from collections.abc import Sequence
from dataclasses import dataclass

from classguard.core.discovery import parse_discovery_beacon
from classguard.core.protocol import DISCOVERY_PORT

logger = logging.getLogger(__name__)

TEACHER_TIMEOUT_SECONDS = 15.0
RECEIVE_TIMEOUT_SECONDS = 1.0


@dataclass(frozen=True)
class DiscoveredTeacher:
    teacher_id: str
    ip: str
    ws_port: int
    last_seen: float


class TeacherListener:
    def __init__(
        self,
        *,
        bind_host: str = "0.0.0.0",
        teacher_timeout: float = TEACHER_TIMEOUT_SECONDS,
        receive_timeout: float = RECEIVE_TIMEOUT_SECONDS,
    ) -> None:
        if (
                isinstance(teacher_timeout, bool)
                or not isinstance(teacher_timeout, (int, float))
                or not math.isfinite(teacher_timeout)
                or teacher_timeout <= 0
        ):
            raise ValueError("teacher_timeout must be positive")
        if (
                isinstance(receive_timeout, bool)
                or not isinstance(receive_timeout, (int, float))
                or not math.isfinite(receive_timeout)
                or receive_timeout <= 0
        ):
            raise ValueError("receive_timeout must be positive")

        self.bind_host = bind_host
        self.teacher_timeout = teacher_timeout
        self.receive_timeout = receive_timeout
        self.teachers: dict[str, DiscoveredTeacher] = {}

    def run(self, stop_event: threading.Event) -> None:
        reported_socket_error = False

        while not stop_event.is_set():
            self._expire_teachers(time.monotonic())
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp_socket:
                    udp_socket.bind((self.bind_host, DISCOVERY_PORT))
                    udp_socket.settimeout(self.receive_timeout)
                    logger.info(
                        "Слухаю маяки на %s:%d",
                        self.bind_host,
                        DISCOVERY_PORT,
                    )

                    while not stop_event.is_set():
                        self._expire_teachers(time.monotonic())

                        try:
                            packet, address = udp_socket.recvfrom(65535)
                        except socket.timeout:
                            continue

                        reported_socket_error = False
                        now = time.monotonic()
                        self._expire_teachers(now)

                        beacon = parse_discovery_beacon(packet, address[0])
                        if beacon is None:
                            continue

                        self._remember_teacher(beacon, now)
            except OSError:
                if not reported_socket_error:
                    logger.warning(
                        "UDP discovery listener failed; retrying",
                        exc_info=True,
                    )
                    reported_socket_error = True
                stop_event.wait(self.receive_timeout)

    def _remember_teacher(self, beacon: dict, now: float) -> None:
        teacher_id = beacon["teacher_id"]
        teacher = DiscoveredTeacher(
            teacher_id=teacher_id,
            ip=beacon["ip"],
            ws_port=beacon["ws_port"],
            last_seen=now,
        )
        previous = self.teachers.get(teacher_id)
        self.teachers[teacher_id] = teacher

        if previous is None:
            logger.info(
                "Знайшов учителя %s за адресою %s:%d",
                teacher.teacher_id,
                teacher.ip,
                teacher.ws_port,
            )
        elif (previous.ip, previous.ws_port) != (teacher.ip, teacher.ws_port):
            logger.info(
                "Адреса вчителя %s змінилася: було %s:%d, стало %s:%d",
                teacher.teacher_id,
                previous.ip,
                previous.ws_port,
                teacher.ip,
                teacher.ws_port,
            )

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
    parser.add_argument(
        "--receive-timeout",
        type=float,
        default=RECEIVE_TIMEOUT_SECONDS,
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
            receive_timeout=args.receive_timeout,
        )
    except ValueError as exc:
        parser.error(str(exc))

    stop_event = threading.Event()
    try:
        listener.run(stop_event)
    except KeyboardInterrupt:
        stop_event.set()
        logger.info("Зупинив пошук маяків")


if __name__ == "__main__":
    main()
