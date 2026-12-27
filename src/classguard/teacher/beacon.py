import argparse
import logging
import math
import secrets
import socket
import threading
from collections.abc import Sequence

from classguard.core.discovery import pack_discovery_beacon
from classguard.core.protocol import DISCOVERY_PORT

logger = logging.getLogger(__name__)

BEACON_INTERVAL_SECONDS = 2.0
DEFAULT_BROADCAST_ADDRESS = "255.255.255.255"


class BeaconBroadcaster:
    def __init__(
        self,
        teacher_id: str,
        ws_port: int,
        *,
        interval: float = BEACON_INTERVAL_SECONDS,
        broadcast_address: str = DEFAULT_BROADCAST_ADDRESS,
    ) -> None:
        if not isinstance(teacher_id, str) or not teacher_id:
            raise ValueError("teacher_id must be a non-empty string")
        if (
                not isinstance(ws_port, int)
                or isinstance(ws_port, bool)
                or not 1 <= ws_port <= 65535
        ):
            raise ValueError("ws_port must be an integer from 1 to 65535")
        if (
                isinstance(interval, bool)
                or not isinstance(interval, (int, float))
                or not math.isfinite(interval)
                or interval <= 0
        ):
            raise ValueError("interval must be positive")
        if not isinstance(broadcast_address, str) or not broadcast_address:
            raise ValueError("broadcast_address must be a non-empty string")

        self.teacher_id = teacher_id
        self.ws_port = ws_port
        self.interval = interval
        self.broadcast_address = broadcast_address

    def run(self, stop_event: threading.Event) -> None:
        destination = (self.broadcast_address, DISCOVERY_PORT)
        reported_send_error = False

        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp_socket:
            udp_socket.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            logger.info(
                "Надсилаю маяки вчителя %s на %s:%d",
                self.teacher_id,
                self.broadcast_address,
                DISCOVERY_PORT,
            )

            while not stop_event.is_set():
                packet = pack_discovery_beacon(
                    teacher_id=self.teacher_id,
                    ws_port=self.ws_port,
                    nonce=secrets.token_hex(16),
                )
                try:
                    udp_socket.sendto(packet, destination)
                except OSError:
                    if not reported_send_error:
                        logger.warning(
                            "Could not send teacher discovery beacon; retrying",
                            exc_info=True,
                        )
                        reported_send_error = True
                else:
                    reported_send_error = False

                stop_event.wait(self.interval)


def main(argv: Sequence[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="Broadcast ClassGuard teacher beacons")
    parser.add_argument("--teacher-id", required=True)
    parser.add_argument("--ws-port", required=True, type=int)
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
        broadcaster = BeaconBroadcaster(
            teacher_id=args.teacher_id,
            ws_port=args.ws_port,
            broadcast_address=args.broadcast_address,
        )
    except ValueError as exc:
        parser.error(str(exc))

    stop_event = threading.Event()
    try:
        broadcaster.run(stop_event)
    except KeyboardInterrupt:
        stop_event.set()
        logger.info("Зупинив надсилання маяків")


if __name__ == "__main__":
    main()
