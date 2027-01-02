import argparse
import asyncio
import logging
import math
import secrets
import socket
import time
from collections.abc import Sequence

from classguard.core.discovery import pack_discovery_beacon
from classguard.core.protocol import DISCOVERY_PORT

logger = logging.getLogger(__name__)

BEACON_INTERVAL_SECONDS = 2.0
ERROR_LOG_INTERVAL_SECONDS = 30.0
DEFAULT_BROADCAST_ADDRESS = "255.255.255.255"


class BeaconProtocol(asyncio.DatagramProtocol):
    def __init__(self, connection_closed: asyncio.Future[None]) -> None:
        self.connection_closed = connection_closed
        self._last_error_reported_at: float | None = None
        self._closing = False

    def error_received(self, exc: Exception) -> None:
        self.report_error(exc)

    def report_error(self, exc: Exception) -> None:
        now = time.monotonic()
        if (
                self._last_error_reported_at is None
                or now - self._last_error_reported_at >= ERROR_LOG_INTERVAL_SECONDS
        ):
            logger.warning("Could not send teacher discovery beacon: %s", exc)
            self._last_error_reported_at = now

    def connection_lost(self, exc: Exception | None) -> None:
        if self._closing:
            return
        error = exc or RuntimeError("Beacon UDP transport closed unexpectedly")
        if not self.connection_closed.done():
            self.connection_closed.set_exception(error)

    def mark_closing(self) -> None:
        self._closing = True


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
        self.started = asyncio.Event()

    async def run(self) -> None:
        loop = asyncio.get_running_loop()
        connection_closed: asyncio.Future[None] = loop.create_future()
        transport, protocol = await loop.create_datagram_endpoint(
            lambda: BeaconProtocol(connection_closed),
            local_addr=("0.0.0.0", 0),
            family=socket.AF_INET,
            allow_broadcast=True,
        )
        destination = (self.broadcast_address, DISCOVERY_PORT)
        try:
            logger.info(
                "Broadcasting teacher %s beacons to %s:%d",
                self.teacher_id,
                self.broadcast_address,
                DISCOVERY_PORT,
            )
            while True:
                packet = pack_discovery_beacon(
                    teacher_id=self.teacher_id,
                    ws_port=self.ws_port,
                    nonce=secrets.token_hex(16),
                )
                try:
                    transport.sendto(packet, destination)
                except OSError as exc:
                    protocol.report_error(exc)
                self.started.set()
                try:
                    await asyncio.wait_for(
                        asyncio.shield(connection_closed),
                        timeout=self.interval,
                    )
                except TimeoutError:
                    continue
        finally:
            protocol.mark_closing()
            transport.close()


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

    try:
        asyncio.run(broadcaster.run())
    except KeyboardInterrupt:
        logger.info("Stopped discovery beacon broadcaster")


if __name__ == "__main__":
    main()
