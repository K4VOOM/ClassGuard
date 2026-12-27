"""Periodic UDP broadcast of the teacher discovery beacon."""

import logging
import secrets
import socket
import threading

from classguard.core.discovery import pack_discovery_beacon
from classguard.core.protocol import DISCOVERY_PORT

logger = logging.getLogger(__name__)

BEACON_INTERVAL_SECONDS = 2.0
DEFAULT_BROADCAST_ADDRESS = "255.255.255.255"


class BeaconBroadcaster:
    """Broadcast beacons until stopped, retrying after network send errors."""

    def __init__(
        self,
        teacher_id: str,
        ws_port: int,
        *,
        interval: float = BEACON_INTERVAL_SECONDS,
        broadcast_address: str = DEFAULT_BROADCAST_ADDRESS,
    ) -> None:
        if interval <= 0:
            raise ValueError("interval must be positive")

        self.teacher_id = teacher_id
        self.ws_port = ws_port
        self.interval = interval
        self.broadcast_address = broadcast_address

    def run(self, stop_event: threading.Event) -> None:
        """Send periodic beacons until stop_event is set.

        The socket is not bound to a fixed source port; the operating system
        assigns one when the first datagram is sent.
        """
        destination = (self.broadcast_address, DISCOVERY_PORT)
        reported_send_error = False

        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp_socket:
            udp_socket.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)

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
