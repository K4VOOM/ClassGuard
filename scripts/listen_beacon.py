import socket

from common.protocol import DEFAULT_PORT, parse_discovery_packet


def listen_beacons() -> None:
    udp_socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

    try:
        udp_socket.bind(("", DEFAULT_PORT))
        udp_socket.settimeout(1)

        while True:
            try:
                packet, sender = udp_socket.recvfrom(4096)
            except TimeoutError:
                continue

            payload = parse_discovery_packet(packet)
            if payload is None:
                print(f"Invalid packet from {sender}")
            else:
                print(sender, payload)
    except KeyboardInterrupt:
        pass
    finally:
        udp_socket.close()


if __name__ == "__main__":
    listen_beacons()
