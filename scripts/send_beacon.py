import socket
import time

from common.protocol import DEFAULT_PORT, build_discovery_packet


def get_local_ipv4() -> str:
    hostname = socket.gethostname()
    return socket.gethostbyname(hostname)


def get_local_broadcast(local_ip: str) -> str:
    octets = local_ip.split(".")
    if len(octets) == 4:
        return ".".join((*octets[:3], "255"))
    return "255.255.255.255"


def send_beacons() -> None:
    udp_socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp_socket.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    address = "<broadcast>"

    try:
        while True:
            packet = build_discovery_packet("test-class")
            try:
                udp_socket.sendto(packet, (address, DEFAULT_PORT))
            except OSError:
                local_ip = get_local_ipv4()
                address = get_local_broadcast(local_ip)
                udp_socket.sendto(packet, (address, DEFAULT_PORT))

            udp_socket.sendto(packet, ("127.0.0.1", DEFAULT_PORT))
            print("Sent")
            time.sleep(2)
    except KeyboardInterrupt:
        pass
    finally:
        udp_socket.close()


if __name__ == "__main__":
    send_beacons()
