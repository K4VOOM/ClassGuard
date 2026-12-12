import json
import re
import time

APP_NAME = "ClassGuard"
DEFAULT_PORT = 45454
PROTOCOL_VERSION = 1
MAX_PACKET_SIZE = 1500
REQUIRED_KEYS = frozenset({"app", "proto", "class_id", "port", "ts"})
CLASS_ID_PATTERN = re.compile(r"[A-Za-z0-9._-]{1,64}")


def _is_strict_int(value: object) -> bool:
    return type(value) is int


def _is_valid_class_id(value: object) -> bool:
    return isinstance(value, str) and CLASS_ID_PATTERN.fullmatch(value) is not None


def build_discovery_packet(
    class_id: str,
    port: int = DEFAULT_PORT,
    ts: int | None = None,
) -> bytes:
    timestamp = int(time.time()) if ts is None else ts

    if not _is_valid_class_id(class_id):
        raise ValueError("class_id must match ^[A-Za-z0-9._-]{1,64}$")
    if not _is_strict_int(port) or not (1 <= port <= 65535):
        raise ValueError("port must be an int in 1..65535")
    if not _is_strict_int(timestamp) or timestamp < 0:
        raise ValueError("ts must be a non-negative int")

    payload = {
        "app": APP_NAME,
        "proto": PROTOCOL_VERSION,
        "class_id": class_id,
        "port": port,
        "ts": timestamp,
    }
    packet = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    if len(packet) > MAX_PACKET_SIZE:
        raise ValueError(f"packet exceeds {MAX_PACKET_SIZE} bytes")
    return packet


def parse_discovery_packet(packet: bytes) -> dict | None:
    if not isinstance(packet, (bytes, bytearray)) or len(packet) > MAX_PACKET_SIZE:
        return None

    try:
        raw_text = packet.decode("utf-8")
        payload = json.loads(raw_text)
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None

    if not isinstance(payload, dict) or payload.keys() != REQUIRED_KEYS:
        return None

    if payload["app"] != APP_NAME:
        return None
    if not _is_strict_int(payload["proto"]) or payload["proto"] != PROTOCOL_VERSION:
        return None
    if not _is_valid_class_id(payload["class_id"]):
        return None
    if not _is_strict_int(payload["port"]) or not (1 <= payload["port"] <= 65535):
        return None
    if not _is_strict_int(payload["ts"]) or payload["ts"] < 0:
        return None

    return payload
