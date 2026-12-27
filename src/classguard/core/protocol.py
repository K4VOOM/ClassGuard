from enum import StrEnum
from typing import Any


DISCOVERY_PORT = 48555
PROTOCOL_FORMAT_VERSION = "1"
DISCOVERY_BEACON_TYPE = "DISCOVER_BEACON"


class ErrorCode(StrEnum):

    UNBOUND = "ERR_UNBOUND"
    AUTH_FAILED = "ERR_AUTH_FAILED"
    REPLAY = "ERR_REPLAY"
    INVALID_TASK = "ERR_INVALID_TASK"
    DISK_FULL = "ERR_DISK_FULL"
    HASH_MISMATCH = "ERR_HASH_MISMATCH"
    INVALID_PATH = "ERR_INVALID_PATH"
    TIMEOUT = "ERR_TIMEOUT"
    INTERNAL = "ERR_INTERNAL"


def make_envelope(
    *,
    message_type: str,
    msg_id: str,
    nonce: str,
    sender: str,
    recipient: str,
    payload: dict[str, Any],
    auth: dict[str, str] | None = None,
) -> dict[str, Any]:
    return {
        "v": PROTOCOL_FORMAT_VERSION,
        "type": message_type,
        "msg_id": msg_id,
        "nonce": nonce,
        "from": sender,
        "to": recipient,
        "auth": auth,
        "payload": payload,
    }
