import time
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
    ts: int | None = None,
    conn_id: str | None = None,
    seq: int | None = None,
) -> dict[str, Any]:
    if ts is not None and (isinstance(ts, bool) or not isinstance(ts, int)):
        raise ValueError("ts must be an integer")
    if (conn_id is None) != (seq is None):
        raise ValueError("conn_id and seq must be provided together")
    if conn_id is not None and (not isinstance(conn_id, str) or not conn_id):
        raise ValueError("conn_id must be a non-empty string")
    if seq is not None and (
        isinstance(seq, bool) or not isinstance(seq, int) or seq < 1
    ):
        raise ValueError("seq must be a positive integer")

    envelope = {
        "v": PROTOCOL_FORMAT_VERSION,
        "type": message_type,
        "msg_id": msg_id,
        "ts": int(time.time()) if ts is None else ts,
        "nonce": nonce,
        "from": sender,
        "to": recipient,
        "auth": auth,
        "payload": payload,
    }
    if conn_id is not None and seq is not None:
        envelope["conn_id"] = conn_id
        envelope["seq"] = seq
    return envelope
