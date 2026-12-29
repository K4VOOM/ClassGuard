import time
from enum import StrEnum
from typing import Any


DISCOVERY_PORT = 48555
PROTOCOL_FORMAT_VERSION = "1"
DISCOVERY_BEACON_TYPE = "DISCOVER_BEACON"


def _is_nonce(value: object) -> bool:
    if not isinstance(value, str) or len(value) != 64:
        return False
    try:
        return len(bytes.fromhex(value)) == 32
    except ValueError:
        return False


def _is_handshake_envelope(
    envelope: dict[str, Any],
    *,
    message_type: str,
    sender: str,
    recipient: str,
) -> bool:
    timestamp = envelope.get("ts")
    return (
            envelope.get("v") == PROTOCOL_FORMAT_VERSION
            and envelope.get("type") == message_type
            and isinstance(envelope.get("msg_id"), str)
            and bool(envelope["msg_id"])
            and isinstance(timestamp, int)
            and not isinstance(timestamp, bool)
            and isinstance(envelope.get("nonce"), str)
            and bool(envelope["nonce"])
            and envelope.get("from") == sender
            and envelope.get("to") == recipient
            and isinstance(envelope.get("auth"), dict)
            and isinstance(envelope.get("payload"), dict)
            and "conn_id" not in envelope
            and "seq" not in envelope
    )


def _is_session_envelope(
    envelope: dict[str, Any],
    *,
    message_type: str,
    sender: str,
    recipient: str,
    conn_id: str,
    seq: int,
) -> bool:
    timestamp = envelope.get("ts")
    actual_seq = envelope.get("seq")
    return (
            envelope.get("v") == PROTOCOL_FORMAT_VERSION
            and envelope.get("type") == message_type
            and isinstance(envelope.get("msg_id"), str)
            and bool(envelope["msg_id"])
            and isinstance(timestamp, int)
            and not isinstance(timestamp, bool)
            and isinstance(envelope.get("nonce"), str)
            and bool(envelope["nonce"])
            and envelope.get("from") == sender
            and envelope.get("to") == recipient
            and isinstance(envelope.get("auth"), dict)
            and isinstance(envelope.get("payload"), dict)
            and envelope.get("conn_id") == conn_id
            and isinstance(actual_seq, int)
            and not isinstance(actual_seq, bool)
            and actual_seq == seq
    )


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
