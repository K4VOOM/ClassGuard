import json
from typing import Any
from uuid import uuid4

from classguard.core.protocol import (
    DISCOVERY_BEACON_TYPE,
    PROTOCOL_FORMAT_VERSION,
    make_envelope,
)


def pack_discovery_beacon(
    teacher_id: str,
    ws_port: int,
    nonce: str,
) -> bytes:
    if not isinstance(teacher_id, str) or not teacher_id:
        raise ValueError("teacher_id must be a non-empty string")

    if not isinstance(nonce, str) or not nonce:
        raise ValueError("nonce must be a non-empty string")

    if (
        not isinstance(ws_port, int)
        or isinstance(ws_port, bool)
        or not 1 <= ws_port <= 65535
    ):
        raise ValueError("ws_port must be an integer from 1 to 65535")

    envelope = make_envelope(
        message_type=DISCOVERY_BEACON_TYPE,
        msg_id=str(uuid4()),
        nonce=nonce,
        sender=teacher_id,
        recipient="*",
        payload={
            "teacher_id": teacher_id,
            "ws_port": ws_port,
            "nonce": nonce,
        },
    )
    return json.dumps(
        envelope,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def parse_discovery_beacon(
    packet_bytes: bytes,
    sender_ip: str,
) -> dict[str, Any] | None:
    if not isinstance(packet_bytes, bytes):
        return None

    try:
        envelope = json.loads(packet_bytes.decode("utf-8"))
    except (ValueError, RecursionError):
        return None

    if not isinstance(envelope, dict):
        return None

    required_envelope_fields = {
        "v",
        "type",
        "msg_id",
        "nonce",
        "from",
        "to",
        "auth",
        "payload",
    }
    if not required_envelope_fields.issubset(envelope):
        return None

    if envelope["v"] != PROTOCOL_FORMAT_VERSION:
        return None
    if envelope["type"] != DISCOVERY_BEACON_TYPE or envelope["to"] != "*":
        return None
    if not isinstance(envelope["msg_id"], str) or not envelope["msg_id"]:
        return None
    if not isinstance(envelope["nonce"], str) or not envelope["nonce"]:
        return None
    if not isinstance(envelope["from"], str) or not envelope["from"]:
        return None

    auth = envelope["auth"]
    if auth is not None:
        if not isinstance(auth, dict):
            return None
        if not {"key_id", "sig"}.issubset(auth):
            return None
        if (
            not isinstance(auth["key_id"], str)
            or not auth["key_id"]
            or not isinstance(auth["sig"], str)
            or not auth["sig"]
        ):
            return None

    payload = envelope["payload"]
    if not isinstance(payload, dict):
        return None
    if not {"teacher_id", "ws_port", "nonce"}.issubset(payload):
        return None

    teacher_id = payload["teacher_id"]
    nonce = payload["nonce"]
    ws_port = payload["ws_port"]

    if not isinstance(teacher_id, str) or not teacher_id:
        return None
    if teacher_id != envelope["from"]:
        return None
    if not isinstance(nonce, str) or not nonce:
        return None
    if nonce != envelope["nonce"]:
        return None
    if (
        not isinstance(ws_port, int)
        or isinstance(ws_port, bool)
        or not 1 <= ws_port <= 65535
    ):
        return None

    return {
        "v": envelope["v"],
        "type": envelope["type"],
        "msg_id": envelope["msg_id"],
        "nonce": nonce,
        "teacher_id": teacher_id,
        "ws_port": ws_port,
        "to": envelope["to"],
        "auth": auth,
        "payload": payload,
        "ip": sender_ip,
    }
