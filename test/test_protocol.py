import json

import pytest

from common.protocol import (
    APP_NAME,
    DEFAULT_PORT,
    MAX_PACKET_SIZE,
    PROTOCOL_VERSION,
    build_discovery_packet,
    parse_discovery_packet,
)


def _encode(payload: object) -> bytes:
    return json.dumps(payload).encode("utf-8")


def test_roundtrip_default_port() -> None:
    raw = build_discovery_packet("10-A", ts=1_700_000_000)

    assert parse_discovery_packet(raw) == {
        "app": APP_NAME,
        "proto": PROTOCOL_VERSION,
        "class_id": "10-A",
        "port": DEFAULT_PORT,
        "ts": 1_700_000_000,
    }


def test_class_id_allows_ascii_technical_code() -> None:
    raw = build_discovery_packet("Room-10_A.1", ts=1_700_000_000)
    parsed = parse_discovery_packet(raw)

    assert parsed is not None
    assert parsed["class_id"] == "Room-10_A.1"


def test_class_id_allows_64_characters() -> None:
    class_id = "A" * 64
    raw = build_discovery_packet(class_id, ts=1_700_000_000)

    assert parse_discovery_packet(raw)["class_id"] == class_id


@pytest.mark.parametrize(
    "bad_class_id",
    ["", "   ", " 10-A", "10-A ", "\t10-A", "10-A\n", "Room 10 A", "Café-10", "10/A", "A" * 65],
)
def test_build_rejects_invalid_class_id(bad_class_id: str) -> None:
    with pytest.raises(ValueError):
        build_discovery_packet(bad_class_id, ts=1_700_000_000)


@pytest.mark.parametrize("bad_port", [0, -1, 65536, True, False, 45454.0])
def test_build_rejects_invalid_port(bad_port: object) -> None:
    with pytest.raises(ValueError):
        build_discovery_packet("10-A", port=bad_port, ts=1_700_000_000)  # type: ignore[arg-type]


@pytest.mark.parametrize("bad_ts", [-1, True, False, 10.5])
def test_build_rejects_invalid_ts(bad_ts: object) -> None:
    with pytest.raises(ValueError):
        build_discovery_packet("10-A", ts=bad_ts)  # type: ignore[arg-type]


def test_build_rejects_oversized_packet() -> None:
    with pytest.raises(ValueError):
        build_discovery_packet("A" * MAX_PACKET_SIZE, ts=1_700_000_000)


@pytest.mark.parametrize(
    "raw",
    [
        b"\xff\xfe",
        b"not json",
        b"[]",
        b"123",
        b"null",
        b"x" * (MAX_PACKET_SIZE + 1),
    ],
)
def test_parse_rejects_corrupt_or_oversized_bytes(raw: bytes) -> None:
    assert parse_discovery_packet(raw) is None


@pytest.mark.parametrize(
    "payload",
    [
        {
            "app": "OtherApp",
            "proto": PROTOCOL_VERSION,
            "class_id": "10-A",
            "port": DEFAULT_PORT,
            "ts": 100,
        },
        {
            "app": APP_NAME,
            "proto": True,
            "class_id": "10-A",
            "port": DEFAULT_PORT,
            "ts": 100,
        },
        {
            "app": APP_NAME,
            "proto": PROTOCOL_VERSION + 1,
            "class_id": "10-A",
            "port": DEFAULT_PORT,
            "ts": 100,
        },
        {
            "app": APP_NAME,
            "proto": PROTOCOL_VERSION,
            "class_id": " 10-A",
            "port": DEFAULT_PORT,
            "ts": 100,
        },
        {
            "app": APP_NAME,
            "proto": PROTOCOL_VERSION,
            "class_id": "10-A ",
            "port": DEFAULT_PORT,
            "ts": 100,
        },
        {
            "app": APP_NAME,
            "proto": PROTOCOL_VERSION,
            "class_id": "Room 10 A",
            "port": DEFAULT_PORT,
            "ts": 100,
        },
        {
            "app": APP_NAME,
            "proto": PROTOCOL_VERSION,
            "class_id": "Café-10",
            "port": DEFAULT_PORT,
            "ts": 100,
        },
        {
            "app": APP_NAME,
            "proto": PROTOCOL_VERSION,
            "class_id": "A" * 65,
            "port": DEFAULT_PORT,
            "ts": 100,
        },
        {
            "app": APP_NAME,
            "proto": PROTOCOL_VERSION,
            "class_id": "10-A",
            "port": True,
            "ts": 100,
        },
        {
            "app": APP_NAME,
            "proto": PROTOCOL_VERSION,
            "class_id": "10-A",
            "port": 45454.0,
            "ts": 100,
        },
        {
            "app": APP_NAME,
            "proto": PROTOCOL_VERSION,
            "class_id": "10-A",
            "port": 70000,
            "ts": 100,
        },
        {
            "app": APP_NAME,
            "proto": PROTOCOL_VERSION,
            "class_id": "10-A",
            "port": DEFAULT_PORT,
            "ts": -5,
        },
        {
            "app": APP_NAME,
            "proto": PROTOCOL_VERSION,
            "class_id": "10-A",
            "port": DEFAULT_PORT,
        },
        {
            "app": APP_NAME,
            "proto": PROTOCOL_VERSION,
            "class_id": "10-A",
            "port": DEFAULT_PORT,
            "ts": 100,
            "extra": 1,
        },
    ],
)
def test_parse_rejects_invalid_payloads(payload: dict) -> None:
    assert parse_discovery_packet(_encode(payload)) is None
