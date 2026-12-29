import json
import unittest

from classguard.core.discovery import (
    pack_discovery_beacon,
    parse_discovery_beacon,
)
from classguard.core.protocol import (
    DISCOVERY_BEACON_TYPE,
    PROTOCOL_FORMAT_VERSION,
    make_envelope,
)


class DiscoveryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.packet = pack_discovery_beacon(
            teacher_id="teacher-1",
            ws_port=8765,
            nonce="nonce-1",
        )

    def test_pack_creates_shared_envelope_without_ip(self) -> None:
        envelope = json.loads(self.packet)

        self.assertEqual(envelope["v"], PROTOCOL_FORMAT_VERSION)
        self.assertEqual(envelope["type"], DISCOVERY_BEACON_TYPE)
        self.assertIsInstance(envelope["ts"], int)
        self.assertEqual(envelope["from"], "teacher-1")
        self.assertEqual(envelope["to"], "*")
        self.assertIsNone(envelope["auth"])
        self.assertEqual(
            envelope["payload"],
            {"ws_port": 8765},
        )
        self.assertNotIn("teacher_id", envelope["payload"])
        self.assertNotIn("nonce", envelope["payload"])
        self.assertNotIn("ip", envelope)

    def test_parse_round_trip_uses_sender_ip(self) -> None:
        beacon = parse_discovery_beacon(self.packet, "192.168.1.20")

        self.assertIsNotNone(beacon)
        self.assertEqual(beacon["teacher_id"], "teacher-1")
        self.assertEqual(beacon["ws_port"], 8765)
        self.assertEqual(beacon["ip"], "192.168.1.20")

    def test_pack_rejects_invalid_values(self) -> None:
        invalid_calls = (
            ("", 8765, "nonce-1"),
            ("teacher-1", 8765, ""),
            ("teacher-1", 0, "nonce-1"),
            ("teacher-1", 65536, "nonce-1"),
            ("teacher-1", True, "nonce-1"),
            ("teacher-1", 8765.5, "nonce-1"),
        )
        for args in invalid_calls:
            with self.subTest(args=args), self.assertRaises(ValueError):
                pack_discovery_beacon(*args)

    def test_pack_accepts_port_boundaries(self) -> None:
        for port in (1, 65535):
            with self.subTest(port=port):
                packet = pack_discovery_beacon("teacher-1", port, "nonce-1")
                beacon = parse_discovery_beacon(packet, "127.0.0.1")
                self.assertIsNotNone(beacon)
                self.assertEqual(beacon["ws_port"], port)

    def test_make_envelope_adds_timestamp_and_optional_connection_fields(self) -> None:
        base = {
            "message_type": "HELLO",
            "msg_id": "message-1",
            "nonce": "nonce-1",
            "sender": "agent-1",
            "recipient": "teacher-1",
            "payload": {},
        }

        handshake = make_envelope(**base, ts=123)
        session_message = make_envelope(
            **base,
            ts=123,
            conn_id="connection-1",
            seq=1,
        )

        self.assertEqual(handshake["ts"], 123)
        self.assertNotIn("conn_id", handshake)
        self.assertNotIn("seq", handshake)
        self.assertEqual(session_message["conn_id"], "connection-1")
        self.assertEqual(session_message["seq"], 1)

    def test_make_envelope_requires_connection_fields_together(self) -> None:
        with self.assertRaises(ValueError):
            make_envelope(
                message_type="HEARTBEAT",
                msg_id="message-1",
                nonce="nonce-1",
                sender="agent-1",
                recipient="teacher-1",
                payload={},
                conn_id="connection-1",
            )

    def test_parse_rejects_invalid_utf8_json_and_non_objects(self) -> None:
        invalid_packets = (
            b"\xff",
            b"{not-json}",
            b"[]",
            b'"json string"',
        )
        for packet in invalid_packets:
            with self.subTest(packet=packet):
                self.assertIsNone(parse_discovery_beacon(packet, "127.0.0.1"))

    def test_parse_rejects_missing_envelope_field(self) -> None:
        envelope = json.loads(self.packet)
        del envelope["auth"]

        self.assertIsNone(self.parse_envelope(envelope))

    def test_parse_rejects_wrong_version_or_type(self) -> None:
        for field, value in (("v", "2"), ("type", "OTHER")):
            with self.subTest(field=field):
                envelope = json.loads(self.packet)
                envelope[field] = value
                self.assertIsNone(self.parse_envelope(envelope))

    def test_parse_rejects_bad_auth(self) -> None:
        envelope = json.loads(self.packet)
        envelope["auth"] = {"key_id": "teacher-key"}

        self.assertIsNone(self.parse_envelope(envelope))

    def test_parse_rejects_beacon_connection_fields(self) -> None:
        for field, value in (("conn_id", "connection-1"), ("seq", 1)):
            with self.subTest(field=field):
                envelope = json.loads(self.packet)
                envelope[field] = value
                self.assertIsNone(self.parse_envelope(envelope))

    def test_parse_rejects_invalid_payload_or_port(self) -> None:
        invalid_payloads = (
            {},
            {"teacher_id": "teacher-1", "ws_port": 8765},
            {"nonce": "nonce-1", "ws_port": 8765},
            {"ws_port": True},
            {"ws_port": 0},
            {"ws_port": 65536},
        )
        for payload in invalid_payloads:
            with self.subTest(payload=payload):
                envelope = json.loads(self.packet)
                envelope["payload"] = payload
                self.assertIsNone(self.parse_envelope(envelope))

    def test_parse_rejects_oversized_json_integer(self) -> None:
        packet = (
            b'{"v":"1","type":"DISCOVER_BEACON","msg_id":"x",'
            b'"nonce":"x","from":"x","to":"*","auth":null,'
            b'"payload":{"ws_port":'
            + b"9" * 5000
            + b"}}"
        )

        self.assertIsNone(parse_discovery_beacon(packet, "127.0.0.1"))

    def test_parse_rejects_deeply_nested_json(self) -> None:
        packet = b"[" * 20000 + b"0" + b"]" * 20000

        self.assertIsNone(parse_discovery_beacon(packet, "127.0.0.1"))

    @staticmethod
    def parse_envelope(envelope: dict) -> dict | None:
        packet = json.dumps(envelope).encode("utf-8")
        return parse_discovery_beacon(packet, "127.0.0.1")


if __name__ == "__main__":
    unittest.main()
