import os
import tempfile
import unittest
from pathlib import Path

from classguard.core.crypto import (
    canonical_json,
    deserialize_private_key,
    generate_key_pair,
    key_id,
    load_private_key,
    load_public_key,
    public_key_bytes,
    save_private_key,
    serialize_private_key,
    sign_envelope,
    verify_envelope,
)
from classguard.core.protocol import make_envelope


class CryptoTests(unittest.TestCase):
    def setUp(self) -> None:
        self.private_key, self.public_key = generate_key_pair()
        self.envelope = make_envelope(
            message_type="HEARTBEAT",
            msg_id="message-1",
            nonce="nonce-1",
            sender="agent-1",
            recipient="teacher-1",
            payload={"status": "online", "label": "Учень"},
        )

    def test_sign_and_verify_canonical_envelope(self) -> None:
        signed = sign_envelope(self.envelope, self.private_key)

        self.assertTrue(verify_envelope(signed, self.public_key))
        self.assertEqual(signed["auth"]["key_id"], key_id(self.public_key))
        self.assertTrue(
            verify_envelope(
                signed,
                self.public_key,
                expected_key_id=key_id(self.public_key),
            ),
        )

    def test_one_character_payload_change_invalidates_signature(self) -> None:
        signed = sign_envelope(self.envelope, self.private_key)
        changed = dict(signed)
        changed["payload"] = dict(signed["payload"])
        changed["payload"]["label"] = "Учень!"

        self.assertFalse(verify_envelope(changed, self.public_key))

    def test_signature_from_another_key_does_not_verify(self) -> None:
        signed = sign_envelope(self.envelope, self.private_key)
        _, foreign_public_key = generate_key_pair()

        self.assertFalse(verify_envelope(signed, foreign_public_key))
        self.assertFalse(
            verify_envelope(
                signed,
                self.public_key,
                expected_key_id="foreign-key",
            ),
        )

    def test_private_and_public_keys_round_trip(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / "keys" / "agent_ed25519_private.pem"
            save_private_key(self.private_key, path)
            private_key = load_private_key(path)
            if os.name != "nt":
                self.assertEqual(path.stat().st_mode & 0o777, 0o600)

        public_key = load_public_key(public_key_bytes(self.public_key))
        signed = sign_envelope(self.envelope, private_key)

        self.assertTrue(verify_envelope(signed, public_key))
        restored_key = deserialize_private_key(serialize_private_key(private_key))
        self.assertEqual(
            public_key_bytes(restored_key.public_key()),
            public_key_bytes(private_key.public_key()),
        )

    def test_saving_existing_private_key_does_not_overwrite_it(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / "teacher_ed25519_private.pem"
            save_private_key(self.private_key, path)
            original_data = path.read_bytes()
            foreign_private_key, _ = generate_key_pair()

            with self.assertRaises(FileExistsError):
                save_private_key(foreign_private_key, path)

            self.assertEqual(path.read_bytes(), original_data)
            loaded = load_private_key(path)
            self.assertTrue(
                verify_envelope(
                    sign_envelope(self.envelope, loaded),
                    self.public_key,
                ),
            )

    @unittest.skipIf(os.name == "nt", "POSIX mode bits aren't Windows ACLs")
    def test_loading_read_only_private_key_does_not_change_permissions(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / "read_only_private.pem"
            save_private_key(self.private_key, path)
            path.chmod(0o400)

            loaded = load_private_key(path)

            self.assertEqual(path.stat().st_mode & 0o777, 0o400)
            self.assertEqual(
                public_key_bytes(loaded.public_key()),
                public_key_bytes(self.public_key),
            )

    def test_canonical_json_omits_only_the_signature(self) -> None:
        signed = sign_envelope(self.envelope, self.private_key)
        canonical = canonical_json(signed).decode("utf-8")

        self.assertIn('"key_id"', canonical)
        self.assertNotIn(signed["auth"]["sig"], canonical)
        self.assertIn("Учень", canonical)


if __name__ == "__main__":
    unittest.main()
