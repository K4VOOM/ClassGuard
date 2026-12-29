import tempfile
import unittest
from pathlib import Path
from uuid import uuid4

from classguard.core.crypto import (
    load_private_key,
    load_public_key,
    public_key_bytes,
)
from classguard.core.keygen import generate_agent_keys, generate_teacher_keys


class KeygenTests(unittest.TestCase):
    def test_teacher_keygen_creates_private_pem_and_raw_public_key(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            private_path, public_path = generate_teacher_keys(Path(temp_dir))

            private_key = load_private_key(private_path)
            public_key = load_public_key(public_path.read_bytes())

            self.assertEqual(private_path.name, "teacher_private.pem")
            self.assertEqual(public_path.name, "teacher_public.raw")
            self.assertEqual(
                public_key_bytes(private_key.public_key()),
                public_key_bytes(public_key),
            )

    def test_agent_keygen_uses_device_uuid_as_public_key_filename(self) -> None:
        device_uuid = str(uuid4())
        with tempfile.TemporaryDirectory() as temp_dir:
            private_path, public_path = generate_agent_keys(
                Path(temp_dir),
                device_uuid,
            )

            private_key = load_private_key(private_path)
            public_key = load_public_key(public_path.read_bytes())

            self.assertEqual(private_path.name, "agent_private.pem")
            self.assertEqual(public_path.name, f"{device_uuid}.pub")
            self.assertEqual(
                public_key_bytes(private_key.public_key()),
                public_key_bytes(public_key),
            )

    def test_keygen_refuses_existing_files_without_overwriting(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            private_path, public_path = generate_teacher_keys(Path(temp_dir))
            private_data = private_path.read_bytes()
            public_data = public_path.read_bytes()

            with self.assertRaises(FileExistsError):
                generate_teacher_keys(Path(temp_dir))

            self.assertEqual(private_path.read_bytes(), private_data)
            self.assertEqual(public_path.read_bytes(), public_data)

    def test_keygen_rolls_back_public_key_if_private_path_exists(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            output_dir = Path(temp_dir)
            private_path = output_dir / "teacher_private.pem"
            private_path.write_bytes(b"existing private key")

            with self.assertRaises(FileExistsError):
                generate_teacher_keys(output_dir)

            self.assertEqual(private_path.read_bytes(), b"existing private key")
            self.assertFalse((output_dir / "teacher_public.raw").exists())

    def test_agent_keygen_rejects_noncanonical_uuid(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            with self.assertRaisesRegex(ValueError, "canonical"):
                generate_agent_keys(Path(temp_dir), str(uuid4()).upper())


if __name__ == "__main__":
    unittest.main()
