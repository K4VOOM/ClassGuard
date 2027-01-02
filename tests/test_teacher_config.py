import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from classguard.teacher.config import (
    ConfigError,
    TeacherConfig,
    default_config_path,
    load_config,
)


class TeacherConfigTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.config_path = Path(self.temp_dir.name) / "teacher.json"
        self.config_data = {
            "teacher_id": "teacher-1",
            "ws_port": 8765,
            "private_key_path": "keys/teacher_private.pem",
            "agent_public_keys_dir": "keys/agents",
        }

    def tearDown(self) -> None:
        self.temp_dir.cleanup()

    def _write_config(self, value: object) -> None:
        self.config_path.write_text(json.dumps(value), encoding="utf-8")

    def test_loads_valid_config(self) -> None:
        self._write_config(self.config_data)

        config = load_config(self.config_path)

        self.assertEqual(
            config,
            TeacherConfig(
                teacher_id="teacher-1",
                ws_port=8765,
                private_key_path=Path("keys/teacher_private.pem"),
                agent_public_keys_dir=Path("keys/agents"),
            ),
        )

    def test_loads_utf8_config_with_bom(self) -> None:
        self.config_path.write_text(
            json.dumps(self.config_data),
            encoding="utf-8-sig",
        )

        config = load_config(self.config_path)

        self.assertEqual(config.teacher_id, "teacher-1")

    def test_default_path_uses_local_app_data(self) -> None:
        with patch.dict(
                os.environ,
                {"LOCALAPPDATA": r"C:\Users\Teacher\AppData\Local"},
        ):
            self.assertEqual(
                default_config_path(),
                Path(r"C:\Users\Teacher\AppData\Local")
                / "ClassGuard"
                / "teacher.json",
            )

    def test_load_config_without_path_uses_local_app_data(self) -> None:
        local_app_data = Path(self.temp_dir.name)
        config_path = local_app_data / "ClassGuard" / "teacher.json"
        config_path.parent.mkdir()
        config_path.write_text(json.dumps(self.config_data), encoding="utf-8")

        with patch.dict(os.environ, {"LOCALAPPDATA": str(local_app_data)}):
            config = load_config()

        self.assertEqual(config.teacher_id, "teacher-1")

    def test_missing_local_app_data_is_a_config_error(self) -> None:
        with patch.dict(os.environ, {}, clear=True):
            with self.assertRaisesRegex(ConfigError, "LOCALAPPDATA"):
                default_config_path()

    def test_missing_config_file_is_a_config_error(self) -> None:
        with self.assertRaisesRegex(ConfigError, "Cannot read teacher config"):
            load_config(self.config_path)

    def test_invalid_json_is_a_config_error(self) -> None:
        self.config_path.write_text("{", encoding="utf-8")

        with self.assertRaisesRegex(ConfigError, "invalid JSON"):
            load_config(self.config_path)

    def test_invalid_utf8_is_a_config_error(self) -> None:
        self.config_path.write_bytes(b"\xff")

        with self.assertRaisesRegex(ConfigError, "Cannot read teacher config"):
            load_config(self.config_path)

    def test_non_object_json_is_a_config_error(self) -> None:
        self._write_config([])

        with self.assertRaisesRegex(ConfigError, "JSON object"):
            load_config(self.config_path)

    def test_missing_required_field_is_a_config_error(self) -> None:
        del self.config_data["private_key_path"]
        self._write_config(self.config_data)

        with self.assertRaisesRegex(ConfigError, "private_key_path"):
            load_config(self.config_path)

    def test_invalid_ports_are_config_errors(self) -> None:
        for port in (0, 65536, True, 8765.0, "8765"):
            with self.subTest(port=port):
                self._write_config({**self.config_data, "ws_port": port})
                with self.assertRaisesRegex(ConfigError, "ws_port"):
                    load_config(self.config_path)

    def test_empty_identity_or_paths_are_config_errors(self) -> None:
        for field, value in (
                ("teacher_id", ""),
                ("private_key_path", " "),
                ("agent_public_keys_dir", None),
        ):
            with self.subTest(field=field):
                self._write_config({**self.config_data, field: value})
                with self.assertRaisesRegex(ConfigError, field):
                    load_config(self.config_path)


if __name__ == "__main__":
    unittest.main()
