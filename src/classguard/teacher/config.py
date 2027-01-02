import json
import os
from dataclasses import dataclass
from pathlib import Path


class ConfigError(ValueError):
    """Raised when the teacher configuration is missing or invalid."""


@dataclass(frozen=True)
class TeacherConfig:
    teacher_id: str
    ws_port: int
    private_key_path: Path
    agent_public_keys_dir: Path


def default_config_path() -> Path:
    local_app_data = os.environ.get("LOCALAPPDATA")
    if not local_app_data:
        raise ConfigError(
            "LOCALAPPDATA is not set; pass an explicit teacher config path",
        )
    return Path(local_app_data) / "ClassGuard" / "teacher.json"


def load_config(path: Path | str | None = None) -> TeacherConfig:
    config_path = Path(path) if path is not None else default_config_path()
    try:
        raw = config_path.read_text(encoding="utf-8-sig")
    except (OSError, UnicodeError) as exc:
        raise ConfigError(f"Cannot read teacher config {config_path}: {exc}") from exc

    try:
        data = json.loads(raw)
    except (json.JSONDecodeError, RecursionError) as exc:
        raise ConfigError(
            f"Teacher config {config_path} contains invalid JSON",
        ) from exc

    if not isinstance(data, dict):
        raise ConfigError("Teacher config must be a JSON object")

    required = (
        "teacher_id",
        "ws_port",
        "private_key_path",
        "agent_public_keys_dir",
    )
    missing = [field for field in required if field not in data]
    if missing:
        raise ConfigError(
            "Teacher config is missing required field(s): " + ", ".join(missing),
        )

    teacher_id = data["teacher_id"]
    if not isinstance(teacher_id, str) or not teacher_id.strip():
        raise ConfigError("teacher_id must be a non-empty string")

    ws_port = data["ws_port"]
    if (
            isinstance(ws_port, bool)
            or not isinstance(ws_port, int)
            or not 1 <= ws_port <= 65535
    ):
        raise ConfigError("ws_port must be an integer between 1 and 65535")

    private_key_path = _config_path_field(data, "private_key_path")
    agent_public_keys_dir = _config_path_field(data, "agent_public_keys_dir")
    return TeacherConfig(
        teacher_id=teacher_id,
        ws_port=ws_port,
        private_key_path=private_key_path,
        agent_public_keys_dir=agent_public_keys_dir,
    )


def _config_path_field(data: dict[str, object], name: str) -> Path:
    value = data[name]
    if not isinstance(value, str) or not value.strip():
        raise ConfigError(f"{name} must be a non-empty path string")
    return Path(value)
