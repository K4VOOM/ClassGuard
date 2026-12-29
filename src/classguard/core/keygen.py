import argparse
from collections.abc import Sequence
from pathlib import Path
from uuid import UUID

from classguard.core.crypto import (
    generate_key_pair,
    public_key_bytes,
    save_private_key,
)


def _generate_key_files(
    output_dir: Path,
    *,
    private_filename: str,
    public_filename: str,
) -> tuple[Path, Path]:
    private_path = output_dir / private_filename
    public_path = output_dir / public_filename
    private_key, public_key = generate_key_pair()
    public_created = False

    try:
        output_dir.mkdir(parents=True, exist_ok=True)
        with public_path.open("xb") as public_file:
            public_created = True
            public_file.write(public_key_bytes(public_key))
        save_private_key(private_key, private_path)
    except (OSError, ValueError):
        if public_created:
            public_path.unlink(missing_ok=True)
        raise

    return private_path, public_path


def generate_teacher_keys(output_dir: Path) -> tuple[Path, Path]:
    return _generate_key_files(
        output_dir,
        private_filename="teacher_private.pem",
        public_filename="teacher_public.raw",
    )


def generate_agent_keys(
    output_dir: Path,
    device_uuid: str,
) -> tuple[Path, Path]:
    try:
        canonical_uuid = str(UUID(device_uuid))
    except ValueError as exc:
        raise ValueError(f"Invalid device UUID: {device_uuid}") from exc
    if canonical_uuid != device_uuid:
        raise ValueError("device_uuid must use canonical lowercase UUID format")

    return _generate_key_files(
        output_dir,
        private_filename="agent_private.pem",
        public_filename=f"{device_uuid}.pub",
    )


def main(argv: Sequence[str] | None = None) -> None:
    parser = argparse.ArgumentParser(
        description="Generate ClassGuard Ed25519 keys without overwriting existing "
                    "files",
    )
    commands = parser.add_subparsers(dest="role", required=True)
    teacher = commands.add_parser("teacher", help="Generate the teacher key pair")
    teacher.add_argument("--output-dir", required=True, type=Path)
    agent = commands.add_parser("agent", help="Generate one agent key pair")
    agent.add_argument("--output-dir", required=True, type=Path)
    agent.add_argument("--device-uuid", required=True)
    args = parser.parse_args(argv)

    try:
        if args.role == "teacher":
            private_path, public_path = generate_teacher_keys(args.output_dir)
        else:
            private_path, public_path = generate_agent_keys(
                args.output_dir,
                args.device_uuid,
            )
    except (OSError, ValueError) as exc:
        parser.error(str(exc))

    print(f"Private key: {private_path}")
    print(f"Public key: {public_path}")


if __name__ == "__main__":
    main()
