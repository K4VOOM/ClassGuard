import hashlib
import json
import os
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)


def generate_key_pair() -> tuple[Ed25519PrivateKey, Ed25519PublicKey]:
    private_key = Ed25519PrivateKey.generate()
    return private_key, private_key.public_key()


def serialize_private_key(private_key: Ed25519PrivateKey) -> bytes:
    return private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )


def deserialize_private_key(private_key_data: bytes) -> Ed25519PrivateKey:
    key = serialization.load_pem_private_key(private_key_data, password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("Private key is not Ed25519")
    return key


def save_private_key(private_key: Ed25519PrivateKey, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    file_descriptor = os.open(
        path,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL,
        0o600,
    )
    try:
        with os.fdopen(file_descriptor, "wb") as key_file:
            key_file.write(serialize_private_key(private_key))
        if os.name != "nt":
            os.chmod(path, 0o600)
    except OSError:
        path.unlink(missing_ok=True)
        raise


def load_private_key(path: Path) -> Ed25519PrivateKey:
    if os.name != "nt":
        os.chmod(path, 0o600)
    return deserialize_private_key(path.read_bytes())


def public_key_bytes(public_key: Ed25519PublicKey) -> bytes:
    return public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )


def load_public_key(data: bytes) -> Ed25519PublicKey:
    return Ed25519PublicKey.from_public_bytes(data)


def key_id(public_key: Ed25519PublicKey) -> str:
    return hashlib.sha256(public_key_bytes(public_key)).hexdigest()


def canonical_json(envelope: dict[str, Any]) -> bytes:
    auth = envelope.get("auth")
    if not isinstance(auth, dict) or not isinstance(auth.get("sig"), str):
        raise ValueError("envelope auth must contain a signature")

    unsigned = dict(envelope)
    unsigned_auth = dict(auth)
    del unsigned_auth["sig"]
    unsigned["auth"] = unsigned_auth
    return json.dumps(
        unsigned,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def sign_envelope(
    envelope: dict[str, Any],
    private_key: Ed25519PrivateKey,
) -> dict[str, Any]:
    signed = dict(envelope)
    signed["auth"] = {
        "key_id": key_id(private_key.public_key()),
        "sig": "",
    }
    signature = private_key.sign(canonical_json(signed))
    signed["auth"]["sig"] = signature.hex()
    return signed


def verify_envelope(
    envelope: dict[str, Any],
    public_key: Ed25519PublicKey,
    *,
    expected_key_id: str | None = None,
) -> bool:
    if not isinstance(envelope, dict):
        return False

    auth = envelope.get("auth")
    if not isinstance(auth, dict):
        return False

    claimed_key_id = auth.get("key_id")
    signature = auth.get("sig")
    actual_key_id = key_id(public_key)
    if (
            not isinstance(claimed_key_id, str)
            or claimed_key_id != actual_key_id
            or (expected_key_id is not None and claimed_key_id != expected_key_id)
            or not isinstance(signature, str)
    ):
        return False

    try:
        signature_bytes = bytes.fromhex(signature)
        public_key.verify(signature_bytes, canonical_json(envelope))
    except (InvalidSignature, ValueError, TypeError, UnicodeError, RecursionError):
        return False
    return True
