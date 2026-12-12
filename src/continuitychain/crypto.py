"""
Cryptographic Trust Engine
SHA-256 hashing + Ed25519 digital signatures
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any, Dict, Optional, Tuple, Union

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.exceptions import InvalidSignature


def sha256_file(file_path: Union[str, Path]) -> str:
    """Compute SHA-256 hash of a file. Returns hex digest."""
    path = Path(file_path)
    if not path.is_file():
        raise FileNotFoundError(f"Asset not found: {path}")
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            h.update(chunk)
    return h.hexdigest()


def sha256_bytes(data: bytes) -> str:
    """Compute SHA-256 of raw bytes."""
    return hashlib.sha256(data).hexdigest()


def sha256_json_canonical(obj: Dict[str, Any]) -> str:
    """
    Canonical JSON serialization then SHA-256.
    Keys sorted, no whitespace, UTF-8.
    """
    canonical = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return sha256_bytes(canonical.encode("utf-8"))


def generate_keypair() -> Tuple[Ed25519PrivateKey, Ed25519PublicKey]:
    """Generate a new Ed25519 key pair."""
    private_key = Ed25519PrivateKey.generate()
    public_key = private_key.public_key()
    return private_key, public_key


def serialize_private_key(private_key: Ed25519PrivateKey, password: Optional[bytes] = None) -> bytes:
    """Serialize private key to PEM (optionally encrypted)."""
    encryption = (
        serialization.BestAvailableEncryption(password)
        if password
        else serialization.NoEncryption()
    )
    return private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=encryption,
    )


def serialize_public_key(public_key: Ed25519PublicKey) -> bytes:
    """Serialize public key to PEM."""
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def load_private_key(pem_data: bytes, password: Optional[bytes] = None) -> Ed25519PrivateKey:
    """Load private key from PEM."""
    return serialization.load_pem_private_key(pem_data, password=password)


def load_public_key(pem_data: bytes) -> Ed25519PublicKey:
    """Load public key from PEM."""
    return serialization.load_pem_public_key(pem_data)


def public_key_fingerprint(public_key: Ed25519PublicKey) -> str:
    """SHA-256 fingerprint of the public key (hex)."""
    raw = public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return sha256_bytes(raw)


def sign_manifest(manifest_without_sig: Dict[str, Any], private_key: Ed25519PrivateKey) -> str:
    """
    Sign the canonical form of the manifest (excluding signature field).
    Returns hex-encoded signature.
    """
    payload = json.dumps(
        manifest_without_sig, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    signature = private_key.sign(payload)
    return signature.hex()


def verify_signature(
    manifest_without_sig: Dict[str, Any],
    signature_hex: str,
    public_key: Ed25519PublicKey,
) -> bool:
    """Verify Ed25519 signature over canonical manifest payload."""
    try:
        payload = json.dumps(
            manifest_without_sig, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        ).encode("utf-8")
        public_key.verify(bytes.fromhex(signature_hex), payload)
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


def key_id_from_public(public_key: Ed25519PublicKey) -> str:
    """Generate a short key ID from public key fingerprint."""
    fp = public_key_fingerprint(public_key)
    return f"key-{fp[:16]}"