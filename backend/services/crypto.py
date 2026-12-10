"""
Cryptographic Utilities for MFBAS
- AES-256-GCM encryption/decryption for biometric keystroke templates
- Postgres bytea hex serialization helpers
- SHA-256 password reset token hashing
- Password strength validation & HMAC challenge tokens
"""
import base64
import hashlib
import hmac
import json
import os
import re
import time
from typing import Any

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

AAD_CONTEXT = b"mfbas-keystroke-template-v1"
SESSION_AAD_CONTEXT = b"mfbas-keystroke-session-v1"
PASSWORD_REGEX = re.compile(r"^(?=.*[a-z])(?=.*[A-Z])(?=.*\d).{8,128}$")


def _load_aes_key(key_b64: str) -> bytes:
    """Decodes and validates a 32-byte base64 key for AES-256-GCM."""
    if not key_b64:
        raise ValueError("KEYSTROKE_ENC_KEY is not configured.")
    raw = base64.b64decode(key_b64)
    if len(raw) != 32:
        raise ValueError("KEYSTROKE_ENC_KEY must decode to exactly 32 bytes.")
    return raw


def encrypt_template(template: dict[str, Any], key_b64: str) -> tuple[bytes, bytes]:
    """
    Encrypts a keystroke template JSON payload using AES-256-GCM.
    Returns (12-byte random nonce, ciphertext + 16-byte GCM authentication tag).
    """
    key = _load_aes_key(key_b64)
    nonce = os.urandom(12)
    plaintext = json.dumps(template, separators=(",", ":"), sort_keys=True).encode("utf-8")
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, AAD_CONTEXT)
    return nonce, ciphertext


def decrypt_template(nonce: bytes, ciphertext: bytes, key_b64: str) -> dict[str, Any]:
    """Decrypts and verifies AES-256-GCM keystroke template bytes."""
    key = _load_aes_key(key_b64)
    plaintext = AESGCM(key).decrypt(nonce, ciphertext, AAD_CONTEXT)
    return json.loads(plaintext.decode("utf-8"))


def encrypt_session_payload(session_arrays: dict[str, Any], key_b64: str) -> bytes:
    """
    Encrypts per-position hold/press/release timing arrays using AES-256-GCM with AAD
    'mfbas-keystroke-session-v1'. Returns single bytea: 12-byte nonce + ciphertext+tag.
    """
    key = _load_aes_key(key_b64)
    nonce = os.urandom(12)
    plaintext = json.dumps(session_arrays, separators=(",", ":"), sort_keys=True).encode("utf-8")
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, SESSION_AAD_CONTEXT)
    return nonce + ciphertext


def decrypt_session_payload(packed: bytes, key_b64: str) -> dict[str, Any]:
    """Decrypts single bytea keystroke session payload (nonce + ciphertext+tag)."""
    if not packed or len(packed) < 28:
        raise ValueError("Invalid encrypted session payload.")
    key = _load_aes_key(key_b64)
    nonce, ciphertext = packed[:12], packed[12:]
    plaintext = AESGCM(key).decrypt(nonce, ciphertext, SESSION_AAD_CONTEXT)
    return json.loads(plaintext.decode("utf-8"))


def encode_pg_bytea(raw: bytes) -> str:
    """Encodes raw bytes as Postgres hex bytea literal (\\x...) for PostgREST."""
    return "\\x" + raw.hex()


def decode_pg_bytea(value: bytes | str) -> bytes:
    """Decodes Postgres hex bytea (\\x...), raw bytes, or base64 fallback."""
    if isinstance(value, (bytes, bytearray)):
        return bytes(value)
    if isinstance(value, str):
        if value.startswith("\\x") or value.startswith("0x"):
            return bytes.fromhex(value[2:])
        return base64.b64decode(value)
    raise TypeError("Unsupported bytea value type.")


def hash_token(raw_token: str) -> str:
    """Returns hex SHA-256 hash of a reset token (never store raw reset tokens)."""
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def validate_password_strength(password: str) -> bool:
    """Requires min 8 chars with at least 1 lowercase, 1 uppercase, and 1 digit."""
    return bool(isinstance(password, str) and PASSWORD_REGEX.match(password))


def create_signed_challenge(secret: str, ttl_seconds: int = 300) -> str:
    """Creates a stateless HMAC-signed anti-replay challenge nonce."""
    nonce_id = base64.urlsafe_b64encode(os.urandom(16)).decode("ascii").rstrip("=")
    expires_at = int(time.time()) + ttl_seconds
    payload = f"{nonce_id}.{expires_at}"
    sig = hmac.new(secret.encode("utf-8"), payload.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"{payload}.{sig}"


def verify_signed_challenge(token: str, secret: str) -> tuple[bool, str]:
    """Validates HMAC signature and expiry of a challenge nonce, returning (ok, nonce_id)."""
    if not token or not isinstance(token, str):
        return False, ""
    parts = token.split(".")
    if len(parts) != 3:
        return False, ""
    nonce_id, exp_str, sig = parts
    try:
        expires_at = int(exp_str)
    except ValueError:
        return False, ""

    if int(time.time()) > expires_at:
        return False, ""

    payload = f"{nonce_id}.{exp_str}"
    expected_sig = hmac.new(
        secret.encode("utf-8"), payload.encode("utf-8"), hashlib.sha256
    ).hexdigest()
    if not hmac.compare_digest(sig, expected_sig):
        return False, ""
    return True, nonce_id
