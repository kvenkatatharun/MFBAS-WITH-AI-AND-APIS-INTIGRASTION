"""Unit tests for AES-256-GCM encryption, pg bytea encoding, and challenge nonces."""
import base64
import os

from services.crypto import (
    create_signed_challenge,
    decode_pg_bytea,
    decrypt_template,
    encode_pg_bytea,
    encrypt_template,
    hash_token,
    validate_password_strength,
    verify_signed_challenge,
)


def test_aes_gcm_roundtrip():
    key_b64 = base64.b64encode(os.urandom(32)).decode("ascii")
    payload = {"enrolled_wpm": 88.5, "positions": [{"dwell_mean": 92.1}]}
    nonce, cipher = encrypt_template(payload, key_b64)

    assert len(nonce) == 12
    assert len(cipher) > 16

    pg_n = encode_pg_bytea(nonce)
    pg_c = encode_pg_bytea(cipher)
    decrypted = decrypt_template(decode_pg_bytea(pg_n), decode_pg_bytea(pg_c), key_b64)
    assert decrypted == payload


def test_challenge_nonce_signature():
    secret = "test-hmac-secret-value-123456"
    token = create_signed_challenge(secret, ttl_seconds=60)
    ok, nonce_id = verify_signed_challenge(token, secret)
    assert ok is True
    assert len(nonce_id) > 8

    tampered = token[:-1] + ("A" if token[-1] != "A" else "B")
    ok_bad, _ = verify_signed_challenge(tampered, secret)
    assert ok_bad is False


def test_password_strength_and_token_hash():
    assert validate_password_strength("SecurePass9") is True
    assert validate_password_strength("weakpass") is False
    assert validate_password_strength("NoNumberPass") is False
    assert len(hash_token("sample-reset-token")) == 64
