"""
Pure OTP ZEN Biometric-Fallback Helper Functions
- Cryptographically random 5-digit generation via secrets.randbelow
- Purpose-bound HMAC-SHA256 hashing with server-only OTP_PEPPER + user_id
- Constant-time comparison via hmac.compare_digest (never logs plaintext codes or hashes)
"""
import hashlib
import hmac
import secrets

OTP_PURPOSE_LOGIN = "otp_zen_login"
OTP_PURPOSE_EMAIL_CHANGE = "email_change"


def is_valid_otp_format(code: str, length: int = 5) -> bool:
    """Checks that user-submitted OTP consists of exact numeric digits."""
    return isinstance(code, str) and len(code) == length and code.isdigit()


def generate_otp_code(length: int = 5) -> str:
    """Generates a zero-padded random numeric OTP using secrets.randbelow."""
    if length < 4 or length > 8:
        raise ValueError("OTP_LENGTH must be between 4 and 8 digits.")
    upper_bound = 10 ** length
    return f"{secrets.randbelow(upper_bound):0{length}d}"


def hash_otp_code(
    code: str,
    user_id: str,
    pepper: str,
    purpose: str = "otp_zen_login",
) -> str:
    """
    Computes an HMAC-SHA256 hex digest bound to server pepper, user_id, and purpose.
    Only this hash is persisted in Supabase (never plaintext OTP).
    """
    if not pepper:
        raise RuntimeError("OTP_PEPPER is not configured.")
    message = f"{user_id}:{purpose}:{code}".encode("utf-8")
    return hmac.new(pepper.encode("utf-8"), message, hashlib.sha256).hexdigest()


def verify_otp_hash(
    submitted_code: str,
    stored_hash: str,
    user_id: str,
    pepper: str,
    purpose: str = "otp_zen_login",
) -> bool:
    """Verifies a user-supplied code against stored HMAC-SHA256 digest in constant time."""
    if not submitted_code or not stored_hash or not pepper:
        return False
    expected = hash_otp_code(submitted_code, user_id, pepper, purpose=purpose)
    return hmac.compare_digest(expected, stored_hash)
