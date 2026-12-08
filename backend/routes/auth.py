"""
Authentication, Challenge Anti-Replay, Login Lockout & Password Reset Routes
All responses follow a consistent JSON shape and never leak secrets or raw keystrokes.
"""
import re
import secrets
import threading
import time
from datetime import datetime, timedelta, timezone
from typing import Literal

from flask import Blueprint, current_app, g, jsonify, make_response, request
from pydantic import BaseModel, Field, ValidationError

from config import Config, assign_tier_for_wpm
from extensions import limiter
from middleware.auth_required import auth_required, issue_session_tokens
from services.crypto import (
    create_signed_challenge,
    decode_pg_bytea,
    encode_pg_bytea,
    encrypt_template,
    decrypt_template,
    hash_token,
    validate_password_strength,
    verify_signed_challenge,
)
from services.keystroke import match_template, build_template, validate_raw_events
from services.mailer import send_password_reset_email
from services.supabase_client import get_admin_client, verify_user_password

auth_bp = Blueprint("auth", __name__, url_prefix="/api/auth")

USERNAME_RE = re.compile(r"^[A-Za-z0-9_]{3,24}$")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")

# Thread-safe in-memory consumed challenge cache (prevents replay attacks)
_CHALLENGE_LOCK = threading.Lock()
_CONSUMED_CHALLENGES: dict[str, int] = {}


def consume_challenge_nonce(token: str) -> bool:
    """Verifies HMAC challenge token and ensures single-use consumption."""
    ok, nonce_id = verify_signed_challenge(token, Config.JWT_SECRET or Config.KEYSTROKE_ENC_KEY)
    if not ok or not nonce_id:
        return False

    now = int(time.time())
    with _CHALLENGE_LOCK:
        # Prune expired entries opportunistically
        expired = [k for k, exp in _CONSUMED_CHALLENGES.items() if exp < now]
        for k in expired:
            del _CONSUMED_CHALLENGES[k]

        if nonce_id in _CONSUMED_CHALLENGES:
            return False
        _CONSUMED_CHALLENGES[nonce_id] = now + Config.CHALLENGE_TTL_SECONDS
    return True


def _client_ip() -> str:
    forwarded = request.headers.get("X-Forwarded-For", "").split(",")[0].strip()
    return (forwarded or request.remote_addr or "unknown")[:64]


def _error(status: int, code: str, message: str):
    return jsonify({"code": code, "message": message}), status


def _set_session_cookies(resp, session_jwt: str, csrf_token: str):
    resp.set_cookie(
        Config.SESSION_COOKIE_NAME,
        session_jwt,
        max_age=Config.SESSION_TTL_SECONDS,
        httponly=True,
        secure=Config.COOKIE_SECURE,
        samesite="Lax",
        path="/",
    )
    resp.set_cookie(
        Config.CSRF_COOKIE_NAME,
        csrf_token,
        max_age=Config.SESSION_TTL_SECONDS,
        httponly=False,
        secure=Config.COOKIE_SECURE,
        samesite="Lax",
        path="/",
    )


def _clear_session_cookies(resp):
    resp.delete_cookie(Config.SESSION_COOKIE_NAME, path="/")
    resp.delete_cookie(Config.CSRF_COOKIE_NAME, path="/")


def _record_attempt(admin, user_id: str | None, ip: str, success: bool, reason: str):
    try:
        admin.table("login_attempts").insert(
            {
                "user_id": user_id,
                "ip": ip,
                "success": success,
                "reason": reason,
            }
        ).execute()
    except Exception:
        current_app.logger.warning("login_attempt_insert_failed", extra={"reason": reason})


def _is_locked_out(admin, user_id: str | None, ip: str) -> bool:
    """Locks login for 15 minutes after 5 failed attempts in the past 15 minutes."""
    cutoff = (datetime.now(timezone.utc) - timedelta(minutes=Config.LOCKOUT_WINDOW_MINUTES)).isoformat()

    try:
        ip_res = (
            admin.table("login_attempts")
            .select("id")
            .eq("ip", ip)
            .eq("success", False)
            .gte("created_at", cutoff)
            .limit(Config.MAX_FAILED_ATTEMPTS)
            .execute()
        )
        if len(ip_res.data or []) >= Config.MAX_FAILED_ATTEMPTS:
            return True

        if user_id:
            user_res = (
                admin.table("login_attempts")
                .select("id")
                .eq("user_id", user_id)
                .eq("success", False)
                .gte("created_at", cutoff)
                .limit(Config.MAX_FAILED_ATTEMPTS)
                .execute()
            )
            if len(user_res.data or []) >= Config.MAX_FAILED_ATTEMPTS:
                return True
    except Exception:
        return False

    return False


class KeyEventSchema(BaseModel):
    key: str = Field(..., min_length=1, max_length=2)
    dwell: float = Field(..., ge=0, le=5000)
    flight: float = Field(0, ge=0, le=10000)


class RegisterSchema(BaseModel):
    role: Literal["ADMIN", "USER"] = "USER"
    username: str = Field(..., min_length=3, max_length=24)
    email: str = Field(..., min_length=5, max_length=120)
    password: str = Field(..., min_length=8, max_length=128)
    phrase: str = Field(..., min_length=1, max_length=120)
    wpm: float = Field(..., ge=0, le=350)
    events: list[KeyEventSchema]
    challengeNonce: str = Field(..., min_length=10, max_length=256)


class LoginSchema(BaseModel):
    identifier: str = Field(..., min_length=2, max_length=120)
    password: str = Field(..., min_length=1, max_length=128)
    phrase: str = Field(..., min_length=1, max_length=120)
    wpm: float = Field(..., ge=0, le=350)
    events: list[KeyEventSchema]
    challengeNonce: str = Field(..., min_length=10, max_length=256)


class ForgotPasswordSchema(BaseModel):
    email: str = Field(..., min_length=5, max_length=120)


class ResetPasswordSchema(BaseModel):
    token: str = Field(..., min_length=16, max_length=256)
    password: str = Field(..., min_length=8, max_length=128)


@auth_bp.get("/challenge")
@limiter.limit("30 per minute")
def get_challenge():
    """Issues a short-lived, single-use anti-replay challenge token before typing."""
    token = create_signed_challenge(
        Config.JWT_SECRET or Config.KEYSTROKE_ENC_KEY,
        ttl_seconds=Config.CHALLENGE_TTL_SECONDS,
    )
    return jsonify({"challengeNonce": token, "expiresIn": Config.CHALLENGE_TTL_SECONDS}), 200


@auth_bp.post("/register")
@limiter.limit("10 per hour")
def register():
    body = request.get_json(silent=True) or {}
    try:
        data = RegisterSchema(**body)
    except ValidationError as exc:
        return _error(422, "VALIDATION_ERROR", exc.errors()[0]["msg"])

    username = data.username.strip()
    email = data.email.strip().lower()

    if not USERNAME_RE.match(username):
        return _error(422, "INVALID_USERNAME", "Username must be 3-24 letters, numbers, or underscores.")
    if not EMAIL_RE.match(email):
        return _error(422, "INVALID_EMAIL", "Enter a valid email address.")
    if not validate_password_strength(data.password):
        return _error(
            422,
            "WEAK_PASSWORD",
            "Password must be at least 8 characters and include uppercase, lowercase, and a number.",
        )

    if not consume_challenge_nonce(data.challengeNonce):
        return _error(400, "INVALID_CHALLENGE", "Typing challenge expired or already used. Please retry.")

    if data.phrase != Config.ENROLLMENT_PHRASE:
        return _error(422, "PHRASE_MISMATCH", "Phrase not exact, try again")

    if data.wpm < Config.MIN_ELIGIBLE_WPM:
        return _error(403, "TOO_SLOW", f"Speed too low: minimum {Config.MIN_ELIGIBLE_WPM} WPM required")

    raw_events = [e.model_dump() for e in data.events]
    ok_events, reason = validate_raw_events(raw_events, Config.ENROLLMENT_PHRASE)
    if not ok_events:
        return _error(422, "INVALID_KEYSTROKES", reason)

    admin = get_admin_client()

    # Check uniqueness before creating auth user
    existing_u = admin.table("profiles").select("id").eq("username", username).limit(1).execute()
    existing_e = admin.table("profiles").select("id").eq("email", email).limit(1).execute()
    if (existing_u.data or []) or (existing_e.data or []):
        return _error(409, "ACCOUNT_EXISTS", "Username or email is already registered.")

    # Create Supabase Auth user (bcrypt handled by Supabase Auth)
    try:
        created = admin.auth.admin.create_user(
            {
                "email": email,
                "password": data.password,
                "email_confirm": True,
                "user_metadata": {"username": username, "role": data.role},
            }
        )
        user_id = created.user.id
    except Exception:
        return _error(409, "ACCOUNT_EXISTS", "Unable to register this account.")

    tier_name = assign_tier_for_wpm(data.wpm)
    template = build_template(raw_events, data.wpm)
    nonce_bytes, cipher_bytes = encrypt_template(template, Config.KEYSTROKE_ENC_KEY)

    try:
        admin.table("profiles").insert(
            {
                "id": user_id,
                "username": username,
                "email": email,
                "role": data.role,
                "tier": tier_name,
                "tier_locked": True,
            }
        ).execute()

        admin.table("keystroke_templates").insert(
            {
                "user_id": user_id,
                "nonce": encode_pg_bytea(nonce_bytes),
                "ciphertext": encode_pg_bytea(cipher_bytes),
                "enrolled_wpm": round(data.wpm, 2),
            }
        ).execute()
    except Exception:
        # Roll back Supabase Auth user on DB failure
        try:
            admin.auth.admin.delete_user(user_id)
        except Exception:
            pass
        return _error(500, "REGISTRATION_FAILED", "Failed to save biometric profile.")

    current_app.logger.info("user_registered", extra={"role": data.role, "tier": tier_name})

    return (
        jsonify(
            {
                "message": f"Profile created. Tier: {tier_name}",
                "tier": tier_name,
                "wpm": round(data.wpm, 1),
                "requiresFasterLogin": data.wpm < Config.MIN_MFBAS_WPM,
            }
        ),
        201,
    )


@auth_bp.post("/login")
@limiter.limit("20 per 15 minutes")
def login():
    body = request.get_json(silent=True) or {}
    try:
        data = LoginSchema(**body)
    except ValidationError as exc:
        return _error(422, "VALIDATION_ERROR", exc.errors()[0]["msg"])

    if not consume_challenge_nonce(data.challengeNonce):
        return _error(400, "INVALID_CHALLENGE", "Typing challenge expired or already used. Please reset and retry.")

    admin = get_admin_client()
    ip = _client_ip()
    identifier = data.identifier.strip()

    # Lookup profile by email or username
    query = admin.table("profiles").select(
        "id,username,email,role,tier,tier_locked,session_version,last_login_at,created_at"
    )
    if "@" in identifier:
        res = query.eq("email", identifier.lower()).limit(1).execute()
    else:
        res = query.eq("username", identifier).limit(1).execute()

    profile = (res.data or [None])[0]
    user_id = profile["id"] if profile else None

    # Rate/lockout check (5 failures in 15 minutes per IP or account)
    if _is_locked_out(admin, user_id, ip):
        return _error(
            429,
            "ACCOUNT_LOCKED",
            "Too many failed attempts. Login locked for 15 minutes.",
        )

    # 1. Password check (generic error never reveals which field failed)
    if not profile or not verify_user_password(profile["email"], data.password):
        _record_attempt(admin, user_id, ip, False, "INVALID_CREDENTIALS")
        return _error(401, "INVALID_CREDENTIALS", "Invalid credentials.")

    # 2. Phrase exact check
    if data.phrase != Config.ENROLLMENT_PHRASE:
        _record_attempt(admin, user_id, ip, False, "PHRASE_MISMATCH")
        return _error(422, "PHRASE_MISMATCH", "Phrase not exact, try again")

    # 3. Minimum eligible WPM check (< 65)
    if data.wpm < Config.MIN_ELIGIBLE_WPM:
        _record_attempt(admin, user_id, ip, False, "TOO_SLOW")
        return _error(
            403,
            "TOO_SLOW",
            "Your typing speed is below 65. Not eligible for keystroke authentication.",
        )

    # 4. Minimum MFBAS verification WPM check (65..74)
    if data.wpm < Config.MIN_MFBAS_WPM:
        _record_attempt(admin, user_id, ip, False, "BELOW_MFBAS")
        return _error(
            403,
            "BELOW_MFBAS",
            "Speed is below 75. MFBAS verification failed.",
        )

    # 5. Rhythm template z-score match
    raw_events = [e.model_dump() for e in data.events]
    ok_events, reason = validate_raw_events(raw_events, Config.ENROLLMENT_PHRASE)
    if not ok_events:
        _record_attempt(admin, user_id, ip, False, "INVALID_KEYSTROKES")
        return _error(422, "INVALID_KEYSTROKES", reason)

    tpl_res = (
        admin.table("keystroke_templates")
        .select("nonce,ciphertext")
        .eq("user_id", user_id)
        .limit(1)
        .execute()
    )
    tpl_row = (tpl_res.data or [None])[0]
    if not tpl_row:
        return _error(403, "PATTERN_MISMATCH", "No enrolled keystroke template found.")

    try:
        template = decrypt_template(
            decode_pg_bytea(tpl_row["nonce"]),
            decode_pg_bytea(tpl_row["ciphertext"]),
            Config.KEYSTROKE_ENC_KEY,
        )
    except Exception:
        return _error(500, "DECRYPT_ERROR", "Unable to verify biometric template.")

    score = match_template(template, raw_events)
    if score < Config.KEYSTROKE_MATCH_THRESHOLD:
        _record_attempt(admin, user_id, ip, False, f"PATTERN_MISMATCH ({score}%)")
        return _error(403, "PATTERN_MISMATCH", "Typing rhythm did not match your profile.")

    # 6. All checks passed -> record login & issue httpOnly session cookie (keep tier locked!)
    _record_attempt(admin, user_id, ip, True, f"VERIFIED ({score}%)")
    now_iso = datetime.now(timezone.utc).isoformat()
    try:
        admin.table("profiles").update({"last_login_at": now_iso}).eq("id", user_id).execute()
    except Exception:
        pass

    profile["last_login_at"] = now_iso
    session_jwt, csrf_token = issue_session_tokens(profile)

    resp = make_response(
        jsonify(
            {
                "message": "MFBAS verification passed.",
                "matchScore": score,
                "csrfToken": csrf_token,
                "user": {
                    "id": profile["id"],
                    "username": profile["username"],
                    "email": profile["email"],
                    "role": profile["role"],
                    "tier": profile["tier"],
                    "tier_locked": profile["tier_locked"],
                    "last_login_at": profile["last_login_at"],
                },
            }
        ),
        200,
    )
    _set_session_cookies(resp, session_jwt, csrf_token)
    return resp


@auth_bp.post("/logout")
@auth_required(require_csrf=True)
def logout():
    admin = get_admin_client()
    user = g.current_user
    try:
        admin.table("profiles").update(
            {"session_version": int(user.get("session_version", 1)) + 1}
        ).eq("id", user["id"]).execute()
    except Exception:
        pass

    resp = make_response(jsonify({"message": "Logged out safely."}), 200)
    _clear_session_cookies(resp)
    return resp


@auth_bp.get("/me")
@auth_required(require_csrf=False)
def me():
    user = g.current_user
    return (
        jsonify(
            {
                "csrfToken": g.csrf_token,
                "user": {
                    "id": user["id"],
                    "username": user["username"],
                    "email": user["email"],
                    "role": user["role"],
                    "tier": user["tier"],
                    "tier_locked": user["tier_locked"],
                    "last_login_at": user["last_login_at"],
                },
            }
        ),
        200,
    )


@auth_bp.post("/forgot-password")
@limiter.limit("5 per 15 minutes")
def forgot_password():
    body = request.get_json(silent=True) or {}
    try:
        data = ForgotPasswordSchema(**body)
    except ValidationError:
        return _error(422, "INVALID_EMAIL", "Enter a valid email address.")

    email = data.email.strip().lower()
    generic_msg = "If this email is registered, a reset link has been sent."

    try:
        admin = get_admin_client()
        res = admin.table("profiles").select("id,email").eq("email", email).limit(1).execute()
        profile = (res.data or [None])[0]
        if profile:
            raw_token = secrets.token_urlsafe(32)
            token_hash = hash_token(raw_token)
            expires_at = (
                datetime.now(timezone.utc) + timedelta(minutes=Config.RESET_TOKEN_TTL_MINUTES)
            ).isoformat()

            admin.table("password_resets").insert(
                {
                    "user_id": profile["id"],
                    "token_hash": token_hash,
                    "expires_at": expires_at,
                }
            ).execute()

            reset_url = f"{Config.FRONTEND_URL}/reset-password?token={raw_token}"
            send_password_reset_email(profile["email"], reset_url)
    except Exception:
        # Never expose email presence or SMTP details to the client
        current_app.logger.warning("forgot_password_delivery_issue")

    return jsonify({"message": generic_msg}), 200


@auth_bp.post("/reset-password")
@limiter.limit("10 per 15 minutes")
def reset_password():
    body = request.get_json(silent=True) or {}
    try:
        data = ResetPasswordSchema(**body)
    except ValidationError as exc:
        return _error(422, "VALIDATION_ERROR", exc.errors()[0]["msg"])

    if not validate_password_strength(data.password):
        return _error(
            422,
            "WEAK_PASSWORD",
            "Password must be at least 8 characters and include uppercase, lowercase, and a number.",
        )

    admin = get_admin_client()
    token_hash = hash_token(data.token.strip())
    res = (
        admin.table("password_resets")
        .select("id,user_id,expires_at,used_at")
        .eq("token_hash", token_hash)
        .limit(1)
        .execute()
    )
    row = (res.data or [None])[0]

    if not row or row.get("used_at") is not None:
        return _error(400, "INVALID_RESET_TOKEN", "Reset link is invalid or already used.")

    expires_at = datetime.fromisoformat(row["expires_at"].replace("Z", "+00:00"))
    if datetime.now(timezone.utc) > expires_at:
        return _error(400, "RESET_TOKEN_EXPIRED", "Reset link has expired. Request a new one.")

    user_id = row["user_id"]

    # Update password via Supabase Auth Admin API
    try:
        admin.auth.admin.update_user_by_id(user_id, {"password": data.password})
    except Exception:
        return _error(500, "RESET_FAILED", "Could not update password.")

    now_iso = datetime.now(timezone.utc).isoformat()
    admin.table("password_resets").update({"used_at": now_iso}).eq("id", row["id"]).execute()

    # Invalidate any active sessions
    prof_res = admin.table("profiles").select("session_version").eq("id", user_id).limit(1).execute()
    prof = (prof_res.data or [None])[0]
    if prof:
        admin.table("profiles").update(
            {"session_version": int(prof.get("session_version", 1)) + 1}
        ).eq("id", user_id).execute()

    resp = make_response(
        jsonify({"message": "Password updated. Sign in with your new password and keystroke rhythm."}),
        200,
    )
    _clear_session_cookies(resp)
    return resp
