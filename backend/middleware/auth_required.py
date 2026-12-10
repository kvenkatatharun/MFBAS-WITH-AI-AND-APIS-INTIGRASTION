"""
Session JWT, Instant O(1) Logout Revocation & CSRF Authentication Middleware
- Issues httpOnly JWT sessions carrying a unique `jti`
- Supports instant O(1) in-memory token revocation on /logout without heavy DB calls
- Also checks Supabase session_version on protected requests for cross-session invalidation
"""
import hmac
import secrets
import threading
import time
from functools import wraps

import jwt
from flask import g, jsonify, request

from config import Config
from services.supabase_client import classify_supabase_error, get_admin_client

_REVOKED_LOCK = threading.Lock()
_REVOKED_JTIS: dict[str, int] = {}


def revoke_session_token(raw_jwt: str | None) -> None:
    """Marks a session token ID (`jti`) revoked in RAM immediately (<0.1ms, no DB work)."""
    if not raw_jwt or not Config.JWT_SECRET:
        return
    try:
        claims = jwt.decode(
            raw_jwt,
            Config.JWT_SECRET,
            algorithms=["HS256"],
            options={"verify_exp": False},
        )
    except jwt.PyJWTError:
        return

    jti = claims.get("jti")
    if not jti:
        return

    now = int(time.time())
    exp = int(claims.get("exp") or (now + Config.SESSION_TTL_SECONDS))
    with _REVOKED_LOCK:
        expired = [k for k, v in _REVOKED_JTIS.items() if v < now]
        for k in expired:
            del _REVOKED_JTIS[k]
        _REVOKED_JTIS[jti] = exp


def is_jti_revoked(jti: str | None) -> bool:
    """Fast O(1) check whether a JWT `jti` was explicitly logged out."""
    if not jti:
        return False
    now = int(time.time())
    with _REVOKED_LOCK:
        exp = _REVOKED_JTIS.get(jti)
        if exp is None:
            return False
        if exp < now:
            del _REVOKED_JTIS[jti]
            return False
        return True


def issue_session_tokens(user_profile: dict, auth_method: str = "keystroke") -> tuple[str, str]:
    """Creates signed JWT session cookie value + matching CSRF double-submit token."""
    if not Config.JWT_SECRET:
        raise RuntimeError("JWT_SECRET is not configured.")

    now = int(time.time())
    csrf_token = secrets.token_urlsafe(32)
    normalized_method = "otp_zen" if auth_method == "otp_zen" else "keystroke"
    payload = {
        "sub": user_profile["id"],
        "username": user_profile["username"],
        "role": user_profile["role"],
        "sv": int(user_profile.get("session_version", 1)),
        "am": normalized_method,
        "jti": secrets.token_urlsafe(16),
        "csrf": csrf_token,
        "iat": now,
        "exp": now + Config.SESSION_TTL_SECONDS,
    }
    session_jwt = jwt.encode(payload, Config.JWT_SECRET, algorithm="HS256")
    return session_jwt, csrf_token


def _resolve_session(require_csrf: bool = False):
    """
    Shared JWT cookie + JTI revocation + DB profile validator.
    Returns (ok, profile, csrf_token, auth_method, err_tuple) where err_tuple is (status, code, message).
    """
    raw_jwt = request.cookies.get(Config.SESSION_COOKIE_NAME)
    if not raw_jwt:
        return False, None, "", "keystroke", (401, "UNAUTHORIZED", "Authentication required.")

    try:
        claims = jwt.decode(raw_jwt, Config.JWT_SECRET, algorithms=["HS256"])
    except jwt.PyJWTError:
        return False, None, "", "keystroke", (401, "INVALID_SESSION", "Session is invalid or expired.")

    if is_jti_revoked(claims.get("jti")):
        return False, None, "", "keystroke", (401, "SESSION_REVOKED", "Session signed out. Please log in again.")

    if require_csrf and request.method in ("POST", "PUT", "PATCH", "DELETE"):
        header_csrf = request.headers.get("X-CSRF-Token", "")
        token_csrf = claims.get("csrf", "")
        if not header_csrf or not token_csrf or not hmac.compare_digest(header_csrf, token_csrf):
            # Explicit 403 CSRF error code for invalid or missing CSRF token
            return False, None, "", "keystroke", (403, "CSRF", "Invalid or missing CSRF token.")

    try:
        admin = get_admin_client()
        res = (
            admin.table("profiles")
            .select(
                "id,username,display_name,bio,email,role,tier,tier_locked,enrollment_status,avatar_path,avatar_updated_at,session_version,last_login_at,created_at"
            )
            .eq("id", claims["sub"])
            .limit(1)
            .execute()
        )
        rows = res.data or []
    except Exception as exc:
        status, code, message = classify_supabase_error(
            exc, default_code="AUTH_BACKEND_ERROR", default_message="Unable to verify session."
        )
        return False, None, "", "keystroke", (status, code, message)

    if not rows:
        return False, None, "", "keystroke", (401, "UNAUTHORIZED", "Session no longer valid.")

    profile = rows[0]
    if int(profile.get("session_version", 1)) != int(claims.get("sv", -1)):
        return False, None, "", "keystroke", (401, "SESSION_REVOKED", "Session revoked. Please log in again.")

    auth_method = "otp_zen" if claims.get("am") == "otp_zen" else "keystroke"
    return True, profile, claims.get("csrf", ""), auth_method, None


def resolve_optional_session():
    """Returns (profile, csrf_token, auth_method) or (None, '', 'keystroke') cleanly without throwing."""
    ok, profile, csrf_token, auth_method, _err = _resolve_session(require_csrf=False)
    if not ok:
        return None, "", "keystroke"
    return profile, csrf_token, auth_method


def auth_required(require_csrf: bool = True):
    """Decorator enforcing valid httpOnly session cookie and optional CSRF check."""

    def decorator(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            ok, profile, csrf_token, auth_method, err = _resolve_session(require_csrf=require_csrf)
            if not ok:
                status, code, message = err
                return jsonify({"code": code, "message": message}), status

            g.current_user = profile
            g.csrf_token = csrf_token
            g.auth_method = auth_method
            return fn(*args, **kwargs)

        return wrapper

    return decorator
