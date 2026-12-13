"""
Session JWT, Instant O(1) Logout Revocation & CSRF Authentication Middleware
- Issues httpOnly JWT sessions carrying a unique `jti`
- Supports instant O(1) in-memory token revocation on /logout without heavy DB calls
- Also checks Supabase session_version on protected requests for cross-session invalidation
"""
from concurrent.futures import ThreadPoolExecutor
import hmac
import secrets
import threading
import time
from functools import wraps

import jwt
from flask import g, jsonify, make_response, request

from config import Config
from services.lockdown import (
    get_active_lockdown_for_user,
    serialize_lockdown_payload,
    set_lockdown_cookie,
)
from services.supabase_client import classify_supabase_error, get_admin_client

_REVOKED_LOCK = threading.Lock()
_REVOKED_JTIS: dict[str, int] = {}
_AUTH_POOL = ThreadPoolExecutor(max_workers=8, thread_name_prefix="mfbas-auth")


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


def _extract_switch_context(claims: dict) -> dict | None:
    """Extracts verified primary-switch return metadata embedded inside a signed sub-account JWT."""
    parent_id = claims.get("swp")
    if not parent_id:
        return None
    return {
        "parent_id": str(parent_id),
        "parent_username": str(claims.get("swu") or ""),
        "slot": int(claims.get("sws") or 1),
        "parent_auth_method": "otp_zen" if claims.get("swm") == "otp_zen" else "keystroke",
        "parent_session_version": int(claims.get("swv", 1)),
    }


def issue_session_tokens(
    user_profile: dict,
    auth_method: str = "keystroke",
    switch_context: dict | None = None,
    via_backup: bool = False,
) -> tuple[str, str]:
    """Creates signed JWT session cookie value + matching CSRF double-submit token."""
    if not Config.JWT_SECRET:
        raise RuntimeError("JWT_SECRET is not configured.")

    now = int(time.time())
    csrf_token = secrets.token_urlsafe(32)
    normalized_method = (
        auth_method if auth_method in ("otp_zen", "primary_switch") else "keystroke"
    )
    payload: dict[str, object] = {
        "sub": user_profile["id"],
        "username": user_profile["username"],
        "role": user_profile["role"],
        "sv": int(user_profile.get("session_version", 1)),
        "am": normalized_method,
        "via_bak": bool(via_backup),
        "jti": secrets.token_urlsafe(16),
        "csrf": csrf_token,
        "iat": now,
        "exp": now + Config.SESSION_TTL_SECONDS,
    }
    if switch_context and switch_context.get("parent_id"):
        payload["swp"] = str(switch_context["parent_id"])
        payload["swu"] = str(switch_context.get("parent_username") or "")
        payload["sws"] = int(switch_context.get("slot") or 1)
        payload["swm"] = (
            "otp_zen" if switch_context.get("parent_auth_method") == "otp_zen" else "keystroke"
        )
        payload["swv"] = int(switch_context.get("parent_session_version", 1))
    session_jwt = jwt.encode(payload, Config.JWT_SECRET, algorithm="HS256")
    return session_jwt, csrf_token


def _resolve_session(require_csrf: bool = False):
    """
    Shared JWT cookie + JTI revocation + DB profile validator.
    Returns (ok, profile, csrf_token, auth_method, err_tuple) where err_tuple is (status, code, message).
    Also binds g.switch_context cleanly when operating inside a primary-switched sub session.
    """
    g.switch_context = None
    g.signed_in_via_backup = False
    g.active_lockdown_verified = False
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
        is_real_sb = type(admin).__module__.startswith("supabase")

        def _fetch_profile():
            c = get_admin_client() if is_real_sb else admin
            return (
                c.table("profiles")
                .select(
                    "id,username,display_name,bio,email,role,tier,tier_locked,enrollment_status,avatar_path,avatar_updated_at,account_type,parent_id,session_version,last_login_at,created_at"
                )
                .eq("id", claims["sub"])
                .limit(1)
                .execute()
            )

        def _fetch_lock():
            c = get_admin_client() if is_real_sb else admin
            return get_active_lockdown_for_user(c, claims["sub"])

        if is_real_sb:
            f_prof = _AUTH_POOL.submit(_fetch_profile)
            f_lock = _AUTH_POOL.submit(_fetch_lock)
            res = f_prof.result()
            active_lock = f_lock.result()
        else:
            res = _fetch_profile()
            active_lock = _fetch_lock()
        rows = res.data or []
    except Exception as exc:
        status, code, message = classify_supabase_error(
            exc, default_code="AUTH_BACKEND_ERROR", default_message="Unable to verify session."
        )
        return False, None, "", "keystroke", (status, code, message)

    if not rows:
        return False, None, "", "keystroke", (401, "UNAUTHORIZED", "Session no longer valid.")

    profile = rows[0]
    raw_am = claims.get("am")
    auth_method = raw_am if raw_am in ("otp_zen", "primary_switch") else "keystroke"
    g.signed_in_via_backup = bool(claims.get("via_bak"))
    raw_sw = _extract_switch_context(claims)
    # Bind switch return context ONLY when target profile is an actual child sub account of that parent
    if (
        raw_sw
        and str(profile.get("account_type") or "main").lower() == "sub"
        and str(profile.get("parent_id") or "") == raw_sw["parent_id"]
    ):
        g.switch_context = raw_sw
    else:
        g.switch_context = None
        if auth_method == "primary_switch":
            auth_method = "otp_zen"

    # Active lockdown was fetched in parallel with profile; reject immediately if locked
    if active_lock:
        lock_payload = serialize_lockdown_payload(active_lock)
        return (
            False,
            None,
            "",
            auth_method,
            (423, "ACCOUNT_LOCKDOWN", "Account is currently under Security Lockdown.", lock_payload),
        )
    g.active_lockdown_verified = True

    if int(profile.get("session_version", 1)) != int(claims.get("sv", -1)):
        return False, None, "", "keystroke", (401, "SESSION_REVOKED", "Session revoked. Please log in again.")

    return True, profile, claims.get("csrf", ""), auth_method, None


def resolve_optional_session():
    """Returns (profile, csrf_token, auth_method) or (None, '', 'keystroke') cleanly without throwing."""
    ok, profile, csrf_token, auth_method, _err = _resolve_session(require_csrf=False)
    if not ok:
        return None, "", "keystroke"
    return profile, csrf_token, auth_method


def resolve_optional_session_with_lockdown():
    """Returns (profile, csrf_token, auth_method, lock_payload_or_none) so /session syncs active locks."""
    ok, profile, csrf_token, auth_method, err = _resolve_session(require_csrf=False)
    if not ok:
        if err and err[0] == 423 and len(err) >= 4:
            return None, "", "keystroke", err[3]
        return None, "", "keystroke", None
    return profile, csrf_token, auth_method, None


def auth_required(require_csrf: bool = True):
    """Decorator enforcing valid httpOnly session cookie, active lockdown check, and optional CSRF check."""

    def decorator(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            ok, profile, csrf_token, auth_method, err = _resolve_session(require_csrf=require_csrf)
            if not ok:
                status = err[0]
                code = err[1]
                message = err[2]
                payload = {"code": code, "message": message}
                extra = err[3] if len(err) >= 4 and isinstance(err[3], dict) else None
                if status == 423 and extra:
                    payload.update(extra)
                    resp = make_response(jsonify(payload), 423)
                    resp.delete_cookie(Config.SESSION_COOKIE_NAME, path="/")
                    resp.delete_cookie(Config.CSRF_COOKIE_NAME, path="/")
                    if extra.get("lockdown_id") and extra.get("locked_until"):
                        set_lockdown_cookie(resp, extra["lockdown_id"], extra["locked_until"])
                    return resp
                return jsonify(payload), status

            g.current_user = profile
            g.csrf_token = csrf_token
            g.auth_method = auth_method
            return fn(*args, **kwargs)

        return wrapper

    return decorator
