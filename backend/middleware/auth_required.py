"""
Session JWT & CSRF Authentication Middleware
Verifies the httpOnly session cookie, checks session_version against Supabase
to honor password resets/revocations, and enforces CSRF token header on mutations.
"""
import hmac
import secrets
import time
from functools import wraps

import jwt
from flask import g, jsonify, request

from config import Config
from services.supabase_client import get_admin_client


def issue_session_tokens(user_profile: dict) -> tuple[str, str]:
    """Creates signed JWT session cookie value + matching CSRF double-submit token."""
    if not Config.JWT_SECRET:
        raise RuntimeError("JWT_SECRET is not configured.")

    now = int(time.time())
    csrf_token = secrets.token_urlsafe(32)
    payload = {
        "sub": user_profile["id"],
        "username": user_profile["username"],
        "role": user_profile["role"],
        "sv": int(user_profile.get("session_version", 1)),
        "csrf": csrf_token,
        "iat": now,
        "exp": now + Config.SESSION_TTL_SECONDS,
    }
    session_jwt = jwt.encode(payload, Config.JWT_SECRET, algorithm="HS256")
    return session_jwt, csrf_token


def auth_required(require_csrf: bool = True):
    """Decorator enforcing valid httpOnly session cookie and optional CSRF check."""

    def decorator(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            raw_jwt = request.cookies.get(Config.SESSION_COOKIE_NAME)
            if not raw_jwt:
                return jsonify({"code": "UNAUTHORIZED", "message": "Authentication required."}), 401

            try:
                claims = jwt.decode(raw_jwt, Config.JWT_SECRET, algorithms=["HS256"])
            except jwt.PyJWTError:
                return jsonify({"code": "INVALID_SESSION", "message": "Session is invalid or expired."}), 401

            if require_csrf and request.method in ("POST", "PUT", "PATCH", "DELETE"):
                header_csrf = request.headers.get("X-CSRF-Token", "")
                token_csrf = claims.get("csrf", "")
                if not header_csrf or not token_csrf or not hmac.compare_digest(header_csrf, token_csrf):
                    return jsonify({"code": "CSRF_INVALID", "message": "Invalid or missing CSRF token."}), 403

            # Confirm user still exists and session_version wasn't invalidated
            try:
                admin = get_admin_client()
                res = (
                    admin.table("profiles")
                    .select("id,username,email,role,tier,tier_locked,session_version,last_login_at,created_at")
                    .eq("id", claims["sub"])
                    .limit(1)
                    .execute()
                )
                rows = res.data or []
            except Exception as exc:
                err_str = str(exc)
                if "PGRST205" in err_str or "Could not find the table" in err_str:
                    return (
                        jsonify(
                            {
                                "code": "SCHEMA_NOT_READY",
                                "message": "Supabase database tables are not created yet. Run backend/supabase_migration.sql in your Supabase SQL Editor.",
                            }
                        ),
                        503,
                    )
                return jsonify({"code": "AUTH_BACKEND_ERROR", "message": "Unable to verify session."}), 500

            if not rows:
                return jsonify({"code": "UNAUTHORIZED", "message": "Session no longer valid."}), 401

            profile = rows[0]
            if int(profile.get("session_version", 1)) != int(claims.get("sv", -1)):
                return jsonify({"code": "SESSION_REVOKED", "message": "Session revoked. Please log in again."}), 401

            g.current_user = profile
            g.csrf_token = claims.get("csrf", "")
            return fn(*args, **kwargs)

        return wrapper

    return decorator
