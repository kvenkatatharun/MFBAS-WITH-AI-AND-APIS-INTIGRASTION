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
    serialize_lockdown_payload,
    set_lockdown_cookie,
)
from services.risk_engine import resolve_active_account_lock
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
            return resolve_active_account_lock(c, claims["sub"])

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

    # Active risk or short lockdown was fetched in parallel with profile; reject immediately if locked
    if active_lock:
        if active_lock.get("kind") == "risk_critical":
            lock_payload = {
                "active": True,
                "extended": False,
                "status": "active",
                "gateway": "risk_engine",
                "kind": "risk_critical",
                "can_its_me_clear": False,
                "reason_code": active_lock.get("reason_code") or "CRITICAL_RISK_LOCKDOWN",
                "locked_until": active_lock.get("locked_until"),
                "server_now": active_lock.get("server_now"),
                "lockdown_id": active_lock.get("lockdown_id") or active_lock.get("id"),
                "suggest_reset": True,
            }
            lock_msg = "Account locked due to critical risk score. Wait for the 3-hour lock period to complete."
        else:
            lock_payload = serialize_lockdown_payload(active_lock)
            lock_msg = "Account is currently under Security Lockdown."
        return (
            False,
            None,
            "",
            auth_method,
            (423, "ACCOUNT_LOCKDOWN", lock_msg, lock_payload),
        )
    g.active_lockdown_verified = True

    if int(profile.get("session_version", 1)) != int(claims.get("sv", -1)):
        return False, None, "", "keystroke", (401, "SESSION_REVOKED", "Session revoked. Please log in again.")

    return True, profile, claims.get("csrf", ""), auth_method, None


def _build_auth_error_response(err: tuple):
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
            set_lockdown_cookie(
                resp,
                extra["lockdown_id"],
                extra["locked_until"],
                kind=extra.get("kind") or "short",
            )
        return resp
    return jsonify(payload), status


def _enforce_role_and_account_constraints(
    profile: dict,
    roles: tuple[str, ...] | None = None,
    account_types: tuple[str, ...] | None = None,
):
    if roles:
        user_role = str(profile.get("role") or "USER").upper()
        allowed_roles = {str(r).upper() for r in roles}
        if user_role not in allowed_roles:
            return jsonify({"code": "FORBIDDEN", "message": "Role not authorized for this resource."}), 403
    if account_types:
        acct_type = str(profile.get("account_type") or "main").lower()
        allowed_types = {str(t).lower() for t in account_types}
        if acct_type not in allowed_types:
            return jsonify({"code": "FORBIDDEN", "message": "Account type not permitted for this action."}), 403
    return None


def public_route(reason: str = ""):
    """Explicitly marks a Flask view as public so the central deny-by-default guard permits anonymous access."""

    def decorator(fn):
        fn._mfbas_public = True
        fn._mfbas_access = "public"
        fn._mfbas_guard_reason = reason
        return fn

    return decorator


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


def auth_required(
    require_csrf: bool = True,
    roles: tuple[str, ...] | list[str] | None = None,
    account_types: tuple[str, ...] | list[str] | None = None,
):
    """Decorator declaring protected route policy & enforcing session, lockdown, role, and account-type checks."""
    norm_roles = tuple(str(r).upper() for r in roles) if roles else None
    norm_types = tuple(str(t).lower() for t in account_types) if account_types else None

    def decorator(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            # Reuse central before_request verification if already verified cleanly at matching CSRF strictness
            if getattr(g, "_central_guard_verified", False) and (
                not require_csrf or getattr(g, "_central_guard_csrf_checked", False)
            ):
                forbidden_resp = _enforce_role_and_account_constraints(
                    g.current_user, roles=norm_roles, account_types=norm_types
                )
                if forbidden_resp:
                    return forbidden_resp
                return fn(*args, **kwargs)

            ok, profile, csrf_token, auth_method, err = _resolve_session(require_csrf=require_csrf)
            if not ok:
                return _build_auth_error_response(err)

            forbidden_resp = _enforce_role_and_account_constraints(
                profile, roles=norm_roles, account_types=norm_types
            )
            if forbidden_resp:
                return forbidden_resp

            g.current_user = profile
            g.csrf_token = csrf_token
            g.auth_method = auth_method
            return fn(*args, **kwargs)

        wrapper._mfbas_protected = True
        wrapper._mfbas_access = "protected"
        wrapper._mfbas_require_csrf = bool(require_csrf)
        wrapper._mfbas_roles = norm_roles
        wrapper._mfbas_account_types = norm_types
        return wrapper

    return decorator


PUBLIC_BUILTIN_ENDPOINTS = frozenset({"static"})


def register_central_security_guard(app) -> None:
    """
    Registers ONE deny-by-default before_request guard across every Flask route.
    Any route not explicitly marked @public_route automatically enforces:
      - Valid signed JWT session & O(1) JTI revocation
      - Server-authoritative session_version match
      - Active critical risk lockdown or short lockdown rejection (423 ACCOUNT_LOCKDOWN)
      - CSRF double-submit verification on mutating requests (unless route opts out)
      - Optional role / account_type authorization constraints
    """

    @app.before_request
    def _central_security_guard():
        if request.method == "OPTIONS" or request.endpoint is None:
            return None

        endpoint = request.endpoint
        if endpoint in PUBLIC_BUILTIN_ENDPOINTS:
            return None

        view_fn = app.view_functions.get(endpoint)
        if view_fn is None or getattr(view_fn, "_mfbas_public", False):
            return None

        g._central_guard_verified = False
        g._central_guard_csrf_checked = False

        # Deny-by-default for non-GET/HEAD mutating methods even if route omitted @auth_required
        is_mutating = request.method in ("POST", "PUT", "PATCH", "DELETE")
        req_csrf = bool(getattr(view_fn, "_mfbas_require_csrf", is_mutating))

        ok, profile, csrf_token, auth_method, err = _resolve_session(require_csrf=req_csrf)
        if not ok:
            return _build_auth_error_response(err)

        roles = getattr(view_fn, "_mfbas_roles", None)
        acct_types = getattr(view_fn, "_mfbas_account_types", None)
        forbidden_resp = _enforce_role_and_account_constraints(
            profile, roles=roles, account_types=acct_types
        )
        if forbidden_resp:
            return forbidden_resp

        g.current_user = profile
        g.csrf_token = csrf_token
        g.auth_method = auth_method
        g._central_guard_verified = True
        g._central_guard_csrf_checked = req_csrf
        return None


def get_route_security_inventory(app) -> list[dict]:
    """Returns full audited route table classifying every registered endpoint."""
    rows = []
    for rule in sorted(app.url_map.iter_rules(), key=lambda r: (r.rule, r.endpoint)):
        if rule.endpoint in PUBLIC_BUILTIN_ENDPOINTS:
            continue
        view_fn = app.view_functions.get(rule.endpoint)
        is_pub = bool(view_fn and getattr(view_fn, "_mfbas_public", False))
        is_dec = bool(view_fn and getattr(view_fn, "_mfbas_protected", False))
        methods = sorted(m for m in (rule.methods or set()) if m not in ("HEAD", "OPTIONS"))
        rows.append(
            {
                "path": rule.rule,
                "methods": methods,
                "endpoint": rule.endpoint,
                "access": "PUBLIC" if is_pub else "PROTECTED",
                "guard": "public_route" if is_pub else ("central+auth_required" if is_dec else "central_default_only"),
                "roles": list(getattr(view_fn, "_mfbas_roles", None) or (["ANY"] if is_pub else ["USER", "ADMIN"])),
                "csrfRequired": False if is_pub else bool(getattr(view_fn, "_mfbas_require_csrf", False)),
                "explicitlyClassified": bool(is_pub or is_dec),
            }
        )
    return rows


def assert_no_unguarded_routes(app) -> None:
    """Raises AssertionError if any non-public route lacks explicit guard classification."""
    unclassified = [
        item for item in get_route_security_inventory(app) if not item["explicitlyClassified"]
    ]
    if unclassified:
        names = ", ".join(f"{u['methods']} {u['path']} ({u['endpoint']})" for u in unclassified)
        raise AssertionError(f"Unclassified / unguarded Flask routes detected: {names}")
