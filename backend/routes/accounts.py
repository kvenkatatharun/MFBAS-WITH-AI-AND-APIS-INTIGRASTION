"""
Sub-Account Management API Routes (/api/accounts/*)
- GET    /api/accounts/sub               Lists main account's linked sub accounts (or parent info for sub account)
- POST   /api/accounts/sub               Creates an OTP-ZEN-ready sub account directly under caller's main account
- POST   /api/accounts/sub/<id>/switch   Passwordlessly logs an authenticated main account into its owned sub account
- POST   /api/accounts/return-primary    Returns cleanly from a switched sub-account session back to the primary account
- DELETE /api/accounts/sub/<id>          Removes an owned sub account cleanly (password + typed sub username)
"""
from datetime import datetime, timezone
import logging

from flask import Blueprint, g, jsonify, make_response, request
from pydantic import BaseModel, Field, ValidationError

from config import Config
from extensions import limiter
from middleware.auth_required import (
    auth_required,
    issue_session_tokens,
    revoke_session_token,
)
from routes.auth import (
    EMAIL_RE,
    USERNAME_RE,
    _clear_session_cookies,
    _client_ip,
    _error,
    _lockdown_error_response,
    _set_session_cookies,
)
from services.accounts import (
    UUID_RE,
    AccountCleanupError,
    SubAccountRuleError,
    create_sub_account,
    delete_user_full_cleanup,
    is_sub_account,
    list_sub_accounts_summary,
    record_return_to_primary_audit,
    serialize_session_user,
    switch_primary_to_sub_account,
    validate_parent_for_return,
)
from services.crypto import validate_password_strength
from services.device import classify_device, format_attempt_reason
from services.lockdown import get_active_lockdown_for_user, serialize_lockdown_payload
from services.risk_engine import resolve_active_account_lock
from services.supabase_client import (
    classify_supabase_error,
    get_admin_client,
    verify_user_password,
)

accounts_bp = Blueprint("accounts", __name__, url_prefix="/api/accounts")
logger = logging.getLogger("mfbas.accounts.routes")


def _sub_create_rate_key() -> str:
    user = getattr(g, "current_user", None) or {}
    return f"sub-create:{user.get('id') or _client_ip()}"


class CreateSubAccountSchema(BaseModel):
    role: str | None = Field(None, min_length=4, max_length=10)
    username: str = Field(..., min_length=3, max_length=24)
    email: str = Field(..., min_length=5, max_length=120)
    password: str = Field(..., min_length=8, max_length=128)
    display_name: str | None = Field(None, max_length=48)
    mainPassword: str | None = Field(None, max_length=128)


class RemoveSubAccountSchema(BaseModel):
    username: str = Field(..., min_length=3, max_length=24)
    password: str = Field(..., min_length=1, max_length=128)


@accounts_bp.get("/sub")
@auth_required(require_csrf=False)
def list_sub_accounts():
    user = g.current_user
    admin = get_admin_client()
    try:
        summary = list_sub_accounts_summary(admin, user, include_items=True)
    except Exception as exc:
        status, code, msg = classify_supabase_error(
            exc, default_code="DATABASE_ERROR", default_message="Unable to load sub accounts."
        )
        return _error(status, code, msg)

    return jsonify(summary), 200


@accounts_bp.post("/sub")
@auth_required(require_csrf=True)
@limiter.limit("10 per hour", key_func=_sub_create_rate_key)
def add_sub_account():
    user = g.current_user

    if is_sub_account(user):
        return _error(
            403,
            "SUB_ACCOUNT_CANNOT_ADD",
            "Sub accounts cannot create additional sub accounts.",
        )

    body = request.get_json(silent=True) or {}
    try:
        data = CreateSubAccountSchema(**body)
    except ValidationError as exc:
        return _error(422, "VALIDATION_ERROR", exc.errors()[0]["msg"])

    username = data.username.strip()
    email = data.email.strip().lower()
    display_name = (data.display_name or "").strip()
    target_role = (data.role or user.get("role") or "USER").strip().upper()

    if not USERNAME_RE.match(username):
        return _error(
            422,
            "INVALID_USERNAME",
            "Username must be 3-24 letters, numbers, or underscores.",
        )
    if not EMAIL_RE.match(email):
        return _error(422, "INVALID_EMAIL", "Please provide a valid email address.")
    if not validate_password_strength(data.password):
        return _error(
            422,
            "WEAK_PASSWORD",
            "Password must be at least 8 characters and include uppercase, lowercase, and a number.",
        )

    if Config.REQUIRE_PASSWORD_CONFIRM_ON_ADD:
        if not data.mainPassword or not verify_user_password(user["email"], data.mainPassword):
            return _error(401, "INVALID_CREDENTIALS", "Main account password confirmation failed.")

    admin = get_admin_client()
    ip = _client_ip()
    device_class = classify_device(request)

    try:
        created_res = create_sub_account(
            admin,
            user,
            role=target_role,
            username=username,
            email=email,
            password=data.password,
            display_name=display_name,
            ip=ip,
            user_agent=request.headers.get("User-Agent", ""),
            device_class=device_class,
        )
    except SubAccountRuleError as rule_err:
        return _error(rule_err.status, rule_err.code, rule_err.message)
    except Exception as exc:
        logger.warning(f"sub_account_create_failed reason={type(exc).__name__}")
        err_msg = str(exc).lower()
        if "already" in err_msg or "registered" in err_msg or "exists" in err_msg:
            return _error(409, "ACCOUNT_EXISTS", "Username or email is already registered.")
        status, code, msg = classify_supabase_error(
            exc, default_code="SUB_ACCOUNT_CREATE_FAILED", default_message="Could not create sub account."
        )
        return _error(status, code, msg)

    return (
        jsonify(
            {
                "message": f"Sub account {username} created ({target_role}).",
                **created_res,
            }
        ),
        201,
    )


@accounts_bp.delete("/sub/<sub_id>")
@auth_required(require_csrf=True)
@limiter.limit("15 per hour")
def delete_sub_account(sub_id: str):
    if not Config.ALLOW_MAIN_TO_REMOVE_SUB:
        return _error(
            403,
            "SUB_ACCOUNT_REMOVE_DISABLED",
            "Removing sub accounts is disabled by configuration.",
        )

    user = g.current_user
    if is_sub_account(user):
        return _error(
            403,
            "SUB_ACCOUNT_CANNOT_ADD",
            "Sub accounts cannot manage linked accounts.",
        )

    # Probe resistance: invalid IDs or non-owned IDs return identical 404 NOT_FOUND
    if not UUID_RE.match(sub_id or ""):
        return _error(404, "NOT_FOUND", "Sub account not found.")

    body = request.get_json(silent=True) or {}
    try:
        data = RemoveSubAccountSchema(**body)
    except ValidationError as exc:
        return _error(422, "VALIDATION_ERROR", exc.errors()[0]["msg"])

    admin = get_admin_client()
    try:
        child_res = (
            admin.table("profiles")
            .select("id,username,email,role,avatar_path,parent_id,account_type")
            .eq("id", sub_id)
            .eq("parent_id", user["id"])
            .limit(1)
            .execute()
        )
        child = (child_res.data or [None])[0]
    except Exception as exc:
        status, code, msg = classify_supabase_error(
            exc, default_code="DATABASE_ERROR", default_message="Unable to look up sub account."
        )
        return _error(status, code, msg)

    if not child:
        return _error(404, "NOT_FOUND", "Sub account not found.")

    if data.username.strip() != child["username"]:
        return _error(
            422,
            "USERNAME_MISMATCH",
            "Entered username does not match that sub account.",
        )

    if not verify_user_password(user["email"], data.password):
        return _error(401, "INVALID_CREDENTIALS", "Main account password verification failed.")

    ip = _client_ip()
    device_class = classify_device(request)

    try:
        delete_user_full_cleanup(
            admin,
            child,
            notify_sub_main_username=user["username"],
            ip=ip,
        )
    except AccountCleanupError as clean_err:
        status, code, msg = classify_supabase_error(
            clean_err.cause,
            default_code="DELETE_FAILED",
            default_message=f"Sub account removal failed while cleaning up {clean_err.step_name}. Please retry.",
        )
        return _error(status, code, msg)

    try:
        admin.table("login_attempts").insert(
            {
                "user_id": user["id"],
                "ip": ip,
                "success": True,
                "reason": format_attempt_reason("SUB_ACCOUNT_REMOVED", device_class),
                "created_at": datetime.now(timezone.utc).isoformat(),
            }
        ).execute()
    except Exception:
        logger.warning("sub_account_removed_audit_skipped")

    summary = list_sub_accounts_summary(admin, user, include_items=False)
    return (
        jsonify(
            {
                "message": f"Sub account {child['username']} removed permanently.",
                "removedId": sub_id,
                "slotsUsed": summary["slotsUsed"],
                "maxSubAccounts": summary["maxSubAccounts"],
                "slotsLabel": summary["slotsLabel"],
            }
        ),
        200,
    )


@accounts_bp.post("/sub/<sub_id>/switch")
@auth_required(require_csrf=True)
@limiter.limit("30 per hour")
def switch_to_sub(sub_id: str):
    """Switches an authenticated MAIN account (ADMIN or USER) into an owned sub account cleanly."""
    main_user = g.current_user
    admin = get_admin_client()
    ip = _client_ip()
    device_class = classify_device(request)

    try:
        sub_profile, slot = switch_primary_to_sub_account(
            admin,
            main_user,
            sub_id,
            ip=ip,
            device_class=device_class,
        )
    except SubAccountRuleError as rule_err:
        return _error(rule_err.status, rule_err.code, rule_err.message)
    except Exception as exc:
        status, code, msg = classify_supabase_error(
            exc, default_code="SWITCH_FAILED", default_message="Unable to switch to sub account."
        )
        return _error(status, code, msg)

    switch_context = {
        "parent_id": main_user["id"],
        "parent_username": main_user["username"],
        "slot": slot,
        "parent_auth_method": getattr(g, "auth_method", "keystroke"),
        "parent_session_version": int(main_user.get("session_version", 1)),
    }

    revoke_session_token(request.cookies.get(Config.SESSION_COOKIE_NAME))
    session_jwt, csrf_token = issue_session_tokens(
        sub_profile,
        auth_method="primary_switch",
        switch_context=switch_context,
    )
    user_payload = serialize_session_user(
        sub_profile,
        auth_method="primary_switch",
        switch_context=switch_context,
        parent_username=main_user["username"],
    )
    resp = make_response(
        jsonify(
            {
                "message": f"Signed in to Sub Account {slot} ({sub_profile['username']}).",
                "csrfToken": csrf_token,
                "user": user_payload,
            }
        ),
        200,
    )
    _set_session_cookies(resp, session_jwt, csrf_token)
    return resp


@accounts_bp.post("/return-primary")
@auth_required(require_csrf=True)
@limiter.limit("30 per hour")
def return_to_primary():
    """Returns from a primary-switched sub account session back into the linked primary account."""
    sub_user = g.current_user
    switch_ctx = getattr(g, "switch_context", None)
    admin = get_admin_client()
    ip = _client_ip()
    device_class = classify_device(request)

    try:
        parent, slot = validate_parent_for_return(admin, switch_ctx)
    except SubAccountRuleError as rule_err:
        resp = make_response(jsonify({"code": rule_err.code, "message": rule_err.message}), rule_err.status)
        if rule_err.status == 401:
            _clear_session_cookies(resp)
        return resp
    except Exception as exc:
        status, code, msg = classify_supabase_error(
            exc, default_code="RETURN_FAILED", default_message="Unable to restore primary session."
        )
        return _error(status, code, msg)

    active_lock = resolve_active_account_lock(admin, parent["id"])
    if active_lock:
        revoke_session_token(request.cookies.get(Config.SESSION_COOKIE_NAME))
        resp = _lockdown_error_response(
            active_lock,
            "Primary account is under Security Lockdown.",
        )
        _clear_session_cookies(resp)
        return resp

    record_return_to_primary_audit(
        admin,
        sub_id=sub_user["id"],
        parent_id=parent["id"],
        slot=slot,
        ip=ip,
        device_class=device_class,
    )

    revoke_session_token(request.cookies.get(Config.SESSION_COOKIE_NAME))
    parent_method = switch_ctx.get("parent_auth_method", "keystroke")
    session_jwt, csrf_token = issue_session_tokens(parent, auth_method=parent_method)
    parent_payload = serialize_session_user(parent, auth_method=parent_method)

    resp = make_response(
        jsonify(
            {
                "message": f"Returned to primary account ({parent['username']}).",
                "csrfToken": csrf_token,
                "user": parent_payload,
            }
        ),
        200,
    )
    _set_session_cookies(resp, session_jwt, csrf_token)
    return resp
