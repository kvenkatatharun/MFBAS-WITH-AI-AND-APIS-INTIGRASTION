"""
Recovery Email (Backup Access) Routes (/api/recovery/*)
- Strictly available to MAIN accounts (USER & ADMIN); returns 403 BACKUP_NOT_FOR_SUB_ACCOUNT for sub accounts
- Password + 5-digit verification code required for adding, changing, and removing
- Code for add/change goes ONLY to the NEW email; code for remove goes to PRIMARY (or backup fallback)
- Always returns masked addresses only in JSON responses
"""
import logging

from flask import Blueprint, g, jsonify, request
from pydantic import BaseModel, Field, ValidationError

from config import Config
from extensions import limiter
from middleware.auth_required import auth_required
from routes.auth import EMAIL_RE, _client_ip, _error
from services.accounts import is_sub_account
from services.device import classify_device
from services.notify import send_recovery_code_email, send_recovery_status_alert_email
from services.recovery import (
    RecoveryRuleError,
    begin_backup_add_or_change,
    begin_backup_remove,
    cancel_pending_recovery,
    get_recovery_row,
    mask_email,
    resend_backup_code,
    serialize_recovery_state,
    verify_backup_code,
)
from services.supabase_client import classify_supabase_error, get_admin_client, verify_user_password

recovery_bp = Blueprint("recovery", __name__, url_prefix="/api/recovery")
logger = logging.getLogger("mfbas.recovery.routes")


def _sub_guard(user: dict):
    if is_sub_account(user):
        return _error(
            403,
            "BACKUP_NOT_FOR_SUB_ACCOUNT",
            "Backup recovery email is only available on main accounts.",
        )
    return None


class RecoveryRequestSchema(BaseModel):
    backupEmail: str = Field(..., min_length=5, max_length=120)
    password: str = Field(..., min_length=1, max_length=128)


class RecoveryVerifySchema(BaseModel):
    code: str = Field(..., min_length=1, max_length=16)


class RecoveryRemoveRequestSchema(BaseModel):
    password: str = Field(..., min_length=1, max_length=128)
    useBackupInbox: bool = False


class RecoveryRemoveVerifySchema(BaseModel):
    password: str = Field(..., min_length=1, max_length=128)
    code: str = Field(..., min_length=1, max_length=16)


@recovery_bp.get("")
@auth_required(require_csrf=False)
def get_recovery():
    user = g.current_user
    blocked = _sub_guard(user)
    if blocked:
        return blocked

    admin = get_admin_client()
    row = get_recovery_row(admin, user["id"])
    return jsonify({"recovery": serialize_recovery_state(row)}), 200


@recovery_bp.post("/request")
@auth_required(require_csrf=True)
@limiter.limit("20 per hour")
def request_backup_email():
    user = g.current_user
    blocked = _sub_guard(user)
    if blocked:
        return blocked

    body = request.get_json(silent=True) or {}
    try:
        data = RecoveryRequestSchema(**body)
    except ValidationError as exc:
        return _error(422, "VALIDATION_ERROR", exc.errors()[0]["msg"])

    candidate = data.backupEmail.strip().lower()
    if not EMAIL_RE.match(candidate):
        return _error(422, "INVALID_EMAIL", "Please enter a valid backup email address.")

    if not verify_user_password(user["email"], data.password):
        return _error(401, "INVALID_CREDENTIALS", "Incorrect account password.")

    admin = get_admin_client()
    ip = _client_ip()
    device_class = classify_device(request)

    try:
        updated, plain_code, purpose = begin_backup_add_or_change(
            admin, user, candidate, ip=ip, device_class=device_class
        )
    except RecoveryRuleError as err:
        return _error(err.status, err.code, err.message, err.extra)
    except Exception as exc:
        status, code, msg = classify_supabase_error(
            exc, default_code="DATABASE_ERROR", default_message="Could not initiate backup verification."
        )
        return _error(status, code, msg)

    queued = send_recovery_code_email(
        user,
        plain_code,
        candidate,
        purpose=purpose,
        ctx={"ip": ip, "user_agent": request.headers.get("User-Agent", ""), "device_class": device_class},
    )
    del plain_code

    if not queued:
        cancel_pending_recovery(admin, user)
        return _error(
            503,
            "MAIL_SEND_FAILED",
            "Could not send verification email to your backup address. Please check SMTP configuration.",
        )

    state = serialize_recovery_state(updated)
    return (
        jsonify(
            {
                "message": f"5-digit verification code sent to {mask_email(candidate)}.",
                "recovery": state,
            }
        ),
        200,
    )


@recovery_bp.post("/verify")
@auth_required(require_csrf=True)
@limiter.limit("30 per hour")
def verify_add_or_change():
    user = g.current_user
    blocked = _sub_guard(user)
    if blocked:
        return blocked

    body = request.get_json(silent=True) or {}
    try:
        data = RecoveryVerifySchema(**body)
    except ValidationError as exc:
        return _error(422, "VALIDATION_ERROR", exc.errors()[0]["msg"])

    admin = get_admin_client()
    ip = _client_ip()
    device_class = classify_device(request)

    try:
        res = verify_backup_code(
            admin,
            user,
            data.code,
            ip=ip,
            device_class=device_class,
        )
    except RecoveryRuleError as err:
        return _error(err.status, err.code, err.message, err.extra)
    except Exception as exc:
        status, code, msg = classify_supabase_error(
            exc, default_code="DATABASE_ERROR", default_message="Unable to verify backup code."
        )
        return _error(status, code, msg)

    send_recovery_status_alert_email(
        user,
        event_type=res["event"],
        new_backup_email=res.get("newBackupEmail"),
        old_backup_email=res.get("oldBackupEmail"),
        ctx={"ip": ip, "user_agent": request.headers.get("User-Agent", ""), "device_class": device_class},
    )

    msg = (
        f"Backup email verified ({mask_email(res.get('newBackupEmail'))})."
        if res["event"] != "removed"
        else "Backup recovery email removed."
    )
    return jsonify({"message": msg, "recovery": res["recovery"]}), 200


@recovery_bp.post("/resend")
@auth_required(require_csrf=True)
@limiter.limit("20 per hour")
def resend_recovery_code_route():
    user = g.current_user
    blocked = _sub_guard(user)
    if blocked:
        return blocked

    admin = get_admin_client()
    ip = _client_ip()
    device_class = classify_device(request)

    try:
        updated, plain_code, recipient, purpose = resend_backup_code(admin, user)
    except RecoveryRuleError as err:
        return _error(err.status, err.code, err.message, err.extra)
    except Exception as exc:
        status, code, msg = classify_supabase_error(
            exc, default_code="DATABASE_ERROR", default_message="Unable to resend backup verification code."
        )
        return _error(status, code, msg)

    queued = send_recovery_code_email(
        user,
        plain_code,
        recipient,
        purpose=purpose,
        ctx={"ip": ip, "user_agent": request.headers.get("User-Agent", ""), "device_class": device_class},
    )
    del plain_code

    if not queued:
        return _error(503, "MAIL_SEND_FAILED", "Could not resend verification email. Please try again.")

    return (
        jsonify(
            {
                "message": f"New verification code sent to {mask_email(recipient)}.",
                "recovery": serialize_recovery_state(updated),
            }
        ),
        200,
    )


@recovery_bp.post("/cancel")
@auth_required(require_csrf=True)
def cancel_recovery_route():
    user = g.current_user
    blocked = _sub_guard(user)
    if blocked:
        return blocked

    admin = get_admin_client()
    state = cancel_pending_recovery(admin, user)
    return jsonify({"message": "Pending verification cancelled.", "recovery": state}), 200


@recovery_bp.post("/remove/request")
@auth_required(require_csrf=True)
@limiter.limit("15 per hour")
def request_remove_backup():
    user = g.current_user
    blocked = _sub_guard(user)
    if blocked:
        return blocked

    body = request.get_json(silent=True) or {}
    try:
        data = RecoveryRemoveRequestSchema(**body)
    except ValidationError as exc:
        return _error(422, "VALIDATION_ERROR", exc.errors()[0]["msg"])

    if not verify_user_password(user["email"], data.password):
        return _error(401, "INVALID_CREDENTIALS", "Incorrect account password.")

    admin = get_admin_client()
    ip = _client_ip()
    device_class = classify_device(request)

    try:
        updated, plain_code, recipient = begin_backup_remove(
            admin,
            user,
            use_backup_inbox=data.useBackupInbox,
            ip=ip,
            device_class=device_class,
        )
    except RecoveryRuleError as err:
        return _error(err.status, err.code, err.message, err.extra)
    except Exception as exc:
        status, code, msg = classify_supabase_error(
            exc, default_code="DATABASE_ERROR", default_message="Unable to send removal code."
        )
        return _error(status, code, msg)

    queued = send_recovery_code_email(
        user,
        plain_code,
        recipient,
        purpose="remove",
        ctx={"ip": ip, "user_agent": request.headers.get("User-Agent", ""), "device_class": device_class},
    )
    del plain_code

    if not queued:
        cancel_pending_recovery(admin, user)
        return _error(503, "MAIL_SEND_FAILED", "Could not send removal verification code.")

    return (
        jsonify(
            {
                "message": f"Removal confirmation code sent to {mask_email(recipient)}.",
                "recovery": serialize_recovery_state(updated),
            }
        ),
        200,
    )


@recovery_bp.post("/remove/verify")
@auth_required(require_csrf=True)
@limiter.limit("20 per hour")
def verify_remove_backup():
    user = g.current_user
    blocked = _sub_guard(user)
    if blocked:
        return blocked

    body = request.get_json(silent=True) or {}
    try:
        data = RecoveryRemoveVerifySchema(**body)
    except ValidationError as exc:
        return _error(422, "VALIDATION_ERROR", exc.errors()[0]["msg"])

    if not verify_user_password(user["email"], data.password):
        return _error(401, "INVALID_CREDENTIALS", "Incorrect account password.")

    admin = get_admin_client()
    ip = _client_ip()
    device_class = classify_device(request)

    try:
        res = verify_backup_code(
            admin,
            user,
            data.code,
            expected_purpose="remove",
            ip=ip,
            device_class=device_class,
        )
    except RecoveryRuleError as err:
        return _error(err.status, err.code, err.message, err.extra)
    except Exception as exc:
        status, code, msg = classify_supabase_error(
            exc, default_code="DATABASE_ERROR", default_message="Unable to verify removal code."
        )
        return _error(status, code, msg)

    send_recovery_status_alert_email(
        user,
        event_type="removed",
        new_backup_email=None,
        old_backup_email=res.get("oldBackupEmail"),
        ctx={"ip": ip, "user_agent": request.headers.get("User-Agent", ""), "device_class": device_class},
    )

    return jsonify({"message": "Backup recovery email removed.", "recovery": res["recovery"]}), 200
