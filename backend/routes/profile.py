"""
Private Avatar & Authenticated Profile Management Routes (/api/profile/*)
- Avatar Upload / Retrieve / Delete delegating Pillow re-encode & private Storage to services/avatar.py
- Explicit error codes: 400 BAD_FILE, 413 TOO_LARGE, 403 CSRF (in middleware), 500 STORAGE_ERROR
- PATCH /api/profile: editable username (3-24 chars, unique), displayName, bio (120 chars max)
  with strict lock enforcement for role/tier/band/enrolledWpm/keystroke
- POST /api/profile/password: verifies current password, revokes other sessions, sends security mail
- POST /api/profile/email/request-otp & /confirm: verifies 5-digit OTP ZEN ('email_change') sent to NEW email,
  notifies OLD email, then updates Supabase Auth & profiles
"""
from datetime import datetime, timedelta, timezone
import logging
import math
import time

from flask import Blueprint, current_app, g, has_request_context, jsonify, make_response, request
from pydantic import BaseModel, Field, ValidationError

from config import Config, get_band_bounds_by_name
from extensions import limiter
from middleware.auth_required import auth_required, issue_session_tokens
from routes.auth import EMAIL_RE, USERNAME_RE, _client_ip, _error, _set_session_cookies
from services.accounts import get_parent_username, is_sub_account
from services.avatar import (
    MAX_RAW_UPLOAD_BYTES,
    SIGNED_URL_TTL_SECONDS,
    AvatarProcessingError,
    delete_avatar_object_best_effort,
    get_signed_avatar_url,
    reencode_avatar_webp,
    upload_avatar_bytes,
)
from services.crypto import validate_password_strength
from services.notify import (
    send_email_change_notice_email,
    send_email_change_otp_email,
    send_password_changed_email,
    send_profile_updated_email,
)
from services.otp import (
    OTP_PURPOSE_EMAIL_CHANGE,
    generate_otp_code,
    hash_otp_code,
    is_valid_otp_format,
    verify_otp_hash,
)
from services.recovery import get_active_backup_email, is_email_taken_globally
from services.supabase_client import (
    classify_supabase_error,
    get_admin_client,
    verify_user_password,
)

profile_bp = Blueprint("profile", __name__, url_prefix="/api/profile")
logger = logging.getLogger("mfbas.profile")

LOCKED_PROFILE_KEYS = {
    "role",
    "tier",
    "tierLocked",
    "tier_locked",
    "band",
    "enrolledWpm",
    "enrolled_wpm",
    "keystroke",
    "enrollmentStatus",
    "enrollment_status",
}


def _avatar_rate_key() -> str:
    user = getattr(g, "current_user", None) or {}
    return f"avatar-upload:{user.get('id') or request.remote_addr}"


def _profile_rate_key() -> str:
    user = getattr(g, "current_user", None) or {}
    return f"profile-edit:{user.get('id') or request.remote_addr}"


def _profile_pw_rate_key() -> str:
    user = getattr(g, "current_user", None) or {}
    return f"profile-pw:{user.get('id') or request.remote_addr}"


def _email_otp_rate_key() -> str:
    user = getattr(g, "current_user", None) or {}
    return f"profile-email-otp:{user.get('id') or request.remote_addr}"


def _otp_pepper() -> str:
    return Config.OTP_PEPPER or Config.JWT_SECRET or Config.KEYSTROKE_ENC_KEY


def _serialize_user_profile(row: dict, auth_method: str = "keystroke") -> dict:
    enrollment_status = row.get("enrollment_status") or "full"
    tier_name = row.get("tier") or "Initiate"
    if enrollment_status == "otp_only" or tier_name == "OTP Only":
        band_start_val, band_end_val = None, None
    else:
        bs, be = get_band_bounds_by_name(tier_name)
        band_start_val = int(bs)
        band_end_val = None if math.isinf(be) else int(be)

    acct_type = "sub" if is_sub_account(row) else "main"
    parent_username = get_parent_username(get_admin_client(), row) if acct_type == "sub" else None
    switch_ctx = getattr(g, "switch_context", None) if has_request_context() else None

    return {
        "id": row["id"],
        "username": row["username"],
        "displayName": row.get("display_name") or "",
        "bio": row.get("bio") or "",
        "email": row["email"],
        "role": row["role"],
        "tier": tier_name,
        "tier_locked": row.get("tier_locked", True),
        "enrollmentStatus": enrollment_status,
        "accountType": acct_type,
        "parentId": row.get("parent_id"),
        "parentUsername": parent_username,
        "switchedFromPrimary": bool(switch_ctx) and acct_type == "sub",
        "subSlot": int(switch_ctx["slot"]) if switch_ctx and acct_type == "sub" and switch_ctx.get("slot") else None,
        "signedInViaBackup": bool(getattr(g, "signed_in_via_backup", False)) if has_request_context() and acct_type == "main" else False,
        "avatarPath": row.get("avatar_path"),
        "avatarUpdatedAt": row.get("avatar_updated_at"),
        "bandStart": band_start_val,
        "bandEnd": band_end_val,
        "last_login_at": row.get("last_login_at"),
        "authMethod": auth_method,
    }


class ProfilePatchSchema(BaseModel):
    username: str | None = Field(None, min_length=3, max_length=24)
    displayName: str | None = Field(None, max_length=48)
    bio: str | None = Field(None, max_length=120)


class ChangePasswordSchema(BaseModel):
    currentPassword: str = Field(..., min_length=1, max_length=128)
    newPassword: str = Field(..., min_length=8, max_length=128)
    confirmPassword: str = Field(..., min_length=1, max_length=128)


class EmailChangeRequestSchema(BaseModel):
    newEmail: str = Field(..., min_length=5, max_length=120)


class EmailChangeConfirmSchema(BaseModel):
    newEmail: str = Field(..., min_length=5, max_length=120)
    code: str = Field(..., min_length=1, max_length=16)


@profile_bp.get("/avatar")
@auth_required(require_csrf=False)
@limiter.limit("60 per minute")
def get_avatar():
    user = g.current_user
    avatar_path = user.get("avatar_path")
    if not avatar_path:
        return jsonify({"hasAvatar": False, "signedUrl": None}), 200

    admin = get_admin_client()
    signed_url = get_signed_avatar_url(admin, user["id"], avatar_path)
    return (
        jsonify(
            {
                "hasAvatar": bool(signed_url),
                "signedUrl": signed_url,
                "expiresIn": SIGNED_URL_TTL_SECONDS,
                "avatarUpdatedAt": user.get("avatar_updated_at"),
            }
        ),
        200,
    )


@profile_bp.post("/avatar")
@auth_required(require_csrf=True)
@limiter.limit("10 per hour", key_func=_avatar_rate_key)
def upload_avatar():
    t_req0 = time.perf_counter()
    user = g.current_user

    file_storage = request.files.get("avatar") or request.files.get("file")
    if file_storage is None:
        return _error(400, "BAD_FILE", "Please choose or drop a PNG, JPEG, or WebP image.")

    raw_bytes = file_storage.read(MAX_RAW_UPLOAD_BYTES + 1)
    if not raw_bytes:
        return _error(400, "BAD_FILE", "Uploaded image file is empty.")

    try:
        webp_bytes, proc_timings = reencode_avatar_webp(raw_bytes)
    except AvatarProcessingError as err:
        logger.warning(f"avatar_validation_failed code={err.code} reason={err.detail}")
        extra = {"debugDetail": err.detail} if (Config.DEBUG and err.detail) else None
        return _error(err.status, err.code, err.message, extra=extra)

    admin = get_admin_client()
    try:
        stored = upload_avatar_bytes(admin, user["id"], webp_bytes)
    except AvatarProcessingError as err:
        extra = {"debugDetail": err.detail} if (Config.DEBUG and err.detail) else None
        return _error(err.status, err.code, err.message, extra=extra)

    now_iso = datetime.now(timezone.utc).isoformat()
    t_db0 = time.perf_counter()
    try:
        admin.table("profiles").update(
            {
                "avatar_path": stored["avatarPath"],
                "avatar_updated_at": now_iso,
            }
        ).eq("id", user["id"]).execute()
    except Exception as exc:
        logger.error(f"avatar_db_update_failed reason={type(exc).__name__}")
        status, code, msg = classify_supabase_error(
            exc,
            default_code="STORAGE_ERROR",
            default_message="Could not save avatar reference on profile.",
        )
        return _error(status, code, msg)

    t_db_ms = round((time.perf_counter() - t_db0) * 1000.0, 1)
    total_ms = round((time.perf_counter() - t_req0) * 1000.0, 1)
    timings = {**proc_timings, **stored["timings"], "db_ms": t_db_ms, "total_ms": total_ms}
    logger.info(
        f"avatar_upload_ok size_bytes={len(webp_bytes)} total_ms={total_ms} storage_ms={stored['timings']['storage_upload_ms']}"
    )

    return (
        jsonify(
            {
                "message": "Profile photo updated.",
                "avatarPath": stored["avatarPath"],
                "avatarUpdatedAt": now_iso,
                "signedUrl": stored["signedUrl"],
                "expiresIn": stored["expiresIn"],
                "sizeBytes": len(webp_bytes),
                "timings": timings if Config.DEBUG else {"total_ms": total_ms},
            }
        ),
        200,
    )


@profile_bp.delete("/avatar")
@auth_required(require_csrf=True)
@limiter.limit("20 per hour")
def remove_avatar():
    user = g.current_user
    admin = get_admin_client()

    delete_avatar_object_best_effort(admin, user["id"], user.get("avatar_path"))
    try:
        admin.table("profiles").update(
            {"avatar_path": None, "avatar_updated_at": None}
        ).eq("id", user["id"]).execute()
    except Exception as exc:
        status, code, msg = classify_supabase_error(
            exc,
            default_code="STORAGE_ERROR",
            default_message="Failed to clear avatar reference.",
        )
        return _error(status, code, msg)

    return jsonify({"message": "Profile photo removed.", "avatarPath": None, "avatarUpdatedAt": None}), 200


@profile_bp.patch("")
@auth_required(require_csrf=True)
@limiter.limit("10 per hour", key_func=_profile_rate_key)
def update_profile():
    """Updates editable profile fields (username, display_name, bio) while enforcing locked fields."""
    body = request.get_json(silent=True) or {}

    if any(k in body for k in LOCKED_PROFILE_KEYS):
        return _error(
            403,
            "LOCKED_FIELD",
            "Role, tier, band, enrolled WPM, and keystroke settings are locked. Change via Reset Keystroke Analysis.",
        )

    try:
        data = ProfilePatchSchema(**body)
    except ValidationError as exc:
        return _error(422, "VALIDATION_ERROR", exc.errors()[0]["msg"])

    user = g.current_user
    admin = get_admin_client()
    patch: dict[str, object] = {}
    changed_labels: list[str] = []

    if data.username is not None:
        next_username = data.username.strip()
        if not USERNAME_RE.match(next_username):
            return _error(
                422,
                "INVALID_USERNAME",
                "Username must be 3-24 characters (letters, numbers, underscore).",
            )
        if next_username != user["username"]:
            try:
                dup = (
                    admin.table("profiles")
                    .select("id")
                    .eq("username", next_username)
                    .limit(1)
                    .execute()
                )
            except Exception as exc:
                status, code, msg = classify_supabase_error(
                    exc, default_code="DATABASE_ERROR", default_message="Unable to check username availability."
                )
                return _error(status, code, msg)
            if dup.data and dup.data[0].get("id") != user["id"]:
                return _error(409, "USERNAME_TAKEN", "That username is already taken. Choose another.")
            patch["username"] = next_username
            changed_labels.append("Username")

    if data.displayName is not None:
        next_dn = data.displayName.strip()
        if next_dn != (user.get("display_name") or ""):
            patch["display_name"] = next_dn or None
            changed_labels.append("Display Name")

    if data.bio is not None:
        next_bio = data.bio.strip()
        if len(next_bio) > 120:
            return _error(422, "VALIDATION_ERROR", "Bio must be 120 characters or fewer.")
        if next_bio != (user.get("bio") or ""):
            patch["bio"] = next_bio or None
            changed_labels.append("Bio")

    if not patch:
        return jsonify(
            {
                "message": "No profile changes detected.",
                "profile": _serialize_user_profile(user, getattr(g, "auth_method", "keystroke")),
            }
        ), 200

    try:
        admin.table("profiles").update(patch).eq("id", user["id"]).execute()
    except Exception as exc:
        status, code, msg = classify_supabase_error(
            exc, default_code="DATABASE_ERROR", default_message="Failed to update profile."
        )
        return _error(status, code, msg)

    updated = {**user, **patch}
    auth_method = getattr(g, "auth_method", "keystroke")
    serialized = _serialize_user_profile(updated, auth_method)

    send_profile_updated_email(
        updated,
        changed_labels,
        {
            "ip": _client_ip(),
            "user_agent": request.headers.get("User-Agent", ""),
            "backup_email": get_active_backup_email(admin, user["id"]),
        },
    )

    resp_payload: dict[str, object] = {
        "message": "Profile updated.",
        "profile": serialized,
    }
    if "username" in patch:
        session_jwt, csrf_token = issue_session_tokens(
            updated,
            auth_method=auth_method,
            switch_context=getattr(g, "switch_context", None),
            via_backup=getattr(g, "signed_in_via_backup", False),
        )
        resp_payload["csrfToken"] = csrf_token
        resp = make_response(jsonify(resp_payload), 200)
        _set_session_cookies(resp, session_jwt, csrf_token)
        return resp

    return jsonify(resp_payload), 200


@profile_bp.post("/password")
@auth_required(require_csrf=True)
@limiter.limit("5 per hour", key_func=_profile_pw_rate_key)
def change_password():
    """Verifies current password, updates Supabase Auth, revokes prior sessions, and sends notification email."""
    body = request.get_json(silent=True) or {}
    try:
        data = ChangePasswordSchema(**body)
    except ValidationError as exc:
        return _error(422, "VALIDATION_ERROR", exc.errors()[0]["msg"])

    if data.newPassword != data.confirmPassword:
        return _error(422, "PASSWORD_MISMATCH", "New passwords do not match.")

    if not validate_password_strength(data.newPassword):
        return _error(
            422,
            "WEAK_PASSWORD",
            "Password must be at least 8 characters and include uppercase, lowercase, and a number.",
        )

    user = g.current_user
    if not verify_user_password(user["email"], data.currentPassword):
        return _error(401, "INVALID_CREDENTIALS", "Current password is incorrect.")

    admin = get_admin_client()
    try:
        admin.auth.admin.update_user_by_id(user["id"], {"password": data.newPassword})
    except Exception as exc:
        current_app.logger.error(f"profile_password_update_failed reason={type(exc).__name__}")
        return _error(500, "PASSWORD_UPDATE_FAILED", "Could not update password in auth service.")

    next_sv = int(user.get("session_version", 1)) + 1
    try:
        admin.table("profiles").update({"session_version": next_sv}).eq("id", user["id"]).execute()
    except Exception as exc:
        status, code, msg = classify_supabase_error(
            exc, default_code="DATABASE_ERROR", default_message="Failed to rotate session version."
        )
        return _error(status, code, msg)

    updated_user = {**user, "session_version": next_sv}
    auth_method = getattr(g, "auth_method", "keystroke")
    session_jwt, csrf_token = issue_session_tokens(
        updated_user,
        auth_method=auth_method,
        switch_context=getattr(g, "switch_context", None),
        via_backup=getattr(g, "signed_in_via_backup", False),
    )

    send_password_changed_email(
        updated_user,
        {
            "ip": _client_ip(),
            "user_agent": request.headers.get("User-Agent", ""),
            "backup_email": get_active_backup_email(admin, user["id"]),
        },
    )

    resp = make_response(
        jsonify(
            {
                "message": "Password changed. Other active sessions were signed out.",
                "csrfToken": csrf_token,
            }
        ),
        200,
    )
    _set_session_cookies(resp, session_jwt, csrf_token)
    return resp


@profile_bp.post("/email/request-otp")
@auth_required(require_csrf=True)
@limiter.limit("10 per hour", key_func=_email_otp_rate_key)
def request_email_change_otp():
    """Issues a 5-digit OTP ZEN code ('email_change') strictly to the requested NEW email."""
    body = request.get_json(silent=True) or {}
    try:
        data = EmailChangeRequestSchema(**body)
    except ValidationError as exc:
        return _error(422, "VALIDATION_ERROR", exc.errors()[0]["msg"])

    new_email = data.newEmail.strip().lower()
    if not EMAIL_RE.match(new_email):
        return _error(422, "INVALID_EMAIL", "Enter a valid new email address.")

    user = g.current_user
    if new_email == (user.get("email") or "").lower():
        return _error(422, "SAME_EMAIL", "New email must be different from your current email.")

    admin = get_admin_client()
    try:
        taken, _reason = is_email_taken_globally(admin, new_email, exclude_user_id=user["id"])
    except Exception as exc:
        status, code, msg = classify_supabase_error(
            exc, default_code="DATABASE_ERROR", default_message="Unable to verify email availability."
        )
        return _error(status, code, msg)

    if taken:
        return _error(409, "EMAIL_EXISTS", "This email is already registered with another account.")

    now = datetime.now(timezone.utc)
    now_iso = now.isoformat()
    expires_iso = (now + timedelta(seconds=Config.OTP_TTL_SECONDS)).isoformat()

    # Invalidate prior unused email_change codes cleanly without affecting OTP ZEN login codes
    try:
        existing_rows = (
            admin.table("otp_codes")
            .select("id,purpose,used_at")
            .eq("user_id", user["id"])
            .order("created_at", desc=True)
            .limit(20)
            .execute()
        ).data or []
        for row in existing_rows:
            if row.get("purpose") == OTP_PURPOSE_EMAIL_CHANGE and row.get("used_at") is None and row.get("id"):
                admin.table("otp_codes").update({"used_at": now_iso}).eq("id", row["id"]).execute()
    except Exception:
        pass

    code = generate_otp_code(Config.OTP_LENGTH)
    code_hash = hash_otp_code(
        code,
        f"{user['id']}:{new_email}",
        _otp_pepper(),
        purpose=OTP_PURPOSE_EMAIL_CHANGE,
    )

    try:
        admin.table("otp_codes").insert(
            {
                "user_id": user["id"],
                "purpose": OTP_PURPOSE_EMAIL_CHANGE,
                "target_email": new_email,
                "code_hash": code_hash,
                "expires_at": expires_iso,
                "attempts": 0,
                "used_at": None,
                "created_at": now_iso,
            }
        ).execute()
    except Exception as exc:
        status, code_err, msg = classify_supabase_error(
            exc, default_code="DATABASE_ERROR", default_message="Unable to issue email verification code."
        )
        return _error(status, code_err, msg)

    queued = send_email_change_otp_email(
        user,
        code,
        new_email,
        ctx={"ip": _client_ip(), "user_agent": request.headers.get("User-Agent", "")},
    )
    del code

    if not queued:
        return _error(503, "MAIL_SEND_FAILED", "Could not queue verification email to new address.")

    return (
        jsonify(
            {
                "message": f"5-digit OTP sent to {new_email}. Enter it below to confirm.",
                "ttlSeconds": Config.OTP_TTL_SECONDS,
            }
        ),
        200,
    )


@profile_bp.post("/email/confirm")
@auth_required(require_csrf=True)
@limiter.limit("15 per 15 minutes", key_func=_email_otp_rate_key)
def confirm_email_change():
    """Verifies the 5-digit OTP sent to newEmail, alerts old email, and updates Auth + profile email."""
    body = request.get_json(silent=True) or {}
    try:
        data = EmailChangeConfirmSchema(**body)
    except ValidationError as exc:
        return _error(422, "VALIDATION_ERROR", exc.errors()[0]["msg"])

    new_email = data.newEmail.strip().lower()
    submitted_code = data.code.strip()
    if not is_valid_otp_format(submitted_code, Config.OTP_LENGTH):
        return _error(422, "OTP_INVALID", f"Enter the {Config.OTP_LENGTH}-digit code sent to your new email.")

    user = g.current_user
    admin = get_admin_client()

    try:
        rows = (
            admin.table("otp_codes")
            .select("id,user_id,purpose,target_email,code_hash,expires_at,attempts,used_at,created_at")
            .eq("user_id", user["id"])
            .order("created_at", desc=True)
            .limit(20)
            .execute()
        ).data or []
    except Exception as exc:
        status, code_err, msg = classify_supabase_error(
            exc, default_code="DATABASE_ERROR", default_message="Unable to verify email code."
        )
        return _error(status, code_err, msg)

    row = next(
        (
            r
            for r in rows
            if r.get("purpose") == OTP_PURPOSE_EMAIL_CHANGE
            and (r.get("target_email") or "").lower() == new_email
        ),
        None,
    )
    if not row or row.get("used_at") is not None:
        return _error(422, "OTP_INVALID", "No active verification code for this email. Request a new code.")

    now = datetime.now(timezone.utc)
    now_iso = now.isoformat()
    try:
        exp_dt = datetime.fromisoformat(str(row.get("expires_at") or "").replace("Z", "+00:00"))
        if exp_dt.tzinfo is None:
            exp_dt = exp_dt.replace(tzinfo=timezone.utc)
    except ValueError:
        exp_dt = None

    if exp_dt is None or now > exp_dt:
        admin.table("otp_codes").update({"used_at": now_iso}).eq("id", row["id"]).execute()
        return _error(410, "OTP_EXPIRED", "Verification code expired. Request a new code.")

    attempts = int(row.get("attempts") or 0)
    if attempts >= Config.EMAIL_CHANGE_OTP_MAX_ATTEMPTS:
        admin.table("otp_codes").update({"used_at": now_iso}).eq("id", row["id"]).execute()
        return _error(422, "OTP_INVALID", "Too many attempts. Request a new email change code.")

    if not verify_otp_hash(
        submitted_code,
        row.get("code_hash") or "",
        f"{user['id']}:{new_email}",
        _otp_pepper(),
        purpose=OTP_PURPOSE_EMAIL_CHANGE,
    ):
        new_attempts = attempts + 1
        patch_otp: dict[str, object] = {"attempts": new_attempts}
        if new_attempts >= Config.EMAIL_CHANGE_OTP_MAX_ATTEMPTS:
            patch_otp["used_at"] = now_iso
        admin.table("otp_codes").update(patch_otp).eq("id", row["id"]).execute()
        remaining = max(0, Config.EMAIL_CHANGE_OTP_MAX_ATTEMPTS - new_attempts)
        return _error(
            422,
            "OTP_INVALID",
            f"That code is not correct. {remaining} tries left."
            if remaining > 0
            else "Too many wrong codes. Request a new code.",
            {"remainingAttempts": remaining},
        )

    # Check global primary & backup email uniqueness once more before committing
    taken_commit, _rc = is_email_taken_globally(admin, new_email, exclude_user_id=user["id"])
    if taken_commit:
        return _error(409, "EMAIL_EXISTS", "This email is already registered with another account.")

    old_email = user.get("email") or ""
    try:
        admin.auth.admin.update_user_by_id(
            user["id"],
            {"email": new_email, "email_confirm": True},
        )
        admin.table("profiles").update({"email": new_email}).eq("id", user["id"]).execute()
        admin.table("otp_codes").update({"used_at": now_iso}).eq("id", row["id"]).execute()
    except Exception as exc:
        current_app.logger.error(f"email_change_commit_failed reason={type(exc).__name__}")
        status, code_err, msg = classify_supabase_error(
            exc, default_code="EMAIL_UPDATE_FAILED", default_message="Failed to update email address."
        )
        return _error(status, code_err, msg)

    updated = {**user, "email": new_email}
    send_email_change_notice_email(
        updated,
        old_email,
        new_email,
        {"ip": _client_ip(), "user_agent": request.headers.get("User-Agent", "")},
    )

    return jsonify(
        {
            "message": f"Email updated to {new_email}. Security notice sent to your previous email.",
            "profile": _serialize_user_profile(updated, getattr(g, "auth_method", "keystroke")),
        }
    ), 200
