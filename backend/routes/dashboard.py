"""
Protected Dashboard Routes
- /summary: profile + locked band range + enrolled WPM + sanitized login audit rows
- /reset-keystroke: requires password + fresh 3-round enrollment, recomputes enrolled_wpm & band
- /account (DELETE): full ordered cleanup across all 4 tables + auth.admin.delete_user + retry-safe errors
"""
import math
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

from flask import Blueprint, current_app, g, jsonify, make_response, request
from pydantic import BaseModel, Field, ValidationError

from config import Config, get_allowed_login_range, get_band_bounds_by_name
from extensions import limiter
from middleware.auth_required import auth_required, revoke_session_token
from routes.auth import (
    KeyEventSchema,
    SampleSchema,
    _clear_session_cookies,
    _error,
    consume_challenge_nonce,
    validate_and_enroll_samples,
)
from services.analytics import (
    clear_enroll_sessions,
    invalidate_analytics_cache,
    save_keystroke_session_async,
)
from services.avatar import delete_avatar_object_best_effort
from services.crypto import encode_pg_bytea, encrypt_template
from services.device import is_keystroke_capable
from services.notify import send_account_deleted_email, send_keystroke_reset_email
from services.supabase_client import (
    classify_supabase_error,
    get_admin_client,
    verify_user_password,
)

dashboard_bp = Blueprint("dashboard", __name__, url_prefix="/api/dashboard")
_SUMMARY_POOL = ThreadPoolExecutor(max_workers=2, thread_name_prefix="mfbas-dash-sum")


class ResetKeystrokeSchema(BaseModel):
    password: str = Field(..., min_length=1, max_length=128)
    phrase: str | None = Field(None, min_length=1, max_length=120)
    wpm: float | None = Field(None, ge=0, le=350)
    events: list[KeyEventSchema] | None = None
    samples: list[SampleSchema] | None = None
    challengeNonce: str = Field(..., min_length=10, max_length=256)


class DeleteAccountSchema(BaseModel):
    username: str = Field(..., min_length=3, max_length=24)
    password: str = Field(..., min_length=1, max_length=128)


@dashboard_bp.get("/summary")
@auth_required(require_csrf=False)
def summary():
    user = g.current_user
    admin = get_admin_client()

    try:
        # Run template and recent-attempt queries concurrently using per-thread clients
        def _worker_admin():
            return get_admin_client() if type(admin).__module__.startswith("supabase") else admin

        fut_tpl = _SUMMARY_POOL.submit(
            lambda: (
                _worker_admin().table("keystroke_templates")
                .select("enrolled_wpm,updated_at")
                .eq("user_id", user["id"])
                .limit(1)
                .execute()
            )
        )
        fut_att = _SUMMARY_POOL.submit(
            lambda: (
                _worker_admin().table("login_attempts")
                .select("id,ip,success,reason,created_at")
                .eq("user_id", user["id"])
                .order("created_at", desc=True)
                .limit(10)
                .execute()
            )
        )
        tpl_res = fut_tpl.result()
        attempts_res = fut_att.result()
    except Exception as exc:
        status, code, msg = classify_supabase_error(
            exc, default_code="DATABASE_ERROR", default_message="Unable to load dashboard summary."
        )
        return _error(status, code, msg)

    tpl = (tpl_res.data or [{}])[0]
    enrollment_status = user.get("enrollment_status") or "full"
    if enrollment_status == "otp_only" or user.get("tier") == "OTP Only":
        band_start_val = None
        band_end_val = None
        allowed_low_val = None
        allowed_high_val = None
    else:
        band_start, band_end = get_band_bounds_by_name(user["tier"])
        allowed_low, allowed_high = get_allowed_login_range(user["tier"])
        band_start_val = int(band_start)
        band_end_val = None if math.isinf(band_end) else int(band_end)
        allowed_low_val = int(allowed_low)
        allowed_high_val = None if math.isinf(allowed_high) else int(allowed_high)

    return (
        jsonify(
            {
                "profile": {
                    "id": user["id"],
                    "username": user["username"],
                    "displayName": user.get("display_name") or "",
                    "bio": user.get("bio") or "",
                    "email": user["email"],
                    "role": user["role"],
                    "tier": user["tier"],
                    "tier_locked": user["tier_locked"],
                    "enrollmentStatus": enrollment_status,
                    "avatarPath": user.get("avatar_path"),
                    "avatarUpdatedAt": user.get("avatar_updated_at"),
                    "bandStart": band_start_val,
                    "bandEnd": band_end_val,
                    "allowedLow": allowed_low_val,
                    "allowedHigh": allowed_high_val,
                    "last_login_at": user["last_login_at"],
                    "created_at": user["created_at"],
                },
                "enrolledWpm": float(tpl.get("enrolled_wpm", 0)),
                "templateUpdatedAt": tpl.get("updated_at"),
                "recentAttempts": attempts_res.data or [],
                "securityStatus": {
                    "encryption": "AES-256-GCM",
                    "sessionMode": "httpOnly JWT + CSRF",
                    "authMethod": getattr(g, "auth_method", "keystroke"),
                    "tierLocked": bool(user.get("tier_locked", True)),
                    "mfaThreshold": Config.KEYSTROKE_MATCH_THRESHOLD,
                },
            }
        ),
        200,
    )


@dashboard_bp.post("/reset-keystroke")
@limiter.limit("10 per hour")
@auth_required(require_csrf=True)
def reset_keystroke():
    """
    Re-enrolls or initially adds the user's biometric keystroke template using 3 rounds
    after password confirmation (desktop/laptop only). Sets enrollment_status='full'.
    """
    if not is_keystroke_capable(request):
        return _error(
            403,
            "KEYSTROKE_DESKTOP_ONLY",
            "Available on desktop and laptop. Keystroke enrollment requires a physical keyboard.",
        )

    body = request.get_json(silent=True) or {}
    try:
        data = ResetKeystrokeSchema(**body)
    except ValidationError as exc:
        return _error(422, "VALIDATION_ERROR", exc.errors()[0]["msg"])

    user = g.current_user

    if not verify_user_password(user["email"], data.password):
        return _error(401, "INVALID_CREDENTIALS", "Password confirmation failed.")

    if not consume_challenge_nonce(data.challengeNonce):
        return _error(400, "INVALID_CHALLENGE", "Typing challenge expired or already used.")

    ok, enroll_res = validate_and_enroll_samples(data.samples, data.phrase, data.events)
    if not ok:
        return enroll_res

    enrolled_wpm = enroll_res["enrolled_wpm"]
    new_tier = enroll_res["tier"]
    template = enroll_res["template"]
    nonce_bytes, cipher_bytes = encrypt_template(template, Config.KEYSTROKE_ENC_KEY)
    now_iso = datetime.now(timezone.utc).isoformat()

    admin = get_admin_client()
    try:
        admin.table("keystroke_templates").upsert(
            {
                "user_id": user["id"],
                "nonce": encode_pg_bytea(nonce_bytes),
                "ciphertext": encode_pg_bytea(cipher_bytes),
                "enrolled_wpm": round(enrolled_wpm, 2),
                "updated_at": now_iso,
            },
            on_conflict="user_id",
        ).execute()

        admin.table("profiles").update(
            {"tier": new_tier, "tier_locked": True, "enrollment_status": "full"}
        ).eq("id", user["id"]).execute()
    except Exception as exc:
        status, code, msg = classify_supabase_error(
            exc, default_code="DATABASE_ERROR", default_message="Unable to update biometric template."
        )
        return _error(status, code, msg)

    # Clear previous enrollment curves (preserving login history), then persist 3 fresh enroll sessions
    clear_enroll_sessions(admin, user["id"])
    for sample_item in enroll_res.get("sample_items", []):
        save_keystroke_session_async(
            admin,
            user_id=user["id"],
            kind="enroll",
            passed=True,
            events=sample_item["events"],
            total_key_presses=sample_item.get("total_key_presses"),
            wpm=sample_item["wpm"],
        )

    # Non-blocking background keystroke reset confirmation
    send_keystroke_reset_email(user, {"ip": request.remote_addr or "", "tier": new_tier, "enrolled_wpm": round(enrolled_wpm, 1), "band_start": enroll_res["band_start"], "band_end": enroll_res["band_end"]})

    return (
        jsonify(
            {
                "message": f"Keystroke pattern reset. New locked band: {new_tier} ({round(enrolled_wpm, 1)} WPM)",
                "tier": new_tier,
                "enrollmentStatus": "full",
                "enrolledWpm": round(enrolled_wpm, 1),
                "bandStart": enroll_res["band_start"],
                "bandEnd": enroll_res["band_end"],
            }
        ),
        200,
    )


@dashboard_bp.delete("/account")
@limiter.limit("10 per hour")
@auth_required(require_csrf=True)
def delete_account():
    """
    Full Supabase cleanup in strict order:
      1. keystroke_templates
      2. login_attempts
      3. password_resets
      4. profiles
      5. auth.admin.delete_user
    Each step is idempotent so retries succeed cleanly if an earlier transient failure happened.
    """
    body = request.get_json(silent=True) or {}
    try:
        data = DeleteAccountSchema(**body)
    except ValidationError as exc:
        return _error(422, "VALIDATION_ERROR", exc.errors()[0]["msg"])

    user = g.current_user

    if data.username.strip() != user["username"]:
        return _error(422, "USERNAME_MISMATCH", "Entered username does not match your account.")

    if not verify_user_password(user["email"], data.password):
        return _error(401, "INVALID_CREDENTIALS", "Password verification failed.")

    admin = get_admin_client()
    user_id = user["id"]

    # Remove avatar object from private Storage FIRST, then cascade/delete DB rows and Auth user
    delete_avatar_object_best_effort(admin, user_id, user.get("avatar_path"))

    cleanup_steps = (
        ("lockdowns", lambda: admin.table("lockdowns").delete().eq("user_id", user_id).execute()),
        ("keystroke_templates", lambda: admin.table("keystroke_templates").delete().eq("user_id", user_id).execute()),
        ("keystroke_sessions", lambda: admin.table("keystroke_sessions").delete().eq("user_id", user_id).execute()),
        ("otp_codes", lambda: admin.table("otp_codes").delete().eq("user_id", user_id).execute()),
        ("login_attempts", lambda: admin.table("login_attempts").delete().eq("user_id", user_id).execute()),
        ("password_resets", lambda: admin.table("password_resets").delete().eq("user_id", user_id).execute()),
        ("profiles", lambda: admin.table("profiles").delete().eq("id", user_id).execute()),
        ("auth_user", lambda: admin.auth.admin.delete_user(user_id)),
    )

    for step_name, run_step in cleanup_steps:
        try:
            run_step()
        except Exception as exc:
            current_app.logger.error(f"account_delete_failed_at_{step_name}: {type(exc).__name__}")
            status, code, msg = classify_supabase_error(
                exc,
                default_code="DELETE_FAILED",
                default_message=f"Deletion failed while removing {step_name}. Please retry.",
            )
            return _error(status, code, msg)

    revoke_session_token(request.cookies.get(Config.SESSION_COOKIE_NAME))
    invalidate_analytics_cache(user_id)
    # Non-blocking background account-deleted confirmation
    send_account_deleted_email(user, {"ip": request.remote_addr or ""})
    resp = make_response(jsonify({"message": "Account deleted"}), 200)
    _clear_session_cookies(resp)
    return resp


@dashboard_bp.delete("/login-attempts")
@limiter.limit("20 per hour")
@auth_required(require_csrf=True)
def delete_login_attempts():
    """Permanently deletes all login_attempts rows belonging to the authenticated user."""
    user = g.current_user
    admin = get_admin_client()
    try:
        admin.table("login_attempts").delete().eq("user_id", user["id"]).execute()
    except Exception as exc:
        current_app.logger.error(f"login_attempts_delete_failed: {type(exc).__name__}")
        status, code, msg = classify_supabase_error(
            exc,
            default_code="DELETE_FAILED",
            default_message="Failed to permanently delete login attempt records.",
        )
        return _error(status, code, msg)

    return jsonify({"message": "Your records deleted permanently"}), 200
