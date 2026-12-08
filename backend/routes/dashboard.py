"""
Protected Dashboard Routes (Summary, Keystroke Reset Re-Enrollment, Account Deletion)
"""
from datetime import datetime, timezone

from flask import Blueprint, g, jsonify, make_response, request
from pydantic import BaseModel, Field, ValidationError

from config import Config, assign_tier_for_wpm
from extensions import limiter
from middleware.auth_required import auth_required
from routes.auth import KeyEventSchema, _clear_session_cookies, _error, consume_challenge_nonce
from services.crypto import encode_pg_bytea, encrypt_template
from services.keystroke import build_template, recompute_wpm_from_events, validate_raw_events
from services.supabase_client import get_admin_client, verify_user_password

dashboard_bp = Blueprint("dashboard", __name__, url_prefix="/api/dashboard")


class ResetKeystrokeSchema(BaseModel):
    password: str = Field(..., min_length=1, max_length=128)
    phrase: str = Field(..., min_length=1, max_length=120)
    wpm: float | None = Field(None, ge=0, le=350)
    events: list[KeyEventSchema]
    challengeNonce: str = Field(..., min_length=10, max_length=256)


class DeleteAccountSchema(BaseModel):
    username: str = Field(..., min_length=3, max_length=24)
    password: str = Field(..., min_length=1, max_length=128)


@dashboard_bp.get("/summary")
@auth_required(require_csrf=False)
def summary():
    user = g.current_user
    admin = get_admin_client()

    tpl_res = (
        admin.table("keystroke_templates")
        .select("enrolled_wpm,updated_at")
        .eq("user_id", user["id"])
        .limit(1)
        .execute()
    )
    tpl = (tpl_res.data or [{}])[0]

    attempts_res = (
        admin.table("login_attempts")
        .select("id,ip,success,reason,created_at")
        .eq("user_id", user["id"])
        .order("created_at", desc=True)
        .limit(8)
        .execute()
    )

    return (
        jsonify(
            {
                "profile": {
                    "id": user["id"],
                    "username": user["username"],
                    "email": user["email"],
                    "role": user["role"],
                    "tier": user["tier"],
                    "tier_locked": user["tier_locked"],
                    "last_login_at": user["last_login_at"],
                    "created_at": user["created_at"],
                },
                "enrolledWpm": float(tpl.get("enrolled_wpm", 0)),
                "templateUpdatedAt": tpl.get("updated_at"),
                "recentAttempts": attempts_res.data or [],
                "securityStatus": {
                    "encryption": "AES-256-GCM",
                    "sessionMode": "httpOnly JWT + CSRF",
                    "tierLocked": bool(user.get("tier_locked", True)),
                    "mfaThreshold": Config.KEYSTROKE_MATCH_THRESHOLD,
                },
            }
        ),
        200,
    )


@dashboard_bp.post("/reset-keystroke")
@limiter.limit("6 per hour")
@auth_required(require_csrf=True)
def reset_keystroke():
    """
    Re-enrolls the user's biometric keystroke template after password re-confirmation,
    unlocking and recomputing their assigned tier.
    """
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

    if data.phrase != Config.ENROLLMENT_PHRASE:
        return _error(422, "PHRASE_MISMATCH", "Phrase not exact")

    raw_events = [e.model_dump() for e in data.events]
    ok_events, reason = validate_raw_events(
        raw_events, Config.ENROLLMENT_PHRASE, Config.MIN_PHRASE_TOTAL_MS
    )
    if not ok_events:
        return _error(422, "INVALID_KEYSTROKES", reason)

    server_wpm = recompute_wpm_from_events(raw_events, len(Config.ENROLLMENT_PHRASE))
    if server_wpm < Config.MIN_ELIGIBLE_WPM:
        return _error(403, "TOO_SLOW", f"Speed too low: minimum {Config.MIN_ELIGIBLE_WPM} WPM")

    new_tier = assign_tier_for_wpm(server_wpm)
    template = build_template(raw_events, server_wpm)
    nonce_bytes, cipher_bytes = encrypt_template(template, Config.KEYSTROKE_ENC_KEY)
    now_iso = datetime.now(timezone.utc).isoformat()

    admin = get_admin_client()
    try:
        admin.table("keystroke_templates").upsert(
            {
                "user_id": user["id"],
                "nonce": encode_pg_bytea(nonce_bytes),
                "ciphertext": encode_pg_bytea(cipher_bytes),
                "enrolled_wpm": round(server_wpm, 2),
                "updated_at": now_iso,
            },
            on_conflict="user_id",
        ).execute()

        admin.table("profiles").update(
            {"tier": new_tier, "tier_locked": True}
        ).eq("id", user["id"]).execute()
    except Exception as exc:
        if "PGRST205" in str(exc) or "Could not find the table" in str(exc):
            return _error(
                503,
                "SCHEMA_NOT_READY",
                "Supabase tables are missing. Run backend/supabase_migration.sql in your Supabase SQL Editor first.",
            )
        return _error(500, "DATABASE_ERROR", "Unable to update biometric template.")

    return (
        jsonify(
            {
                "message": f"Keystroke pattern reset. New locked tier: {new_tier}",
                "tier": new_tier,
                "enrolledWpm": round(server_wpm, 1),
            }
        ),
        200,
    )


@dashboard_bp.delete("/account")
@limiter.limit("5 per hour")
@auth_required(require_csrf=True)
def delete_account():
    """Deletes keystroke template, profile, audit rows, and Supabase Auth user."""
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

    # Clean explicit dependent rows before removing Supabase Auth user (cascade)
    admin.table("keystroke_templates").delete().eq("user_id", user_id).execute()
    admin.table("login_attempts").delete().eq("user_id", user_id).execute()
    admin.table("password_resets").delete().eq("user_id", user_id).execute()
    admin.table("profiles").delete().eq("id", user_id).execute()
    admin.auth.admin.delete_user(user_id)

    resp = make_response(jsonify({"message": "Account permanently deleted."}), 200)
    _clear_session_cookies(resp)
    return resp
