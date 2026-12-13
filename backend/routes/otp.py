"""
OTP ZEN Gateway Routes (/api/auth/otp/*)
- Fast <1.5s OTP issuance via single profile lookup + parallel password/lockout/quota checks,
  conditional invalidation, async background cleanup, and warm SMTP/Gmail worker pool
- Per-step timing telemetry logs (reason & ms only; never logs codes/hashes/passwords)
- Exposes GET /api/auth/otp/status so frontend detects async mail failure within seconds
- Records device class ('mobile' | 'tablet' | 'desktop') cleanly in login_attempts & login email
"""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import math
import secrets
import time

from flask import Blueprint, current_app, jsonify, make_response, request
from pydantic import BaseModel, Field, ValidationError

from config import Config, get_band_bounds_by_name
from extensions import limiter
from middleware.auth_required import issue_session_tokens, public_route
from routes.auth import (
    _client_ip,
    _error,
    _lockdown_error_response,
    _record_attempt,
    _set_session_cookies,
)
from services.accounts import get_parent_username, is_sub_account
from services.analytics import invalidate_analytics_cache
from services.device import classify_device, format_attempt_reason
from services.lockdown import (
    get_active_lockdown_for_user,
    serialize_lockdown_payload,
    start_lockdown,
)
from services.risk_context import evaluate_auth_context_and_correlations
from services.risk_engine import (
    record_otp_expired_signal,
    record_otp_success_signal,
    record_otp_wrong_signal,
    record_wrong_password_signal,
    resolve_active_account_lock,
)
from services.notify import (
    get_otp_delivery_status,
    send_login_email,
    send_otp_email,
)
from services.otp import (
    OTP_PURPOSE_LOGIN,
    generate_otp_code,
    hash_otp_code,
    is_valid_otp_format,
    verify_otp_hash,
)
from services.recovery import resolve_profile_by_identifier
from services.supabase_client import (
    classify_supabase_error,
    get_admin_client,
    verify_user_password,
)

otp_bp = Blueprint("otp", __name__, url_prefix="/api/auth/otp")
_CHECK_POOL = ThreadPoolExecutor(max_workers=8, thread_name_prefix="mfbas-otp-check")


class OtpRequestSchema(BaseModel):
    identifier: str = Field(min_length=2, max_length=120)
    password: str = Field(min_length=1, max_length=128)


class OtpVerifySchema(BaseModel):
    identifier: str = Field(min_length=2, max_length=120)
    code: str = Field(min_length=1, max_length=16)


class OtpResendSchema(BaseModel):
    identifier: str = Field(min_length=2, max_length=120)


def _otp_account_rate_key() -> str:
    body = request.get_json(silent=True) or {}
    ident = str(body.get("identifier") or "anon").strip().lower()[:64]
    return f"otp:{_client_ip()}:{ident}"


def _parse_iso_utc(raw: str | None) -> datetime | None:
    if not raw:
        return None
    try:
        dt = datetime.fromisoformat(str(raw).replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        return None


def _resolve_profile(admin, identifier: str):
    """Fetches profile + optional verified backup email across username, primary, or backup email."""
    prof, _backup, _via = resolve_profile_by_identifier(admin, identifier)
    return prof


def _otp_pepper() -> str:
    return Config.OTP_PEPPER or Config.JWT_SECRET or Config.KEYSTROKE_ENC_KEY


def _fetch_lockout_counts(admin, user_id: str | None, ip: str) -> dict[str, int]:
    """
    Runs concurrent IP & user_id failure reads in one round trip and returns both
    total recent failures (for general lockout) and OTP_INVALID failures (for OTP lockout).
    """
    window_mins = max(Config.LOCKOUT_WINDOW_MINUTES, Config.OTP_LOCKOUT_MINUTES)
    cutoff = (datetime.now(timezone.utc) - timedelta(minutes=window_mins)).isoformat()

    def _q_ip():
        return (
            admin.table("login_attempts")
            .select("id,reason")
            .eq("ip", ip)
            .eq("success", False)
            .gte("created_at", cutoff)
            .limit(30)
            .execute()
        )

    def _q_uid():
        if not user_id:
            return None
        return (
            admin.table("login_attempts")
            .select("id,reason")
            .eq("user_id", user_id)
            .eq("success", False)
            .gte("created_at", cutoff)
            .limit(30)
            .execute()
        )

    f_ip = _CHECK_POOL.submit(_q_ip)
    f_uid = _CHECK_POOL.submit(_q_uid) if user_id else None

    ip_rows = []
    uid_rows = []
    try:
        ip_rows = (f_ip.result()).data or []
    except Exception:
        ip_rows = []
    if f_uid is not None:
        try:
            uid_rows = (f_uid.result()).data or []
        except Exception:
            uid_rows = []

    ip_total = sum(1 for r in ip_rows if str(r.get("reason") or "").startswith("INVALID_CREDENTIALS"))
    uid_total = sum(1 for r in uid_rows if str(r.get("reason") or "").startswith("INVALID_CREDENTIALS"))
    ip_otp = sum(1 for r in ip_rows if str(r.get("reason") or "").startswith("OTP_INVALID"))
    uid_otp = sum(1 for r in uid_rows if str(r.get("reason") or "").startswith("OTP_INVALID"))

    return {
        "total_fails": max(ip_total, uid_total),
        "otp_fails": max(ip_otp, uid_otp),
    }


def _count_otp_rows_since(admin, user_id: str, since_iso: str) -> list[dict]:
    """Lists recent otp_codes metadata timestamps (never returns hashes or plain codes)."""
    try:
        res = (
            admin.table("otp_codes")
            .select("id,created_at,expires_at,used_at,attempts")
            .eq("user_id", user_id)
            .gte("created_at", since_iso)
            .order("created_at", desc=True)
            .limit(20)
            .execute()
        )
        return res.data or []
    except Exception:
        return []


def cleanup_expired_otp_codes(admin) -> int:
    """Deletes expired otp_codes rows older than 24 hours; invoked asynchronously."""
    cutoff = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat()
    try:
        res = admin.table("otp_codes").delete().lt("expires_at", cutoff).execute()
        return len(res.data or [])
    except Exception:
        return 0


def _invalidate_active_codes(admin, user_id: str, now_iso: str) -> None:
    try:
        rows = (
            admin.table("otp_codes")
            .select("id,purpose,used_at")
            .eq("user_id", user_id)
            .is_("used_at", "null")
            .limit(20)
            .execute()
        ).data or []
        stale_ids = [r["id"] for r in rows if r.get("purpose") != "email_change" and r.get("id")]
        if not stale_ids:
            return
        table = admin.table("otp_codes").update({"used_at": now_iso})
        if hasattr(table, "in_"):
            table.in_("id", stale_ids).execute()
        else:
            for cid in stale_ids:
                admin.table("otp_codes").update({"used_at": now_iso}).eq("id", cid).execute()
    except Exception as exc:
        current_app.logger.warning(f"otp_invalidate_prior_skipped: {type(exc).__name__}")


def _invalidate_code_by_id(admin, code_id: str | None) -> None:
    if not code_id:
        return
    try:
        now_iso = datetime.now(timezone.utc).isoformat()
        admin.table("otp_codes").update({"used_at": now_iso}).eq("id", code_id).execute()
    except Exception:
        pass


def _issue_and_send_otp(
    admin,
    profile: dict,
    ip: str,
    device_class: str,
    has_active_codes: bool = True,
    backup_email: str | None = None,
) -> tuple[bool, object]:
    """
    Generates 5-digit OTP hash, saves it cleanly in otp_codes, invalidates older unused rows
    only when present, and immediately queues background warm-worker delivery.
    """
    user_id = profile["id"]
    now = datetime.now(timezone.utc)
    now_iso = now.isoformat()
    expires_iso = (now + timedelta(seconds=Config.OTP_TTL_SECONDS)).isoformat()

    t_inv_ms = 0.0
    if has_active_codes:
        t_inv0 = time.perf_counter()
        _invalidate_active_codes(admin, user_id, now_iso)
        t_inv_ms = round((time.perf_counter() - t_inv0) * 1000.0, 1)

    code = generate_otp_code(Config.OTP_LENGTH)
    code_hash = hash_otp_code(code, user_id, _otp_pepper(), purpose=OTP_PURPOSE_LOGIN)

    t_ins0 = time.perf_counter()
    try:
        insert_res = (
            admin.table("otp_codes")
            .insert(
                {
                    "user_id": user_id,
                    "purpose": OTP_PURPOSE_LOGIN,
                    "code_hash": code_hash,
                    "expires_at": expires_iso,
                    "attempts": 0,
                    "used_at": None,
                    "created_at": now_iso,
                }
            )
            .execute()
        )
        inserted = (insert_res.data or [{}])[0]
        code_id = inserted.get("id")
    except Exception as exc:
        status, err_code, msg = classify_supabase_error(
            exc, default_code="DATABASE_ERROR", default_message="Unable to issue verification code."
        )
        return False, _error(status, err_code, msg)
    t_ins_ms = round((time.perf_counter() - t_ins0) * 1000.0, 1)

    # Trigger background old-code cleanup + warm email send without delaying API response
    _CHECK_POOL.submit(cleanup_expired_otp_codes, admin)

    t_q0 = time.perf_counter()
    user_agent = request.headers.get("User-Agent", "")
    queued = send_otp_email(
        profile,
        code,
        ctx={
            "ip": ip,
            "user_agent": user_agent,
            "device_class": device_class,
            "backup_email": backup_email,
        },
        on_failure=lambda cid=code_id: _invalidate_code_by_id(admin, cid),
    )
    t_q_ms = round((time.perf_counter() - t_q0) * 1000.0, 1)
    del code

    if not queued:
        _invalidate_code_by_id(admin, code_id)
        _record_attempt(admin, user_id, ip, False, format_attempt_reason("MAIL_SEND_FAILED", device_class))
        return False, _error(
            503,
            "MAIL_SEND_FAILED",
            "We could not send the email. Please try again.",
        )

    return True, {
        "ttlSeconds": Config.OTP_TTL_SECONDS,
        "resendCooldownSeconds": Config.OTP_RESEND_COOLDOWN_SECONDS,
        "deliveryStatus": "queued",
        "timings": {
            "otp_invalidate_ms": t_inv_ms,
            "otp_insert_ms": t_ins_ms,
            "email_queue_ms": t_q_ms,
        },
    }


@otp_bp.post("/request")
@public_route("OTP ZEN login code request")
@limiter.limit("30 per hour")
@limiter.limit(lambda: f"{Config.OTP_REQUESTS_PER_HOUR} per hour", key_func=_otp_account_rate_key)
def otp_request():
    """
    Fast Step 1 (<1.5s target):
    1) Single profile query
    2) Concurrent password check + lockout audit check + recent OTP quota check
    3) Password must pass before OTP insert/queue
    4) Responds immediately once OTP hash is stored & warm email worker is queued
    """
    t_start = time.perf_counter()
    body = request.get_json(silent=True) or {}
    try:
        data = OtpRequestSchema(**body)
    except ValidationError as exc:
        return _error(422, "VALIDATION_ERROR", exc.errors()[0]["msg"])

    admin = get_admin_client()
    ip = _client_ip()
    device_class = classify_device(request)
    identifier = data.identifier.strip()
    email_hint = identifier.lower() if "@" in identifier else None

    def _run_pw(target_email: str):
        ts = time.perf_counter()
        ok_pw = verify_user_password(target_email, data.password)
        return ok_pw, round((time.perf_counter() - ts) * 1000.0, 1)

    # Wave 1: profile lookup (username, primary email, or backup email) + early GoTrue check in parallel
    t_prof0 = time.perf_counter()
    f_prof = _CHECK_POOL.submit(resolve_profile_by_identifier, admin, identifier)
    f_pw_early = _CHECK_POOL.submit(_run_pw, email_hint) if email_hint else None
    try:
        profile, backup_email, _via_backup_req = f_prof.result()
    except Exception as exc:
        status, err_code, msg = classify_supabase_error(
            exc, default_code="DATABASE_ERROR", default_message="Unable to look up account."
        )
        return _error(status, err_code, msg)
    t_prof_ms = round((time.perf_counter() - t_prof0) * 1000.0, 1)

    user_id = profile["id"] if profile else None
    if not profile:
        counts = _fetch_lockout_counts(admin, None, ip)
        if counts["total_fails"] >= Config.MAX_FAILED_ATTEMPTS:
            return _error(
                429,
                "OTP_RATE_LIMITED",
                f"Too many failed attempts. Please wait {Config.LOCKOUT_WINDOW_MINUTES} minutes.",
            )
        _record_attempt(admin, None, ip, False, format_attempt_reason("INVALID_CREDENTIALS", device_class))
        return _error(401, "INVALID_CREDENTIALS", "Invalid credentials.")

    # Reject immediately before sending any OTP or checking password if user is under active risk or short lockdown
    active_lock = resolve_active_account_lock(admin, user_id)
    if active_lock:
        return _lockdown_error_response(
            active_lock,
            "Account locked for 3 hours due to critical security risk score."
            if active_lock.get("kind") == "risk_critical"
            else "Account is currently under Security Lockdown.",
        )

    # Wave 2: concurrent lockout + recent OTP reads (plus password check if username login)
    hour_ago = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat()

    def _run_db_checks():
        ts = time.perf_counter()
        f_cnt = _CHECK_POOL.submit(_fetch_lockout_counts, admin, user_id, ip)
        f_rec = _CHECK_POOL.submit(_count_otp_rows_since, admin, user_id, hour_ago)
        counts_res = f_cnt.result()
        recent_res = f_rec.result()
        return counts_res, recent_res, round((time.perf_counter() - ts) * 1000.0, 1)

    t_par0 = time.perf_counter()
    if f_pw_early is not None and str(profile.get("email") or "").lower() == email_hint:
        f_pw = f_pw_early
    else:
        f_pw = _CHECK_POOL.submit(_run_pw, profile["email"])
    f_db = _CHECK_POOL.submit(_run_db_checks)

    pw_ok, t_pw_ms = f_pw.result()
    counts, recent_hour, t_db_ms = f_db.result()
    t_par_ms = round((time.perf_counter() - t_par0) * 1000.0, 1)

    if counts["total_fails"] >= Config.MAX_FAILED_ATTEMPTS:
        return _error(
            429,
            "OTP_RATE_LIMITED",
            f"Too many failed attempts. Please wait {Config.LOCKOUT_WINDOW_MINUTES} minutes.",
        )

    if not pw_ok:
        _record_attempt(admin, user_id, ip, False, format_attempt_reason("INVALID_CREDENTIALS", device_class))
        pw_risk = record_wrong_password_signal(admin, user_id, source_id=secrets.token_hex(12))
        if pw_risk.get("lockdown_created") or pw_risk.get("lockdown_active"):
            eff_lock = resolve_active_account_lock(admin, user_id)
            if eff_lock:
                return _lockdown_error_response(
                    eff_lock,
                    "Account locked for 3 hours due to critical security risk score.",
                )
        total_ms = round((time.perf_counter() - t_start) * 1000.0, 1)
        current_app.logger.info(
            f"otp_request_timing outcome=INVALID_CREDENTIALS profile_read_ms={t_prof_ms} pw_check_ms={t_pw_ms} db_checks_ms={t_db_ms} total_ms={total_ms}"
        )
        return _error(401, "INVALID_CREDENTIALS", "Invalid credentials.")

    if len(recent_hour) >= Config.OTP_REQUESTS_PER_HOUR:
        _record_attempt(admin, user_id, ip, False, format_attempt_reason("OTP_RATE_LIMITED", device_class))
        return _error(
            429,
            "OTP_RATE_LIMITED",
            "Too many OTP requests this hour. Please wait before requesting another code.",
        )

    if recent_hour:
        last_dt = _parse_iso_utc(recent_hour[0].get("created_at"))
        if last_dt is not None:
            elapsed = (datetime.now(timezone.utc) - last_dt).total_seconds()
            if recent_hour[0].get("used_at") is None and elapsed < Config.OTP_RESEND_COOLDOWN_SECONDS:
                wait_sec = max(1, int(math.ceil(Config.OTP_RESEND_COOLDOWN_SECONDS - elapsed)))
                return _error(
                    429,
                    "OTP_RATE_LIMITED",
                    f"A code was just sent. Please wait {wait_sec}s before generating another.",
                    {"retryAfterSeconds": wait_sec},
                )

    has_active = any(r.get("used_at") is None for r in recent_hour)
    ok, result = _issue_and_send_otp(
        admin,
        profile,
        ip,
        device_class,
        has_active_codes=has_active,
        backup_email=backup_email,
    )
    if not ok:
        return result

    total_ms = round((time.perf_counter() - t_start) * 1000.0, 1)
    tm = result["timings"]
    current_app.logger.info(
        " ".join(
            [
                "otp_request_timing",
                "outcome=QUEUED",
                f"profile_read_ms={t_prof_ms}",
                f"parallel_ms={t_par_ms}",
                f"pw_check_ms={t_pw_ms}",
                f"db_checks_ms={t_db_ms}",
                f"otp_invalidate_ms={tm['otp_invalidate_ms']}",
                f"otp_insert_ms={tm['otp_insert_ms']}",
                f"email_queue_ms={tm['email_queue_ms']}",
                f"total_ms={total_ms}",
            ]
        )
    )

    return (
        jsonify(
            {
                "message": "Verification code is on its way to your Gmail.",
                "ttlSeconds": result["ttlSeconds"],
                "resendCooldownSeconds": result["resendCooldownSeconds"],
                "deliveryStatus": result["deliveryStatus"],
            }
        ),
        200,
    )


@otp_bp.get("/status")
@public_route("OTP delivery status check")
@limiter.limit("60 per minute")
def otp_status():
    """
    Lightweight delivery check polled briefly by Step 2 while status is 'queued'
    so background mail delivery failures surface immediately ('Tap Resend').
    Never exposes emails, tokens, or codes.
    """
    identifier = (request.args.get("identifier") or "").strip()
    if len(identifier) < 2:
        return jsonify({"deliveryStatus": "unknown"}), 200

    st = get_otp_delivery_status(identifier)
    status = st.get("status", "unknown")
    if status == "failed":
        return (
            jsonify(
                {
                    "deliveryStatus": "failed",
                    "message": "We could not send the email. Tap Resend.",
                }
            ),
            200,
        )
    return jsonify({"deliveryStatus": status}), 200


@otp_bp.post("/resend")
@public_route("OTP ZEN code resend")
@limiter.limit("20 per hour")
@limiter.limit(lambda: f"{Config.OTP_REQUESTS_PER_HOUR} per hour", key_func=_otp_account_rate_key)
def otp_resend():
    body = request.get_json(silent=True) or {}
    try:
        data = OtpResendSchema(**body)
    except ValidationError as exc:
        return _error(422, "VALIDATION_ERROR", exc.errors()[0]["msg"])

    admin = get_admin_client()
    ip = _client_ip()
    device_class = classify_device(request)

    try:
        profile, backup_email, _via_backup_rs = resolve_profile_by_identifier(admin, data.identifier.strip())
    except Exception as exc:
        status, err_code, msg = classify_supabase_error(
            exc, default_code="DATABASE_ERROR", default_message="Unable to look up account."
        )
        return _error(status, err_code, msg)

    if not profile:
        return _error(401, "INVALID_CREDENTIALS", "Please sign in with your password first.")

    user_id = profile["id"]
    active_lock = resolve_active_account_lock(admin, user_id)
    if active_lock:
        return _lockdown_error_response(
            active_lock,
            "Account locked for 3 hours due to critical security risk score."
            if active_lock.get("kind") == "risk_critical"
            else "Account is currently under Security Lockdown.",
        )

    now = datetime.now(timezone.utc)
    hour_iso = (now - timedelta(hours=1)).isoformat()
    session_window_iso = (now - timedelta(minutes=30)).isoformat()
    recent_hour = _count_otp_rows_since(admin, user_id, hour_iso)
    recent_30m = [r for r in recent_hour if (r.get("created_at") or "") >= session_window_iso]
    if not recent_30m:
        return _error(401, "INVALID_CREDENTIALS", "Please enter your password and click Generate OTP first.")

    last_dt = _parse_iso_utc(recent_30m[0].get("created_at"))
    if last_dt is not None:
        elapsed = (now - last_dt).total_seconds()
        if elapsed < Config.OTP_RESEND_COOLDOWN_SECONDS:
            wait_sec = max(1, int(math.ceil(Config.OTP_RESEND_COOLDOWN_SECONDS - elapsed)))
            return _error(
                429,
                "OTP_RATE_LIMITED",
                f"Please wait {wait_sec}s before requesting a new code.",
                {"retryAfterSeconds": wait_sec},
            )

    if len(recent_hour) >= Config.OTP_REQUESTS_PER_HOUR:
        return _error(
            429,
            "OTP_RATE_LIMITED",
            "Hourly OTP request limit reached. Please try again later.",
        )

    window_15m_iso = (now - timedelta(minutes=15)).isoformat()
    recent_15m = [r for r in recent_hour if (r.get("created_at") or "") >= window_15m_iso]
    if len(recent_15m) >= (1 + Config.OTP_MAX_RESENDS_PER_15M):
        _record_attempt(admin, user_id, ip, False, format_attempt_reason("OTP_RATE_LIMITED", device_class))
        return _error(
            429,
            "OTP_RATE_LIMITED",
            "Maximum resends reached for now. Wait 15 minutes or try Keystroke Analysis.",
        )

    has_active = any(r.get("used_at") is None for r in recent_hour)
    ok, result = _issue_and_send_otp(
        admin,
        profile,
        ip,
        device_class,
        has_active_codes=has_active,
        backup_email=backup_email,
    )
    if not ok:
        return result

    return (
        jsonify(
            {
                "message": "A new verification code was sent to your Gmail.",
                "ttlSeconds": result["ttlSeconds"],
                "resendCooldownSeconds": result["resendCooldownSeconds"],
                "deliveryStatus": result["deliveryStatus"],
            }
        ),
        200,
    )


@otp_bp.post("/verify")
@public_route("OTP ZEN verification submit")
@limiter.limit("30 per 15 minutes")
def otp_verify():
    body = request.get_json(silent=True) or {}
    try:
        data = OtpVerifySchema(**body)
    except ValidationError as exc:
        return _error(422, "VALIDATION_ERROR", exc.errors()[0]["msg"])

    admin = get_admin_client()
    ip = _client_ip()
    device_class = classify_device(request)
    submitted_code = data.code.strip()

    try:
        profile, backup_email, via_backup = resolve_profile_by_identifier(admin, data.identifier.strip())
    except Exception as exc:
        status, err_code, msg = classify_supabase_error(
            exc, default_code="DATABASE_ERROR", default_message="Unable to verify code right now."
        )
        return _error(status, err_code, msg)

    user_id = profile["id"] if profile else None

    if not profile:
        _record_attempt(admin, None, ip, False, format_attempt_reason("OTP_INVALID", device_class))
        return _error(422, "OTP_INVALID", "That code is not valid. Please request a new one.")

    if not is_valid_otp_format(submitted_code, Config.OTP_LENGTH):
        return _error(
            422,
            "OTP_INVALID",
            f"Enter the {Config.OTP_LENGTH}-digit code from your email.",
        )

    # Fetch active lockdown and latest OTP rows concurrently with per-thread clients
    def _worker_admin():
        return get_admin_client() if type(admin).__module__.startswith("supabase") else admin

    def _q_lock():
        return resolve_active_account_lock(_worker_admin(), user_id)

    def _q_otps():
        return (
            _worker_admin().table("otp_codes")
            .select("id,user_id,purpose,code_hash,expires_at,attempts,used_at,created_at")
            .eq("user_id", user_id)
            .order("created_at", desc=True)
            .limit(10)
            .execute()
        )

    f_lock = _CHECK_POOL.submit(_q_lock)
    f_otp = _CHECK_POOL.submit(_q_otps)
    active_lock = f_lock.result()
    if active_lock:
        return _lockdown_error_response(
            active_lock,
            "Account locked for 3 hours due to critical security risk score."
            if active_lock.get("kind") == "risk_critical"
            else "Account is currently under Security Lockdown.",
        )
    try:
        otp_res = f_otp.result()
    except Exception as exc:
        status, err_code, msg = classify_supabase_error(
            exc, default_code="DATABASE_ERROR", default_message="Unable to read OTP status."
        )
        return _error(status, err_code, msg)

    row = next((r for r in (otp_res.data or []) if r.get("purpose") != "email_change"), None)
    if not row or row.get("used_at") is not None:
        return _error(
            422,
            "OTP_INVALID",
            "No active code found. Generate a new one.",
            {"remainingAttempts": 0},
        )

    now = datetime.now(timezone.utc)
    now_iso = now.isoformat()
    expires_dt = _parse_iso_utc(row.get("expires_at"))
    if expires_dt is None or now > expires_dt:
        _invalidate_code_by_id(admin, row.get("id"))
        _record_attempt(admin, user_id, ip, False, format_attempt_reason("OTP_EXPIRED", device_class))
        # Expired OTP without wrong entry adds +0 penalty (ledger log only)
        record_otp_expired_signal(admin, user_id, otp_id=str(row.get("id") or secrets.token_hex(8)))
        return _error(410, "OTP_EXPIRED", "Code expired. Generate a new one.")

    attempts = int(row.get("attempts") or 0)
    if attempts >= Config.OTP_MAX_ATTEMPTS:
        _invalidate_code_by_id(admin, row.get("id"))
        return _error(
            422,
            "OTP_INVALID",
            "Too many attempts on that code. Generate a new one.",
            {"remainingAttempts": 0},
        )

    if not verify_otp_hash(
        submitted_code=submitted_code,
        stored_hash=row["code_hash"],
        user_id=user_id,
        pepper=_otp_pepper(),
    ):
        new_attempts = attempts + 1
        remaining = max(0, Config.OTP_MAX_ATTEMPTS - new_attempts)
        patch = {"attempts": new_attempts}
        if new_attempts >= Config.OTP_MAX_ATTEMPTS:
            patch["used_at"] = now_iso
        if remaining == 0:
            # Consume dead OTP, log OTP_INVALID, add +15 OTP risk signal, and start short/critical lockdown
            def _worker_admin():
                return get_admin_client() if type(admin).__module__.startswith("supabase") else admin

            f_upd = _CHECK_POOL.submit(lambda: _worker_admin().table("otp_codes").update(patch).eq("id", row["id"]).execute())
            f_att = _CHECK_POOL.submit(lambda: _record_attempt(_worker_admin(), user_id, ip, False, format_attempt_reason("OTP_INVALID", device_class)))
            f_risk = _CHECK_POOL.submit(
                record_otp_wrong_signal,
                _worker_admin(),
                profile,
                str(row.get("id") or secrets.token_hex(8)),
                ip,
                device_class,
                request.headers.get("User-Agent", ""),
            )
            short_info = start_lockdown(
                admin,
                profile,
                gateway="otp_zen",
                ip=ip,
                device_class=device_class,
                user_agent=request.headers.get("User-Agent", ""),
                skip_existing_check=True,
            )
            try:
                f_upd.result()
            except Exception as exc:
                current_app.logger.warning(f"otp_attempt_update_failed: {type(exc).__name__}")
            f_att.result()
            f_risk.result()
            # Phase C: evaluate unknown device/location + 8-keystroke-fail -> OTP correlation (+15)
            evaluate_auth_context_and_correlations(
                admin,
                profile,
                ip=ip,
                user_agent=request.headers.get("User-Agent", ""),
                device_class=device_class,
                auth_event_id=f"otp_fail:{str(row.get('id') or secrets.token_hex(8))}",
                method="otp_zen",
                outcome="fail",
            )
            # Critical 3-hour risk lockdown outranks short OTP lockdown if score >= 80
            eff_lock = resolve_active_account_lock(admin, user_id) or short_info
            return _lockdown_error_response(
                eff_lock,
                "Critical risk lockdown activated (3 hours)."
                if eff_lock.get("kind") == "risk_critical"
                else "Incorrect OTP code. Security lockdown activated.",
            )

        try:
            admin.table("otp_codes").update(patch).eq("id", row["id"]).execute()
        except Exception as exc:
            current_app.logger.warning(f"otp_attempt_update_failed: {type(exc).__name__}")
        _record_attempt(admin, user_id, ip, False, format_attempt_reason("OTP_INVALID", device_class))
        return _error(
            422,
            "OTP_INVALID",
            f"That code is not correct. {remaining} tries left.",
            {"remainingAttempts": remaining},
        )

    try:
        consume_res = (
            admin.table("otp_codes")
            .update({"used_at": now_iso})
            .eq("id", row["id"])
            .is_("used_at", "null")
            .execute()
        )
        if not (consume_res.data or []):
            return _error(422, "OTP_INVALID", "This code was already used. Generate a new one.")
    except Exception as exc:
        status, err_code, msg = classify_supabase_error(
            exc, default_code="DATABASE_ERROR", default_message="Unable to consume verification code."
        )
        return _error(status, err_code, msg)

    enrollment_status = profile.get("enrollment_status") or "full"
    enrolled_wpm_val = 0.0
    is_real_sb = type(admin).__module__.startswith("supabase")

    def _wdb():
        return get_admin_client() if is_real_sb else admin

    def _q_tpl():
        if enrollment_status == "otp_only":
            return 0.0
        try:
            tpl_res = (
                _wdb().table("keystroke_templates")
                .select("enrolled_wpm")
                .eq("user_id", user_id)
                .limit(1)
                .execute()
            )
            tpl_row = (tpl_res.data or [None])[0]
            if tpl_row and tpl_row.get("enrolled_wpm") is not None:
                return float(tpl_row["enrolled_wpm"])
        except Exception:
            pass
        return 0.0

    def _upd_last_login():
        try:
            _wdb().table("profiles").update({"last_login_at": now_iso}).eq("id", user_id).execute()
        except Exception:
            current_app.logger.warning("otp_last_login_update_skipped")

    def _log_attempts():
        c = _wdb()
        _record_attempt(c, user_id, ip, True, format_attempt_reason("VERIFIED_OTP_ZEN", device_class))
        if via_backup:
            _record_attempt(c, user_id, ip, True, format_attempt_reason("LOGIN_VIA_BACKUP", device_class))

    if is_real_sb:
        f_tpl = _CHECK_POOL.submit(_q_tpl)
        f_upd = _CHECK_POOL.submit(_upd_last_login)
        f_att = _CHECK_POOL.submit(_log_attempts)
        enrolled_wpm_val = f_tpl.result()
        f_upd.result()
        f_att.result()
    else:
        enrolled_wpm_val = _q_tpl()
        _upd_last_login()
        _log_attempts()

    if enrollment_status == "otp_only" or profile.get("tier") == "OTP Only":
        band_start_val, band_end_val = None, None
    else:
        band_start, band_end = get_band_bounds_by_name(profile["tier"])
        band_start_val = int(band_start)
        band_end_val = None if math.isinf(band_end) else int(band_end)

    profile["last_login_at"] = now_iso
    invalidate_analytics_cache(user_id)
    otp_rec = record_otp_success_signal(admin, profile, otp_id=str(row.get("id") or secrets.token_hex(8)))
    evaluate_auth_context_and_correlations(
        admin,
        profile,
        ip=ip,
        user_agent=request.headers.get("User-Agent", ""),
        device_class=device_class,
        auth_event_id=f"otp_ok:{str(row.get('id') or secrets.token_hex(8))}",
        method="otp_zen",
        outcome="success",
    )
    session_jwt, csrf_token = issue_session_tokens(profile, auth_method="otp_zen", via_backup=via_backup)

    acct_type = "sub" if is_sub_account(profile) else "main"
    parent_username = get_parent_username(admin, profile) if acct_type == "sub" else None

    resp = make_response(
        jsonify(
            {
                "message": "OTP ZEN verification passed.",
                "csrfToken": csrf_token,
                "risk": {
                    "score": otp_rec.get("score"),
                    "band": otp_rec.get("band"),
                    "delta": otp_rec.get("delta"),
                },
                "user": {
                    "id": profile["id"],
                    "username": profile["username"],
                    "displayName": profile.get("display_name") or "",
                    "bio": profile.get("bio") or "",
                    "email": profile["email"],
                    "role": profile["role"],
                    "tier": profile["tier"],
                    "tier_locked": profile["tier_locked"],
                    "enrollmentStatus": enrollment_status,
                    "accountType": acct_type,
                    "parentId": profile.get("parent_id"),
                    "parentUsername": parent_username,
                    "switchedFromPrimary": False,
                    "subSlot": None,
                    "signedInViaBackup": bool(via_backup),
                    "avatarPath": profile.get("avatar_path"),
                    "avatarUpdatedAt": profile.get("avatar_updated_at"),
                    "enrolledWpm": round(enrolled_wpm_val, 1),
                    "bandStart": band_start_val,
                    "bandEnd": band_end_val,
                    "last_login_at": profile["last_login_at"],
                    "authMethod": "otp_zen",
                },
            }
        ),
        200,
    )
    _set_session_cookies(resp, session_jwt, csrf_token)

    send_login_email(
        profile,
        {
            "ip": ip,
            "user_agent": request.headers.get("User-Agent", ""),
            "device_class": device_class,
            "band_start": band_start_val,
            "band_end": band_end_val,
            "auth_method": "otp_zen",
            "backup_email": backup_email,
            "via_backup": via_backup,
        },
    )
    return resp
