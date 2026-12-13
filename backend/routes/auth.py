"""
Authentication, 3-Round Enrollment, 5-WPM Band Enforcement,
Adaptive EMA Learning, Instant Logout & Password Reset Routes
- Recomputes round WPM & enrolled_wpm (best2 / median / mean) strictly server-side
- Enforces 5-WPM band with BAND_GRACE = 2 on login (never altering band or enrolled_wpm on login)
- Adapts normalized rhythm template 15% via EMA after verified login with new 12-byte nonce
- Instant O(1) /logout clearing cookies and revoking JWT ID without heavy DB roundtrips
"""
import math
import re
import secrets
import threading
import time
from datetime import datetime, timedelta, timezone
from typing import Literal

from flask import Blueprint, current_app, g, jsonify, make_response, request
from pydantic import BaseModel, Field, ValidationError

from config import (
    Config,
    assign_tier_for_wpm,
    compute_enrolled_wpm,
    get_allowed_login_range,
    get_band_bounds_by_name,
    is_wpm_in_tier,
)
from extensions import limiter
from middleware.auth_required import (
    auth_required,
    issue_session_tokens,
    public_route,
    resolve_optional_session_with_lockdown,
    revoke_session_token,
)
from services.accounts import get_parent_username, is_sub_account, serialize_session_user
from services.analytics import save_keystroke_session_async
from services.crypto import (
    create_signed_challenge,
    decode_pg_bytea,
    decrypt_template,
    encode_pg_bytea,
    encrypt_template,
    hash_token,
    validate_password_strength,
    verify_signed_challenge,
)
from services.device import classify_device, format_attempt_reason, is_keystroke_capable
from services.keystroke import (
    build_median_template,
    compute_sample_hash,
    match_template,
    recompute_wpm_from_events,
    update_template_ema,
    validate_raw_events,
)
from services.lockdown import (
    count_post_password_keystroke_fails,
    get_active_lockdown_for_user,
    serialize_lockdown_payload,
    set_lockdown_cookie,
    start_lockdown,
)
from services.risk_context import evaluate_auth_context_and_correlations
from services.risk_engine import (
    record_keystroke_failure_signal,
    record_keystroke_success_signal,
    record_wrong_password_signal,
    resolve_active_account_lock,
)
from services.mailer import send_password_reset_email
from services.notify import (
    send_forgot_password_dual_email,
    send_login_email,
    send_password_changed_email,
    send_register_email,
)
from services.recovery import (
    get_active_backup_email,
    is_email_taken_globally,
    resolve_profile_by_identifier,
)
from services.supabase_client import (
    classify_supabase_error,
    get_admin_client,
    verify_user_password,
)

auth_bp = Blueprint("auth", __name__, url_prefix="/api/auth")

USERNAME_RE = re.compile(r"^[A-Za-z0-9_]{3,24}$")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")

_CHALLENGE_LOCK = threading.Lock()
_CONSUMED_CHALLENGES: dict[str, int] = {}


def consume_challenge_nonce(token: str) -> bool:
    """Verifies HMAC challenge token and ensures single-use consumption."""
    ok, nonce_id = verify_signed_challenge(token, Config.JWT_SECRET or Config.KEYSTROKE_ENC_KEY)
    if not ok or not nonce_id:
        return False

    now = int(time.time())
    with _CHALLENGE_LOCK:
        expired = [k for k, exp in _CONSUMED_CHALLENGES.items() if exp < now]
        for k in expired:
            del _CONSUMED_CHALLENGES[k]

        if nonce_id in _CONSUMED_CHALLENGES:
            return False
        _CONSUMED_CHALLENGES[nonce_id] = now + Config.CHALLENGE_TTL_SECONDS
    return True


def _client_ip() -> str:
    forwarded = request.headers.get("X-Forwarded-For", "").split(",")[0].strip()
    return (forwarded or request.remote_addr or "unknown")[:64]


def _error(status: int, code: str, message: str, extra: dict | None = None):
    payload: dict[str, object] = {"code": code, "message": message}
    if extra:
        payload.update(extra)
    return jsonify(payload), status


def _set_session_cookies(resp, session_jwt: str, csrf_token: str):
    resp.set_cookie(
        Config.SESSION_COOKIE_NAME,
        session_jwt,
        max_age=Config.SESSION_TTL_SECONDS,
        httponly=True,
        secure=Config.COOKIE_SECURE,
        samesite="Lax",
        path="/",
    )
    resp.set_cookie(
        Config.CSRF_COOKIE_NAME,
        csrf_token,
        max_age=Config.SESSION_TTL_SECONDS,
        httponly=False,
        secure=Config.COOKIE_SECURE,
        samesite="Lax",
        path="/",
    )


def _clear_session_cookies(resp):
    resp.delete_cookie(Config.SESSION_COOKIE_NAME, path="/")
    resp.delete_cookie(Config.CSRF_COOKIE_NAME, path="/")


def _record_attempt(admin, user_id: str | None, ip: str, success: bool, reason_code: str):
    """Logs audit entry strictly using reason code only (never raw keystrokes or scores)."""
    try:
        admin.table("login_attempts").insert(
            {
                "user_id": user_id,
                "ip": ip,
                "success": success,
                "reason": reason_code,
                "created_at": datetime.now(timezone.utc).isoformat(),
            }
        ).execute()
    except Exception:
        current_app.logger.warning("login_attempt_insert_failed")


def _lockdown_error_response(lock_info: dict, message: str):
    """Builds standard 423 ACCOUNT_LOCKDOWN JSON response and attaches signed mfbas_lockdown cookie."""
    kind = lock_info.get("kind") or ("risk_critical" if lock_info.get("gateway") == "risk_engine" else "short")
    resp = make_response(
        jsonify(
            {
                "code": "ACCOUNT_LOCKDOWN",
                "reason_code": lock_info.get("reason_code") or "ACCOUNT_LOCKDOWN",
                "message": message,
                "locked_until": lock_info.get("locked_until"),
                "server_now": lock_info.get("server_now"),
                "lockdown_id": lock_info.get("lockdown_id") or lock_info.get("id"),
                "gateway": lock_info.get("gateway"),
                "kind": kind,
                "can_its_me_clear": bool(lock_info.get("can_its_me_clear", kind != "risk_critical")),
                "extended": bool(lock_info.get("extended", False)),
            }
        ),
        423,
    )
    lid = lock_info.get("lockdown_id") or lock_info.get("id")
    if lid and lock_info.get("locked_until"):
        set_lockdown_cookie(resp, lid, lock_info["locked_until"], kind=kind)
    return resp


def _count_wrong_password_failures(admin, user_id: str | None, ip: str) -> int:
    """Counts wrong-password (INVALID_CREDENTIALS) failures within LOCKOUT_WINDOW_MINUTES for rate limit."""
    cutoff = (
        datetime.now(timezone.utc) - timedelta(minutes=Config.LOCKOUT_WINDOW_MINUTES)
    ).isoformat()
    max_fails = 0
    try:
        ip_res = (
            admin.table("login_attempts")
            .select("id,reason")
            .eq("ip", ip)
            .eq("success", False)
            .gte("created_at", cutoff)
            .limit(Config.MAX_FAILED_ATTEMPTS * 3)
            .execute()
        )
        ip_pw_fails = [
            r for r in (ip_res.data or []) if str(r.get("reason") or "").startswith("INVALID_CREDENTIALS")
        ]
        max_fails = max(max_fails, len(ip_pw_fails))

        if user_id:
            user_res = (
                admin.table("login_attempts")
                .select("id,reason")
                .eq("user_id", user_id)
                .eq("success", False)
                .gte("created_at", cutoff)
                .limit(Config.MAX_FAILED_ATTEMPTS * 3)
                .execute()
            )
            uid_pw_fails = [
                r for r in (user_res.data or []) if str(r.get("reason") or "").startswith("INVALID_CREDENTIALS")
            ]
            max_fails = max(max_fails, len(uid_pw_fails))
    except Exception:
        return 0

    return max_fails


def _is_locked_out(admin, user_id: str | None, ip: str) -> bool:
    """Rate limits repeated wrong passwords without triggering security lockdown."""
    return _count_wrong_password_failures(admin, user_id, ip) >= Config.MAX_FAILED_ATTEMPTS


def _record_and_fail(
    admin,
    user_id: str | None,
    ip: str,
    status: int,
    code: str,
    message: str,
    append_remaining: bool = True,
    device_class: str = "desktop",
    profile: dict | None = None,
    post_password: bool = False,
):
    """
    Records failure reason code + device class and emits live Risk Engine signals:
    - Wrong-password attempts (post_password=False) raise score +1 (max +10/hr) and NEVER start short lockdown.
    - Post-password keystroke failures (post_password=True) raise risk score immediately (+4/+6/+16 at 8th)
      and check both 8-failure short lockdown and >=80 3-hour critical risk lockdown precedence.
    """
    _record_attempt(admin, user_id, ip, False, format_attempt_reason(code, device_class))
    ua = request.headers.get("User-Agent", "")
    risk_meta = None

    if post_password and profile and user_id:
        risk_meta = record_keystroke_failure_signal(
            admin,
            profile,
            source_id=secrets.token_hex(12),
            reason_code=code,
            ip=ip,
            device_class=device_class,
            user_agent=ua,
        )
        ctx_eval = evaluate_auth_context_and_correlations(
            admin,
            profile,
            ip=ip,
            user_agent=ua,
            device_class=device_class,
            auth_event_id=f"ks_fail:{user_id}:{secrets.token_hex(8)}",
            method="keystroke",
            outcome="fail",
        )
        ctx_locked = any(
            ev.get("lockdown_created") or ev.get("lockdown_active")
            for ev in (ctx_eval.get("events") or [])
        )
        ks_fails = count_post_password_keystroke_fails(admin, user_id)
        remaining = max(0, Config.LOCKDOWN_KEYSTROKE_FAILS - ks_fails)

        if remaining <= 0:
            short_info = start_lockdown(
                admin,
                profile,
                gateway="keystroke",
                ip=ip,
                device_class=device_class,
                user_agent=ua,
            )
            # Precedence rule: 3-hour critical risk lockdown outranks 2-minute short lockdown
            eff_lock = resolve_active_account_lock(admin, user_id) or short_info
            return _lockdown_error_response(
                eff_lock,
                "Critical risk lockdown active (3 hours)."
                if eff_lock.get("kind") == "risk_critical"
                else "Too many failed keystroke attempts. Security lockdown activated.",
            )

        if ctx_locked or risk_meta.get("lockdown_created") or risk_meta.get("lockdown_active"):
            eff_lock = resolve_active_account_lock(admin, user_id)
            if eff_lock:
                return _lockdown_error_response(
                    eff_lock,
                    "Account locked for 3 hours due to critical security risk score.",
                )
    else:
        if user_id and code == "INVALID_CREDENTIALS":
            risk_meta = record_wrong_password_signal(admin, user_id, source_id=secrets.token_hex(12))
            if risk_meta.get("lockdown_created") or risk_meta.get("lockdown_active"):
                eff_lock = resolve_active_account_lock(admin, user_id)
                if eff_lock:
                    return _lockdown_error_response(
                        eff_lock,
                        "Account locked for 3 hours due to critical security risk score.",
                    )
        pw_fails = _count_wrong_password_failures(admin, user_id, ip)
        remaining = max(0, Config.MAX_FAILED_ATTEMPTS - pw_fails)
        if remaining <= 0:
            return _error(
                429,
                "ACCOUNT_LOCKED",
                f"Too many wrong passwords. Login rate-limited for {Config.LOCKOUT_WINDOW_MINUTES} minutes.",
                {"remainingAttempts": 0},
            )

    full_msg = (
        f"{message} ({remaining} attempt{'s' if remaining != 1 else ''} remaining.)"
        if append_remaining
        else message
    )
    extra: dict[str, object] = {"remainingAttempts": remaining}
    if risk_meta:
        extra["riskScore"] = risk_meta.get("score")
        extra["riskBand"] = risk_meta.get("band")
        extra["riskDelta"] = risk_meta.get("delta")
    return _error(status, code, full_msg, extra)


class KeyEventSchema(BaseModel):
    key: str = Field(..., min_length=1, max_length=2)
    code: str | None = Field(None, max_length=32)
    dwell: float = Field(..., ge=0, le=5000)
    flight: float = Field(0, ge=0, le=10000)
    t: float | None = Field(None, ge=0, le=300000)


class SampleSchema(BaseModel):
    phrase: str = Field(..., min_length=1, max_length=120)
    wpm: float | None = Field(None, ge=0, le=350)
    totalKeyPresses: int | None = Field(None, ge=1, le=500)
    events: list[KeyEventSchema]


class RegisterSchema(BaseModel):
    role: Literal["ADMIN", "USER"] = "USER"
    username: str = Field(..., min_length=3, max_length=24)
    email: str = Field(..., min_length=5, max_length=120)
    password: str = Field(..., min_length=8, max_length=128)
    phrase: str | None = Field(None, min_length=1, max_length=120)
    wpm: float | None = Field(None, ge=0, le=350)
    totalKeyPresses: int | None = Field(None, ge=1, le=500)
    events: list[KeyEventSchema] | None = None
    samples: list[SampleSchema] | None = None
    challengeNonce: str | None = Field(None, min_length=10, max_length=256)
    otpOnly: bool = False


class LoginSchema(BaseModel):
    identifier: str = Field(..., min_length=2, max_length=120)
    password: str = Field(..., min_length=1, max_length=128)
    phrase: str = Field(..., min_length=1, max_length=120)
    wpm: float | None = Field(None, ge=0, le=350)
    totalKeyPresses: int | None = Field(None, ge=1, le=500)
    events: list[KeyEventSchema]
    challengeNonce: str = Field(..., min_length=10, max_length=256)


class ForgotPasswordSchema(BaseModel):
    email: str = Field(..., min_length=5, max_length=120)


class ResetPasswordSchema(BaseModel):
    token: str = Field(..., min_length=16, max_length=256)
    password: str = Field(..., min_length=8, max_length=128)


def validate_and_enroll_samples(
    samples_payload: list[SampleSchema] | None,
    fallback_phrase: str | None,
    fallback_events: list[KeyEventSchema] | None,
    fallback_presses: int | None = None,
):
    """
    Shared 3-round enrollment validator used by both /register and /dashboard/reset-keystroke:
    - Validates phrase exactness, plausible timings, >= 65 WPM per round, and non-duplicate samples
    - Computes enrolled_wpm using ENROLL_METHOD ('best2' default)
    - Enforces >= 75 WPM (ALLOW_PENDING_ACCOUNT = False) before creating/updating profile
    Returns (ok, result_or_error_response)
    """
    if samples_payload:
        sample_list = [
            {
                "phrase": s.phrase,
                "events": [e.model_dump() for e in s.events],
                "total_key_presses": s.totalKeyPresses,
            }
            for s in samples_payload
        ]
    elif fallback_phrase is not None and fallback_events is not None:
        sample_list = [
            {
                "phrase": fallback_phrase,
                "events": [e.model_dump() for e in fallback_events],
                "total_key_presses": fallback_presses,
            }
        ]
    else:
        return False, _error(422, "VALIDATION_ERROR", "Missing keystroke enrollment samples.")

    if len(sample_list) != Config.ENROLL_SAMPLES:
        return False, _error(
            422,
            "INVALID_SAMPLE_COUNT",
            f"Please complete all {Config.ENROLL_SAMPLES} typing rounds.",
        )

    sample_events: list[list[dict]] = []
    round_wpms: list[float] = []
    sample_hashes: list[str] = []
    sample_items: list[dict] = []

    for idx, sample in enumerate(sample_list, start=1):
        if sample["phrase"] != Config.ENROLLMENT_PHRASE:
            return False, _error(422, "PHRASE_MISMATCH", f"Round {idx}: Phrase not exact")

        ok_events, reason = validate_raw_events(
            sample["events"], Config.ENROLLMENT_PHRASE, Config.MIN_PHRASE_TOTAL_MS
        )
        if not ok_events:
            return False, _error(422, "INVALID_KEYSTROKES", f"Round {idx}: {reason}")

        wpm = recompute_wpm_from_events(sample["events"], len(Config.ENROLLMENT_PHRASE))
        if wpm < Config.MIN_ELIGIBLE_WPM:
            return False, _error(
                403,
                "TOO_SLOW",
                f"Round {idx} is under 65 WPM. Try that round a bit faster.",
            )

        sample_hashes.append(compute_sample_hash(sample["events"]))
        sample_events.append(sample["events"])
        round_wpms.append(wpm)
        sample_items.append(
            {
                "events": sample["events"],
                "wpm": wpm,
                "total_key_presses": sample.get("total_key_presses"),
            }
        )

    if len(set(sample_hashes)) != len(sample_hashes):
        return False, _error(
            422,
            "INVALID_KEYSTROKES",
            "Identical timing copies detected across rounds. Type each round naturally.",
        )

    enrolled_wpm = compute_enrolled_wpm(round_wpms, Config.ENROLL_METHOD)

    if enrolled_wpm < Config.MIN_MFBAS_WPM and not Config.ALLOW_PENDING_ACCOUNT:
        rounded_speed = round(enrolled_wpm, 1)
        return False, _error(
            403,
            "BELOW_MFBAS",
            f"Your enrolled speed is {rounded_speed}. MFBAS needs 75+. Try 3 more rounds.",
            {"enrolledWpm": rounded_speed},
        )

    tier_name = assign_tier_for_wpm(enrolled_wpm)
    band_start, band_end = get_band_bounds_by_name(tier_name)
    template = build_median_template(sample_events, enrolled_wpm, recent_hashes=sample_hashes)

    return True, {
        "enrolled_wpm": enrolled_wpm,
        "tier": tier_name,
        "band_start": int(band_start),
        "band_end": None if math.isinf(band_end) else int(band_end),
        "template": template,
        "round_wpms": [round(w, 1) for w in round_wpms],
        "sample_items": sample_items,
    }


@auth_bp.get("/challenge")
@public_route("Issue anti-replay keystroke challenge")
@limiter.limit("40 per minute")
def get_challenge():
    """Issues a short-lived, single-use anti-replay challenge token before typing."""
    token = create_signed_challenge(
        Config.JWT_SECRET or Config.KEYSTROKE_ENC_KEY,
        ttl_seconds=Config.CHALLENGE_TTL_SECONDS,
    )
    return jsonify({"challengeNonce": token, "expiresIn": Config.CHALLENGE_TTL_SECONDS}), 200


@auth_bp.post("/register")
@public_route("User registration")
@limiter.limit("30 per hour")
def register():
    body = request.get_json(silent=True) or {}
    try:
        data = RegisterSchema(**body)
    except ValidationError as exc:
        return _error(422, "VALIDATION_ERROR", exc.errors()[0]["msg"])

    username = data.username.strip()
    email = data.email.strip().lower()

    if not USERNAME_RE.match(username):
        return _error(422, "INVALID_USERNAME", "Username must be 3-24 letters, numbers, or underscores.")
    if not EMAIL_RE.match(email):
        return _error(422, "INVALID_EMAIL", "Enter a valid email address.")
    if not validate_password_strength(data.password):
        return _error(
            422,
            "WEAK_PASSWORD",
            "Password must be at least 8 characters and include uppercase, lowercase, and a number.",
        )

    device_class = classify_device(request)
    is_desktop = device_class == "desktop"
    has_keystrokes = bool(data.samples or data.events)

    # Server-side enforcement: mobile & tablet cannot enroll keystrokes
    if not is_desktop:
        if has_keystrokes:
            return _error(
                403,
                "KEYSTROKE_DESKTOP_ONLY",
                "Keystroke enrollment requires a desktop or laptop keyboard. Register in OTP ZEN mode or switch to a computer.",
            )
        if not Config.ALLOW_MOBILE_REGISTER:
            return _error(
                403,
                "KEYSTROKE_DESKTOP_ONLY",
                "Please register on a desktop or laptop.",
            )

    mobile_otp_only = (not is_desktop) or bool(data.otpOnly and Config.ALLOW_MOBILE_REGISTER and not has_keystrokes)

    if not mobile_otp_only:
        if not data.challengeNonce or not consume_challenge_nonce(data.challengeNonce):
            return _error(400, "INVALID_CHALLENGE", "Typing challenge expired or already used. Please retry.")

        ok, enroll_res = validate_and_enroll_samples(data.samples, data.phrase, data.events, data.totalKeyPresses)
        if not ok:
            return enroll_res

        enrolled_wpm = enroll_res["enrolled_wpm"]
        tier_name = enroll_res["tier"]
        template = enroll_res["template"]
        band_start_val = enroll_res["band_start"]
        band_end_val = enroll_res["band_end"]
        enrollment_status = "full"
    else:
        enrolled_wpm = 0.0
        tier_name = "OTP Only"
        template = None
        band_start_val = None
        band_end_val = None
        enrollment_status = "otp_only"

    admin = get_admin_client()

    try:
        existing_u = admin.table("profiles").select("id").eq("username", username).limit(1).execute()
        taken, _conflict = is_email_taken_globally(admin, email)
    except Exception as exc:
        current_app.logger.warning(f"profiles_query_failed: {type(exc).__name__}")
        status, code, msg = classify_supabase_error(
            exc, default_code="DATABASE_ERROR", default_message="Unable to query user profiles."
        )
        return _error(status, code, msg)

    if (existing_u.data or []) or taken:
        return _error(409, "ACCOUNT_EXISTS", "Username or email is already registered.")

    try:
        created = admin.auth.admin.create_user(
            {
                "email": email,
                "password": data.password,
                "email_confirm": True,
                "user_metadata": {"username": username, "role": data.role},
            }
        )
        user_id = created.user.id
    except Exception as exc:
        current_app.logger.warning(f"supabase_create_user_failed: {type(exc).__name__}")
        err_msg = str(exc).lower()
        if "already" in err_msg or "registered" in err_msg or "exists" in err_msg:
            return _error(409, "ACCOUNT_EXISTS", "Unable to register this account.")
        return _error(502, "AUTH_PROVIDER_ERROR", "Supabase Auth could not create user account.")

    try:
        admin.table("profiles").insert(
            {
                "id": user_id,
                "username": username,
                "email": email,
                "role": data.role,
                "tier": tier_name,
                "tier_locked": not mobile_otp_only,
                "enrollment_status": enrollment_status,
            }
        ).execute()

        if template is not None:
            nonce_bytes, cipher_bytes = encrypt_template(template, Config.KEYSTROKE_ENC_KEY)
            admin.table("keystroke_templates").insert(
                {
                    "user_id": user_id,
                    "nonce": encode_pg_bytea(nonce_bytes),
                    "ciphertext": encode_pg_bytea(cipher_bytes),
                    "enrolled_wpm": round(enrolled_wpm, 2),
                }
            ).execute()
    except Exception as exc:
        current_app.logger.error(f"profile_template_insert_failed: {type(exc).__name__}")
        try:
            admin.table("profiles").delete().eq("id", user_id).execute()
        except Exception:
            pass
        try:
            admin.auth.admin.delete_user(user_id)
        except Exception:
            pass
        status, code, msg = classify_supabase_error(
            exc, default_code="REGISTRATION_FAILED", default_message="Failed to save biometric profile."
        )
        return _error(status, code, msg)

    current_app.logger.info("user_registered")
    # Background non-blocking storage of encrypted enrollment curves (never delays response)
    if template is not None:
        for sample_item in enroll_res.get("sample_items", []):
            save_keystroke_session_async(
                admin,
                user_id=user_id,
                kind="enroll",
                passed=True,
                events=sample_item["events"],
                total_key_presses=sample_item.get("total_key_presses"),
                wpm=sample_item["wpm"],
            )
    # Non-blocking background welcome email after profile & template are committed
    send_register_email(
        {
            "id": user_id,
            "username": username,
            "email": email,
            "role": data.role,
            "tier": tier_name,
            "enrollment_status": enrollment_status,
            "band_start": band_start_val,
            "band_end": band_end_val,
        }
    )

    msg_out = (
        "Profile created in OTP ZEN mode. Add your Keystroke profile later from a desktop or laptop."
        if mobile_otp_only
        else f"Profile created. Band: {tier_name} ({round(enrolled_wpm, 1)} WPM)"
    )

    return (
        jsonify(
            {
                "message": msg_out,
                "tier": tier_name,
                "enrollmentStatus": enrollment_status,
                "enrolledWpm": round(enrolled_wpm, 1),
                "wpm": round(enrolled_wpm, 1),
                "bandStart": band_start_val,
                "bandEnd": band_end_val,
            }
        ),
        201,
    )


@auth_bp.post("/login")
@public_route("Keystroke login gateway")
@limiter.limit("40 per 15 minutes")
def login():
    device_class = classify_device(request)
    # Enforce desktop/laptop-only policy immediately before parsing keystrokes or challenges
    if not is_keystroke_capable(request):
        _record_attempt(
            get_admin_client(),
            None,
            _client_ip(),
            False,
            format_attempt_reason("KEYSTROKE_DESKTOP_ONLY", device_class),
        )
        return _error(
            403,
            "KEYSTROKE_DESKTOP_ONLY",
            "For full MFBAS features, including Keystroke Analysis, open MFBAS on a desktop or laptop. Phones and tablets sign in with OTP ZEN.",
        )

    body = request.get_json(silent=True) or {}
    try:
        data = LoginSchema(**body)
    except ValidationError as exc:
        return _error(422, "VALIDATION_ERROR", exc.errors()[0]["msg"])

    if not consume_challenge_nonce(data.challengeNonce):
        return _error(400, "INVALID_CHALLENGE", "Typing challenge expired or already used. Please retry.")

    admin = get_admin_client()
    ip = _client_ip()
    identifier = data.identifier.strip()

    try:
        profile, backup_email, via_backup = resolve_profile_by_identifier(admin, identifier)
    except Exception as exc:
        current_app.logger.warning(f"login_profiles_query_failed: {type(exc).__name__}")
        status, code, msg = classify_supabase_error(
            exc, default_code="DATABASE_ERROR", default_message="Unable to query user profiles."
        )
        return _error(status, code, msg)

    user_id = profile["id"] if profile else None

    # 0. Active risk or short lockdown guard: reject immediately with 423 (risk outranks short)
    if user_id:
        active_lock = resolve_active_account_lock(admin, user_id)
        if active_lock:
            return _lockdown_error_response(
                active_lock,
                "Account locked for 3 hours due to critical security risk score."
                if active_lock.get("kind") == "risk_critical"
                else "Account is currently under Security Lockdown.",
            )

    # 1. Wrong-password rate limit check (never triggers red-screen lockdown)
    if _is_locked_out(admin, user_id, ip):
        return _error(
            429,
            "ACCOUNT_LOCKED",
            f"Too many failed attempts. Login locked for {Config.LOCKOUT_WINDOW_MINUTES} minutes.",
            {"remainingAttempts": 0},
        )

    # 2. Password wrong (generic message never reveals which field failed; never increments lockdown counter)
    if not profile or not verify_user_password(profile["email"], data.password):
        return _record_and_fail(
            admin,
            user_id,
            ip,
            401,
            "INVALID_CREDENTIALS",
            "Invalid credentials.",
            device_class=device_class,
            profile=None,
            post_password=False,
        )

    # Accounts enrolled on mobile without a keystroke template must use OTP ZEN or enroll from desktop
    if (profile.get("enrollment_status") or "full") == "otp_only":
        return _record_and_fail(
            admin,
            user_id,
            ip,
            403,
            "KEYSTROKE_DESKTOP_ONLY",
            "Use OTP ZEN, or add your Keystroke profile from a desktop",
            append_remaining=False,
            device_class=device_class,
        )

    # 3. Phrase not exact (counts toward post-password keystroke lockdown)
    if data.phrase != Config.ENROLLMENT_PHRASE:
        return _record_and_fail(
            admin,
            user_id,
            ip,
            422,
            "PHRASE_MISMATCH",
            "Phrase not exact. Fix any typos and try again.",
            device_class=device_class,
            profile=profile,
            post_password=True,
        )

    # 4. Validate raw events (counts toward post-password keystroke lockdown)
    raw_events = [e.model_dump() for e in data.events]
    ok_events, reason = validate_raw_events(
        raw_events, Config.ENROLLMENT_PHRASE, Config.MIN_PHRASE_TOTAL_MS
    )
    if not ok_events:
        return _record_and_fail(
            admin, user_id, ip, 422, "INVALID_KEYSTROKES", reason,
            device_class=device_class, profile=profile, post_password=True,
        )

    server_wpm = recompute_wpm_from_events(raw_events, len(Config.ENROLLMENT_PHRASE))

    # 5. Speed < 65 -> 403 TOO_SLOW (counts toward post-password keystroke lockdown)
    if server_wpm < Config.MIN_ELIGIBLE_WPM:
        save_keystroke_session_async(
            admin, user_id=user_id, kind="login", passed=False, events=raw_events,
            total_key_presses=data.totalKeyPresses, wpm=server_wpm,
        )
        return _record_and_fail(
            admin,
            user_id,
            ip,
            403,
            "TOO_SLOW",
            "Try a bit faster, you can do it.",
            device_class=device_class,
            profile=profile,
            post_password=True,
        )

    # 6. Speed 65 to 74 -> 403 BELOW_MFBAS (counts toward post-password keystroke lockdown)
    if server_wpm < Config.MIN_MFBAS_WPM:
        save_keystroke_session_async(
            admin, user_id=user_id, kind="login", passed=False, events=raw_events,
            total_key_presses=data.totalKeyPresses, wpm=server_wpm,
        )
        return _record_and_fail(
            admin,
            user_id,
            ip,
            403,
            "BELOW_MFBAS",
            "A little faster and you are in.",
            device_class=device_class,
            profile=profile,
            post_password=True,
        )

    # 7. Speed outside locked band (Formula 4: counts toward post-password keystroke lockdown)
    band_start, band_end = get_band_bounds_by_name(profile["tier"])
    if Config.ENFORCE_BAND_MATCH and not is_wpm_in_tier(server_wpm, profile["tier"]):
        save_keystroke_session_async(
            admin, user_id=user_id, kind="login", passed=False, events=raw_events,
            total_key_presses=data.totalKeyPresses, wpm=server_wpm,
        )
        if math.isinf(band_end):
            low, _ = get_allowed_login_range(profile["tier"])
            msg = f"Minimum speed is {int(low)}+ WPM for Phantom. Type at your natural pace."
        else:
            msg = f"Your range is {int(band_start)} to {int(band_end)}. Type at your natural pace."
        return _record_and_fail(
            admin, user_id, ip, 403, "TIER_SPEED_MISMATCH", msg,
            device_class=device_class, profile=profile, post_password=True,
        )

    # 8. Decrypt template, reject replayed hash, and run light scale-invariant rhythm check (score >= 50)
    try:
        tpl_res = (
            admin.table("keystroke_templates")
            .select("nonce,ciphertext,enrolled_wpm")
            .eq("user_id", user_id)
            .limit(1)
            .execute()
        )
    except Exception as exc:
        current_app.logger.warning(f"login_template_query_failed: {type(exc).__name__}")
        status, code, msg = classify_supabase_error(
            exc, default_code="DATABASE_ERROR", default_message="Unable to retrieve keystroke template."
        )
        return _error(status, code, msg)

    tpl_row = (tpl_res.data or [None])[0]
    if not tpl_row:
        return _record_and_fail(
            admin,
            user_id,
            ip,
            403,
            "KEYSTROKE_DESKTOP_ONLY",
            "Use OTP ZEN, or add your Keystroke profile from a desktop",
            append_remaining=False,
            device_class=device_class,
        )

    try:
        template = decrypt_template(
            decode_pg_bytea(tpl_row["nonce"]),
            decode_pg_bytea(tpl_row["ciphertext"]),
            Config.KEYSTROKE_ENC_KEY,
        )
    except Exception:
        return _error(500, "DECRYPT_ERROR", "Unable to verify biometric template.")

    attempt_hash = compute_sample_hash(raw_events)
    if attempt_hash in template.get("recent_hashes", []):
        return _record_and_fail(
            admin,
            user_id,
            ip,
            422,
            "INVALID_KEYSTROKES",
            "Replayed keystroke sample rejected. Type the phrase fresh.",
            device_class=device_class,
            profile=profile,
            post_password=True,
        )

    score = match_template(
        template,
        raw_events,
        rel_tol=Config.KEYSTROKE_REL_TOLERANCE,
        abs_tol=Config.KEYSTROKE_ABS_TOLERANCE,
    )
    if score < Config.KEYSTROKE_MATCH_THRESHOLD:
        current_app.logger.info("login_failed: PATTERN_MISMATCH")
        save_keystroke_session_async(
            admin, user_id=user_id, kind="login", passed=False, events=raw_events,
            total_key_presses=data.totalKeyPresses, wpm=server_wpm,
        )
        return _record_and_fail(
            admin,
            user_id,
            ip,
            403,
            "PATTERN_MISMATCH",
            "Almost there. Type naturally and try again.",
            device_class=device_class,
            profile=profile,
            post_password=True,
        )

    # 9. Pass -> adapt template (0.85 * old + 0.15 * cur), re-encrypt with fresh nonce, emit recovery bonus
    _record_attempt(admin, user_id, ip, True, format_attempt_reason("VERIFIED", device_class))
    if via_backup:
        _record_attempt(admin, user_id, ip, True, format_attempt_reason("LOGIN_VIA_BACKUP", device_class))
    risk_recovery = record_keystroke_success_signal(
        admin, profile, auth_event_id=f"{user_id}:{data.challengeNonce}"
    )
    evaluate_auth_context_and_correlations(
        admin,
        profile,
        ip=ip,
        user_agent=request.headers.get("User-Agent", ""),
        device_class=device_class,
        auth_event_id=f"ks_ok:{user_id}:{data.challengeNonce}",
        method="keystroke",
        outcome="success",
    )
    save_keystroke_session_async(
        admin, user_id=user_id, kind="login", passed=True, events=raw_events,
        total_key_presses=data.totalKeyPresses, wpm=server_wpm,
    )
    now_iso = datetime.now(timezone.utc).isoformat()

    adapted_tpl = update_template_ema(
        template,
        raw_events,
        alpha=Config.TEMPLATE_EMA_ALPHA,
        sample_hash=attempt_hash,
    )
    new_nonce, new_cipher = encrypt_template(adapted_tpl, Config.KEYSTROKE_ENC_KEY)

    try:
        admin.table("keystroke_templates").update(
            {
                "nonce": encode_pg_bytea(new_nonce),
                "ciphertext": encode_pg_bytea(new_cipher),
                "updated_at": now_iso,
            }
        ).eq("user_id", user_id).execute()
        admin.table("profiles").update({"last_login_at": now_iso}).eq("id", user_id).execute()
    except Exception:
        current_app.logger.warning("template_ema_persist_skipped")

    profile["last_login_at"] = now_iso
    session_jwt, csrf_token = issue_session_tokens(profile, via_backup=via_backup)
    enrolled_wpm_val = float(tpl_row.get("enrolled_wpm") or template.get("enrolled_wpm") or server_wpm)

    acct_type = "sub" if is_sub_account(profile) else "main"
    parent_username = get_parent_username(admin, profile) if acct_type == "sub" else None

    resp = make_response(
        jsonify(
            {
                "message": "MFBAS verification passed.",
                "wpm": round(server_wpm, 1),
                "csrfToken": csrf_token,
                "risk": {
                    "score": risk_recovery.get("score"),
                    "band": risk_recovery.get("band"),
                    "delta": risk_recovery.get("delta"),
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
                    "enrollmentStatus": profile.get("enrollment_status") or "full",
                    "accountType": acct_type,
                    "parentId": profile.get("parent_id"),
                    "parentUsername": parent_username,
                    "switchedFromPrimary": False,
                    "subSlot": None,
                    "signedInViaBackup": bool(via_backup),
                    "avatarPath": profile.get("avatar_path"),
                    "avatarUpdatedAt": profile.get("avatar_updated_at"),
                    "enrolledWpm": round(enrolled_wpm_val, 1),
                    "bandStart": int(band_start),
                    "bandEnd": None if math.isinf(band_end) else int(band_end),
                    "last_login_at": profile["last_login_at"],
                    "authMethod": "keystroke",
                },
            }
        ),
        200,
    )
    _set_session_cookies(resp, session_jwt, csrf_token)
    # Non-blocking background login notification to BOTH primary & backup inbox (throttled per user every 60s)
    send_login_email(
        profile,
        {
            "ip": ip,
            "user_agent": request.headers.get("User-Agent", ""),
            "device_class": device_class,
            "band_start": int(band_start),
            "band_end": None if math.isinf(band_end) else int(band_end),
            "auth_method": "keystroke",
            "backup_email": backup_email,
            "via_backup": via_backup,
        },
    )
    return resp


@auth_bp.post("/logout")
@public_route("O(1) session logout")
def logout():
    """
    Fast O(1) logout (<5ms): revokes the JWT `jti` in memory and clears session cookies.
    Performs zero remote DB roundtrips and zero template decryption.
    """
    revoke_session_token(request.cookies.get(Config.SESSION_COOKIE_NAME))
    resp = make_response(jsonify({"message": "Signed out"}), 200)
    _clear_session_cookies(resp)
    return resp


@auth_bp.get("/me")
@auth_required(require_csrf=False)
def me():
    user = g.current_user
    acct_type = "sub" if is_sub_account(user) else "main"
    parent_username = get_parent_username(get_admin_client(), user) if acct_type == "sub" else None
    switch_ctx = getattr(g, "switch_context", None)
    return (
        jsonify(
            {
                "csrfToken": g.csrf_token,
                "user": serialize_session_user(
                    user,
                    auth_method=getattr(g, "auth_method", "keystroke"),
                    switch_context=switch_ctx,
                    parent_username=parent_username,
                    signed_in_via_backup=getattr(g, "signed_in_via_backup", False),
                ),
            }
        ),
        200,
    )


@auth_bp.get("/session")
@public_route("Quiet boot session & lockdown sync")
def session_state():
    """
    Quiet boot-time session probe returning HTTP 200 even when anonymous,
    and surfacing any active Security Lockdown so open Dashboard tabs immediately lock out.
    """
    user, csrf_token, auth_method, active_lock = resolve_optional_session_with_lockdown()
    if not user:
        payload = {"authenticated": False, "csrfToken": "", "user": None}
        if active_lock and active_lock.get("active"):
            payload["lockdown"] = active_lock
        resp = make_response(jsonify(payload), 200)
        if active_lock and active_lock.get("active"):
            _clear_session_cookies(resp)
            lid = active_lock.get("lockdown_id") or active_lock.get("id")
            if lid and active_lock.get("locked_until"):
                set_lockdown_cookie(
                    resp,
                    lid,
                    active_lock["locked_until"],
                    kind=active_lock.get("kind") or "short",
                )
        return resp

    acct_type = "sub" if is_sub_account(user) else "main"
    parent_username = get_parent_username(get_admin_client(), user) if acct_type == "sub" else None
    switch_ctx = getattr(g, "switch_context", None)

    return (
        jsonify(
            {
                "authenticated": True,
                "csrfToken": csrf_token,
                "user": serialize_session_user(
                    user,
                    auth_method=auth_method,
                    switch_context=switch_ctx,
                    parent_username=parent_username,
                    signed_in_via_backup=getattr(g, "signed_in_via_backup", False),
                ),
            }
        ),
        200,
    )


@auth_bp.post("/forgot-password")
@public_route("Password reset request")
@limiter.limit("5 per 15 minutes")
def forgot_password():
    body = request.get_json(silent=True) or {}
    try:
        data = ForgotPasswordSchema(**body)
    except ValidationError:
        return _error(422, "INVALID_EMAIL", "Enter a valid email address.")

    email = data.email.strip().lower()
    generic_msg = "If this email is registered, a reset link has been sent."

    try:
        admin = get_admin_client()
        profile, backup_email, _via_backup = resolve_profile_by_identifier(admin, email)
        if profile:
            raw_token = secrets.token_urlsafe(32)
            token_hash = hash_token(raw_token)
            expires_at = (
                datetime.now(timezone.utc) + timedelta(minutes=Config.RESET_TOKEN_TTL_MINUTES)
            ).isoformat()

            admin.table("password_resets").insert(
                {
                    "user_id": profile["id"],
                    "token_hash": token_hash,
                    "expires_at": expires_at,
                }
            ).execute()

            reset_url = f"{Config.FRONTEND_URL}/reset-password?token={raw_token}"
            if backup_email:
                send_forgot_password_dual_email(profile["email"], reset_url, backup_email=backup_email)
            else:
                # Preserve direct mailer path cleanly when no backup email is bound
                send_password_reset_email(profile["email"], reset_url)
    except Exception:
        current_app.logger.warning("forgot_password_delivery_issue")

    return jsonify({"message": generic_msg}), 200


@auth_bp.post("/reset-password")
@public_route("Password reset token submit")
@limiter.limit("10 per 15 minutes")
def reset_password():
    body = request.get_json(silent=True) or {}
    try:
        data = ResetPasswordSchema(**body)
    except ValidationError as exc:
        return _error(422, "VALIDATION_ERROR", exc.errors()[0]["msg"])

    if not validate_password_strength(data.password):
        return _error(
            422,
            "WEAK_PASSWORD",
            "Password must be at least 8 characters and include uppercase, lowercase, and a number.",
        )

    admin = get_admin_client()
    token_hash = hash_token(data.token.strip())
    try:
        res = (
            admin.table("password_resets")
            .select("id,user_id,expires_at,used_at")
            .eq("token_hash", token_hash)
            .limit(1)
            .execute()
        )
    except Exception as exc:
        status, code, msg = classify_supabase_error(
            exc, default_code="DATABASE_ERROR", default_message="Unable to validate reset token."
        )
        return _error(status, code, msg)

    row = (res.data or [None])[0]

    if not row or row.get("used_at") is not None:
        return _error(400, "INVALID_RESET_TOKEN", "Reset link is invalid or already used.")

    expires_at = datetime.fromisoformat(row["expires_at"].replace("Z", "+00:00"))
    if datetime.now(timezone.utc) > expires_at:
        return _error(400, "RESET_TOKEN_EXPIRED", "Reset link has expired. Request a new one.")

    user_id = row["user_id"]

    try:
        admin.auth.admin.update_user_by_id(user_id, {"password": data.password})
    except Exception:
        return _error(500, "RESET_FAILED", "Could not update password.")

    now_iso = datetime.now(timezone.utc).isoformat()
    admin.table("password_resets").update({"used_at": now_iso}).eq("id", row["id"]).execute()

    prof_res = admin.table("profiles").select("id,username,email,account_type,parent_id,session_version").eq("id", user_id).limit(1).execute()
    prof = (prof_res.data or [None])[0]
    if prof:
        admin.table("profiles").update(
            {"session_version": int(prof.get("session_version", 1)) + 1}
        ).eq("id", user_id).execute()
        # Non-blocking background password-changed confirmation (primary + verified backup)
        send_password_changed_email(
            prof,
            {
                "ip": _client_ip(),
                "user_agent": request.headers.get("User-Agent", ""),
                "backup_email": get_active_backup_email(admin, user_id),
            },
        )

    resp = make_response(
        jsonify({"message": "Password updated. Sign in with your new password and keystroke rhythm."}),
        200,
    )
    _clear_session_cookies(resp)
    return resp
