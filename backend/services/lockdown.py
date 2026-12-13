"""
Server-Authoritative Security Lockdown Engine
- Counts post-password keystroke failures only (resets on VERIFIED login or IT'S ME)
- Starts single active lockdown per user (120s initial), mints single-use SHA-256 email tokens,
  sets signed httpOnly mfbas_lockdown cookie, and fires background security alert email
- Implements lazy expiry ('expired') and first-decision-wins ('its_me' | 'not_me' -> 300s extend)
"""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import logging
import secrets
from typing import Any

from config import Config
from services.crypto import hash_token
from services.device import format_attempt_reason
from services.notify import send_lockdown_email
from services.recovery import get_active_backup_email
from services.supabase_client import get_admin_client

logger = logging.getLogger("mfbas.lockdown")
_LOCKDOWN_POOL = ThreadPoolExecutor(max_workers=4, thread_name_prefix="mfbas-lockdown")

# Only failed attempts recorded AFTER password verification passed contribute to keystroke lockdown
POST_PASSWORD_KEYSTROKE_FAIL_REASONS = (
    "PHRASE_MISMATCH",
    "INVALID_KEYSTROKES",
    "TOO_SLOW",
    "BELOW_MFBAS",
    "TIER_SPEED_MISMATCH",
    "PATTERN_MISMATCH",
)

RESET_BOUNDARY_PREFIXES = (
    "VERIFIED",
    "LOCKDOWN_CLEARED_BY_USER",
    "LOCKDOWN_EXPIRED",
    "LOCKDOWN_STARTED",
)


def _cookie_secret() -> str:
    return Config.JWT_SECRET or Config.KEYSTROKE_ENC_KEY or "mfbas-dev-lockdown-secret"


def parse_iso_utc(raw: str | None) -> datetime | None:
    if not raw:
        return None
    try:
        dt = datetime.fromisoformat(str(raw).replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        return None


def sign_lockdown_cookie(lockdown_id: str, secret: str | None = None, kind: str = "short") -> str:
    raw_val = f"risk:{lockdown_id}" if kind == "risk_critical" and not str(lockdown_id).startswith("risk:") else str(lockdown_id)
    key = (secret or _cookie_secret()).encode("utf-8")
    sig = hmac.new(key, raw_val.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"{raw_val}.{sig}"


def verify_lockdown_cookie_typed(raw_cookie: str | None, secret: str | None = None) -> tuple[str | None, str | None]:
    """Returns ('risk_critical' | 'short', uuid_str) when HMAC signature matches, else (None, None)."""
    if not raw_cookie or "." not in raw_cookie:
        return None, None
    payload_val, provided_sig = raw_cookie.rsplit(".", 1)
    if not payload_val or not provided_sig:
        return None, None
    key = (secret or _cookie_secret()).encode("utf-8")
    expected_sig = hmac.new(key, payload_val.encode("utf-8"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(provided_sig, expected_sig):
        return None, None
    if payload_val.startswith("risk:"):
        return "risk_critical", payload_val[5:]
    return "short", payload_val


def verify_lockdown_cookie(raw_cookie: str | None, secret: str | None = None) -> str | None:
    _kind, lid = verify_lockdown_cookie_typed(raw_cookie, secret=secret)
    return lid


def set_lockdown_cookie(resp, lockdown_id: str, locked_until_iso: str, kind: str = "short") -> None:
    """Sets signed httpOnly cookie expiring slightly after locked_until so reload sees lockdown."""
    until_dt = parse_iso_utc(locked_until_iso)
    now_dt = datetime.now(timezone.utc)
    ttl = int((until_dt - now_dt).total_seconds()) + 60 if until_dt else Config.RISK_LOCKDOWN_SECONDS
    signed_val = sign_lockdown_cookie(lockdown_id, kind=kind)
    resp.set_cookie(
        Config.LOCKDOWN_COOKIE_NAME,
        signed_val,
        max_age=max(60, ttl),
        httponly=True,
        secure=Config.COOKIE_SECURE,
        samesite="Lax",
        path="/",
    )


def clear_lockdown_cookie(resp) -> None:
    resp.delete_cookie(Config.LOCKDOWN_COOKIE_NAME, path="/")


def _record_lockdown_attempt(admin, user_id: str | None, ip: str, reason: str) -> None:
    try:
        admin.table("login_attempts").insert(
            {
                "user_id": user_id,
                "ip": ip or "unknown",
                "success": False,
                "reason": reason,
                "created_at": datetime.now(timezone.utc).isoformat(),
            }
        ).execute()
    except Exception:
        logger.warning("lockdown_attempt_log_skipped")


def count_post_password_keystroke_fails(admin, user_id: str | None) -> int:
    """
    Counts consecutive post-password keystroke failures backwards until any reset boundary:
    a successful login (VERIFIED*), LOCKDOWN_CLEARED_BY_USER, LOCKDOWN_EXPIRED, or LOCKDOWN_STARTED.
    Wrong-password INVALID_CREDENTIALS attempts never increment or reset this counter.
    """
    if not user_id:
        return 0
    try:
        res = (
            admin.table("login_attempts")
            .select("success,reason,created_at")
            .eq("user_id", user_id)
            .order("created_at", desc=True)
            .limit(40)
            .execute()
        )
        rows = res.data or []
    except Exception:
        return 0

    count = 0
    for row in rows:
        reason = str(row.get("reason") or "").upper()
        if bool(row.get("success")) or any(reason.startswith(p) for p in RESET_BOUNDARY_PREFIXES):
            break
        if any(reason.startswith(p) for p in POST_PASSWORD_KEYSTROKE_FAIL_REASONS):
            count += 1
    return count


def _expire_if_elapsed(admin, row: dict | None, now_dt: datetime | None = None) -> dict | None:
    """Lazily marks elapsed 'active' or 'extended' lockdowns as 'expired' and logs LOCKDOWN_EXPIRED."""
    if not row:
        return None
    status = row.get("status")
    if status not in ("active", "extended"):
        return row

    now = now_dt or datetime.now(timezone.utc)
    until_dt = parse_iso_utc(row.get("locked_until"))
    if until_dt is not None and now >= until_dt:
        try:
            admin.table("lockdowns").update({"status": "expired"}).eq("id", row["id"]).execute()
            _record_lockdown_attempt(
                admin,
                row.get("user_id"),
                str(row.get("ip") or "unknown"),
                format_attempt_reason("LOCKDOWN_EXPIRED", str(row.get("device_class") or "desktop")),
            )
            row = {**row, "status": "expired"}
        except Exception:
            row = {**row, "status": "expired"}
    return row


def get_active_lockdown_for_user(admin, user_id: str | None) -> dict | None:
    """Returns currently active/extended lockdown row for user (after applying lazy expiry), else None."""
    if not user_id:
        return None
    try:
        res = (
            admin.table("lockdowns")
            .select("id,user_id,gateway,started_at,locked_until,status,decided_by,ip,device_class")
            .eq("user_id", user_id)
            .order("started_at", desc=True)
            .limit(5)
            .execute()
        )
        rows = res.data or []
    except Exception:
        return None

    now = datetime.now(timezone.utc)
    for row in rows:
        if row.get("status") in ("active", "extended"):
            checked = _expire_if_elapsed(admin, row, now_dt=now)
            if checked and checked.get("status") in ("active", "extended"):
                return checked
    return None


def get_lockdown_by_id(admin, lockdown_id: str | None) -> dict | None:
    """Fetches a lockdown record by UUID and applies lazy expiry cleanly."""
    if not lockdown_id:
        return None
    try:
        res = (
            admin.table("lockdowns")
            .select("id,user_id,gateway,started_at,locked_until,status,decided_by,ip,device_class")
            .eq("id", lockdown_id)
            .limit(1)
            .execute()
        )
        row = (res.data or [None])[0]
    except Exception:
        return None
    if not row:
        return None
    return _expire_if_elapsed(admin, row)


def serialize_lockdown_payload(row: dict | None) -> dict[str, Any]:
    now_iso = datetime.now(timezone.utc).isoformat()
    if row and row.get("kind") == "risk_critical" and row.get("status") == "active":
        return {
            "active": True,
            "extended": False,
            "status": "active",
            "decided_by": None,
            "gateway": "risk_engine",
            "kind": "risk_critical",
            "can_its_me_clear": False,
            "reason_code": row.get("reason_code") or "CRITICAL_RISK_LOCKDOWN",
            "reason": row.get("reason") or "Critical risk score reached",
            "locked_until": row.get("locked_until"),
            "server_now": row.get("server_now") or now_iso,
            "lockdown_id": row.get("id") or row.get("lockdown_id"),
            "suggest_reset": True,
        }

    if not row or row.get("status") not in ("active", "extended"):
        return {
            "active": False,
            "extended": False,
            "status": (row or {}).get("status") or "none",
            "decided_by": (row or {}).get("decided_by"),
            "kind": "short",
            "can_its_me_clear": True,
            "locked_until": None,
            "server_now": now_iso,
            "lockdown_id": None,
            "suggest_reset": bool((row or {}).get("decided_by") == "not_me"),
        }

    return {
        "active": True,
        "extended": row.get("status") == "extended",
        "status": row.get("status"),
        "decided_by": row.get("decided_by"),
        "gateway": row.get("gateway"),
        "kind": "short",
        "can_its_me_clear": True,
        "reason_code": "ACCOUNT_LOCKDOWN",
        "locked_until": row.get("locked_until"),
        "server_now": now_iso,
        "lockdown_id": row.get("id"),
        "suggest_reset": row.get("status") == "extended",
    }


def _invalidate_user_active_otps(admin, user_id: str, now_iso: str) -> None:
    try:
        rows = (
            admin.table("otp_codes")
            .select("id,purpose,used_at")
            .eq("user_id", user_id)
            .order("created_at", desc=True)
            .limit(20)
            .execute()
        ).data or []
        for r in rows:
            if r.get("purpose") != "email_change" and r.get("used_at") is None and r.get("id"):
                admin.table("otp_codes").update({"used_at": now_iso}).eq("id", r["id"]).execute()
    except Exception:
        pass


def _bump_session_version(admin, user_id: str, known_sv: int | None = None) -> None:
    """Best-effort session_version bump so existing Dashboard JWT cookies revoke immediately on lockdown."""
    try:
        current_sv = known_sv
        if current_sv is None:
            res = admin.table("profiles").select("session_version").eq("id", user_id).limit(1).execute()
            row = (res.data or [None])[0]
            if not row:
                return
            current_sv = int(row.get("session_version") or 1)
        admin.table("profiles").update({"session_version": int(current_sv) + 1}).eq("id", user_id).execute()
    except Exception:
        pass


def start_lockdown(
    admin,
    user_profile: dict,
    gateway: str,
    ip: str,
    device_class: str,
    user_agent: str = "",
    skip_existing_check: bool = False,
) -> dict[str, Any]:
    """
    Creates at most ONE active lockdown for user, mints single-use SHA-256 tokens for
    'its_me' and 'not_me', logs LOCKDOWN_STARTED, and queues non-blocking Gmail security alert.
    """
    user_id = user_profile["id"]
    if not skip_existing_check:
        existing = get_active_lockdown_for_user(admin, user_id)
        if existing:
            return serialize_lockdown_payload(existing)

    now = datetime.now(timezone.utc)
    now_iso = now.isoformat()
    locked_until_iso = (now + timedelta(seconds=Config.LOCKDOWN_SECONDS)).isoformat()
    token_exp_iso = (now + timedelta(seconds=Config.LOCKDOWN_EMAIL_TOKEN_TTL)).isoformat()
    gw = "otp_zen" if gateway == "otp_zen" else "keystroke"

    ins = (
        admin.table("lockdowns")
        .insert(
            {
                "user_id": user_id,
                "gateway": gw,
                "started_at": now_iso,
                "locked_until": locked_until_iso,
                "status": "active",
                "decided_by": None,
                "ip": (ip or "unknown")[:64],
                "device_class": (device_class or "desktop")[:24],
            }
        )
        .execute()
    )
    row = (ins.data or [None])[0]
    if not row:
        raise RuntimeError("Failed to persist lockdown row.")

    lockdown_id = row["id"]
    # Generate random single-use tokens; store only SHA-256 digests in lockdown_tokens
    its_me_raw = secrets.token_urlsafe(32)
    not_me_raw = secrets.token_urlsafe(32)

    def _worker_admin(base_admin):
        return get_admin_client() if type(base_admin).__module__.startswith("supabase") else base_admin

    def _insert_tok(action_name: str, raw_tok: str) -> None:
        _worker_admin(admin).table("lockdown_tokens").insert(
            {
                "lockdown_id": lockdown_id,
                "action": action_name,
                "token_hash": hash_token(raw_tok),
                "expires_at": token_exp_iso,
                "used_at": None,
            }
        ).execute()

    # Run token inserts, audit log, and session revocation concurrently using thread-local clients
    f_its = _LOCKDOWN_POOL.submit(_insert_tok, "its_me", its_me_raw)
    f_not = _LOCKDOWN_POOL.submit(_insert_tok, "not_me", not_me_raw)
    f_log = _LOCKDOWN_POOL.submit(
        _record_lockdown_attempt,
        _worker_admin(admin),
        user_id,
        ip,
        format_attempt_reason("LOCKDOWN_STARTED", device_class),
    )
    known_sv = int(user_profile["session_version"]) if "session_version" in user_profile else None
    _bump_session_version(admin, user_id, known_sv=known_sv)
    f_its.result()
    f_not.result()
    f_log.result()

    its_me_url = f"{Config.FRONTEND_URL}/lockdown/decide?t={its_me_raw}"
    not_me_url = f"{Config.FRONTEND_URL}/lockdown/decide?t={not_me_raw}"

    # Fire background email alert to BOTH primary & verified backup inboxes cleanly
    send_lockdown_email(
        user_profile,
        {
            "gateway": gw,
            "ip": ip,
            "device_class": device_class,
            "user_agent": user_agent,
            "its_me_url": its_me_url,
            "not_me_url": not_me_url,
            "backup_email": get_active_backup_email(admin, user_id),
        },
    )
    del its_me_raw
    del not_me_raw

    return serialize_lockdown_payload(row)


def lookup_decision_token(admin, raw_token: str) -> dict[str, Any]:
    """
    Read-only inspection for GET /api/lockdown/decide so email link prefetchers never trigger state mutations.
    Returns generic info if token is missing/unknown/expired/used.
    """
    clean = (raw_token or "").strip()
    if len(clean) < 16 or len(clean) > 256:
        return {"valid": False, "status": "invalid", "message": "This security verification link is invalid or expired."}

    target_hash = hash_token(clean)
    try:
        res = (
            admin.table("lockdown_tokens")
            .select("id,lockdown_id,action,token_hash,expires_at,used_at")
            .eq("token_hash", target_hash)
            .limit(1)
            .execute()
        )
        tok_row = (res.data or [None])[0]
    except Exception:
        tok_row = None

    if not tok_row or not hmac.compare_digest(str(tok_row.get("token_hash") or ""), target_hash):
        return {"valid": False, "status": "invalid", "message": "This security verification link is invalid or has already been used."}

    if tok_row.get("used_at") is not None:
        return {"valid": False, "status": "used", "message": "This verification link has already been used."}

    now = datetime.now(timezone.utc)
    exp_dt = parse_iso_utc(tok_row.get("expires_at"))
    if exp_dt is None or now > exp_dt:
        return {"valid": False, "status": "expired", "message": "This verification link has expired."}

    lockdown = get_lockdown_by_id(admin, tok_row.get("lockdown_id"))
    if not lockdown:
        return {"valid": False, "status": "invalid", "message": "Security lockdown record is no longer active."}

    if lockdown.get("status") != "active" or lockdown.get("decided_by"):
        prior = lockdown.get("decided_by")
        if prior == "its_me":
            msg = "This lockdown was already unlocked earlier by IT'S ME (first decision wins). Trigger a new lockdown to test NO, NOT ME."
        elif prior == "not_me":
            msg = "This lockdown was already extended to 5 minutes earlier by NO, NOT ME."
        else:
            msg = "A security decision was already recorded for this lockdown."
        return {
            "valid": False,
            "status": lockdown.get("status"),
            "decidedBy": prior,
            "active": lockdown.get("status") in ("active", "extended"),
            "extended": lockdown.get("status") == "extended",
            "message": msg,
        }

    return {
        "valid": True,
        "action": tok_row.get("action"),
        "status": lockdown.get("status"),
        "gateway": lockdown.get("gateway"),
        "lockedUntil": lockdown.get("locked_until"),
        "message": (
            "Confirm you made these login attempts to unlock your account immediately."
            if tok_row.get("action") == "its_me"
            else "Confirm this was NOT you to extend the security lock to 5 minutes and reset your password."
        ),
    }


def apply_decision_token(admin, raw_token: str, ip: str = "unknown") -> tuple[bool, dict[str, Any]]:
    """
    Executes 'its_me' or 'not_me' via POST /api/lockdown/decide with strict first-decision-wins:
    - Marks both tokens for this lockdown used once decided so an opposing token can never override later.
    - 'its_me': status='cleared_by_user', resets keystroke failure counter via audit log, invalidates active OTPs.
    - 'not_me': only when active & undecided -> extends locked_until = now + LOCKDOWN_EXTENDED_SECONDS (once only).
    """
    clean = (raw_token or "").strip()
    if len(clean) < 16 or len(clean) > 256:
        return False, {"code": "INVALID_TOKEN", "message": "This security verification link is invalid or expired."}

    target_hash = hash_token(clean)
    try:
        res = (
            admin.table("lockdown_tokens")
            .select("id,lockdown_id,action,token_hash,expires_at,used_at")
            .eq("token_hash", target_hash)
            .limit(1)
            .execute()
        )
        tok_row = (res.data or [None])[0]
    except Exception:
        tok_row = None

    if not tok_row or not hmac.compare_digest(str(tok_row.get("token_hash") or ""), target_hash):
        return False, {"code": "INVALID_TOKEN", "message": "This security verification link is invalid or has already been used."}

    now = datetime.now(timezone.utc)
    now_iso = now.isoformat()
    exp_dt = parse_iso_utc(tok_row.get("expires_at"))

    lockdown = get_lockdown_by_id(admin, tok_row.get("lockdown_id"))
    if not lockdown:
        return False, {"code": "INVALID_TOKEN", "message": "This security verification link is no longer active."}

    # If token already used or lockdown already decided/expired -> non-mutating idempotent/first-wins response
    if tok_row.get("used_at") is not None or lockdown.get("status") != "active" or lockdown.get("decided_by"):
        prior = lockdown.get("decided_by")
        cur_status = lockdown.get("status")
        is_active = cur_status in ("active", "extended")
        if prior == "its_me":
            msg = "Already unlocked earlier by IT'S ME (first decision wins). Trigger a new lockdown to test NO, NOT ME."
        elif prior == "not_me":
            msg = "Already extended earlier by NO, NOT ME (locked for 5 minutes)."
        else:
            msg = "Decision already recorded for this lockdown. No additional changes were made."
        return True, {
            "alreadyDecided": True,
            "active": is_active,
            "extended": cur_status == "extended",
            "status": cur_status,
            "decidedBy": prior,
            "action": tok_row.get("action"),
            "gateway": lockdown.get("gateway"),
            "lockdown_id": lockdown.get("id"),
            "locked_until": lockdown.get("locked_until"),
            "server_now": now_iso,
            "lockedUntil": lockdown.get("locked_until"),
            "suggestResetPassword": cur_status == "extended" or prior == "not_me",
            "resetPasswordUrl": f"{Config.FRONTEND_URL}/auth/login?forgot=1",
            "message": msg,
        }

    if exp_dt is None or now > exp_dt:
        return False, {"code": "TOKEN_EXPIRED", "message": "This verification link has expired."}

    action = tok_row.get("action")
    lockdown_id = lockdown["id"]
    user_id = lockdown["user_id"]
    device_class = str(lockdown.get("device_class") or "desktop")

    # Mark ALL tokens for this lockdown consumed atomically (first decision wins)
    try:
        all_toks = (
            admin.table("lockdown_tokens")
            .select("id")
            .eq("lockdown_id", lockdown_id)
            .execute()
        ).data or []
        for t_item in all_toks:
            if t_item.get("id"):
                admin.table("lockdown_tokens").update({"used_at": now_iso}).eq("id", t_item["id"]).execute()
    except Exception:
        admin.table("lockdown_tokens").update({"used_at": now_iso}).eq("id", tok_row["id"]).execute()

    if action == "its_me":
        admin.table("lockdowns").update(
            {
                "status": "cleared_by_user",
                "decided_by": "its_me",
                "locked_until": now_iso,
            }
        ).eq("id", lockdown_id).execute()
        _invalidate_user_active_otps(admin, user_id, now_iso)
        # Keep existing/stale Dashboard JWT sessions locked out so user MUST pass valid login credentials
        _bump_session_version(admin, user_id)
        _record_lockdown_attempt(
            admin,
            user_id,
            ip,
            format_attempt_reason("LOCKDOWN_CLEARED_BY_USER", device_class),
        )
        # Strict Precedence Rule (C.4): IT'S ME clears ONLY the short lockdown; NEVER clears a 3-hour Critical Risk Lockdown
        from services.risk_engine import get_active_risk_lockdown

        risk_lock = get_active_risk_lockdown(admin, user_id)
        if risk_lock:
            return True, {
                "alreadyDecided": False,
                "active": True,
                "extended": False,
                "riskLockdownActive": True,
                "kind": "risk_critical",
                "canItsMeClear": False,
                "status": "active",
                "decidedBy": "its_me",
                "action": "its_me",
                "gateway": "risk_engine",
                "lockdown_id": risk_lock["id"],
                "locked_until": risk_lock["locked_until"],
                "server_now": risk_lock["server_now"],
                "lockedUntil": risk_lock["locked_until"],
                "suggestResetPassword": True,
                "resetPasswordUrl": f"{Config.FRONTEND_URL}/auth/login?forgot=1",
                "message": (
                    "Short login attempt lock cleared, however a 3-hour Critical Risk Lockdown "
                    "is still active. IT'S ME verification cannot clear a critical risk lockdown."
                ),
            }
        return True, {
            "alreadyDecided": False,
            "active": False,
            "extended": False,
            "status": "cleared_by_user",
            "decidedBy": "its_me",
            "action": "its_me",
            "lockedUntil": now_iso,
            "suggestResetPassword": False,
            "message": "Lock cleared. Sign in cleanly on the Login page (Dashboard remains locked until verified).",
        }

    # action == "not_me": extend ONLY once from current server time (+ 5 minutes) and revoke open sessions
    extended_until_iso = (now + timedelta(seconds=Config.LOCKDOWN_EXTENDED_SECONDS)).isoformat()
    admin.table("lockdowns").update(
        {
            "status": "extended",
            "decided_by": "not_me",
            "locked_until": extended_until_iso,
        }
    ).eq("id", lockdown_id).execute()
    _invalidate_user_active_otps(admin, user_id, now_iso)
    _bump_session_version(admin, user_id)
    _record_lockdown_attempt(
        admin,
        user_id,
        ip,
        format_attempt_reason("LOCKDOWN_EXTENDED", device_class),
    )
    return True, {
        "alreadyDecided": False,
        "active": True,
        "extended": True,
        "status": "extended",
        "decidedBy": "not_me",
        "action": "not_me",
        "gateway": lockdown.get("gateway"),
        "lockdown_id": lockdown_id,
        "locked_until": extended_until_iso,
        "server_now": now_iso,
        "lockedUntil": extended_until_iso,
        "suggestResetPassword": True,
        "resetPasswordUrl": f"{Config.FRONTEND_URL}/auth/login?forgot=1",
        "message": "Account lockdown extended to 5 minutes. Every active session is now locked until the timer completes.",
    }
