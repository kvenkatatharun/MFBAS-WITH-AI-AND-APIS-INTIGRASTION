"""
Recovery Email (Backup Access) Service
- Email canonicalization (lowercase, Gmail/Googlemail dots & +tags stripped) and masking (kv***@gmail.com)
- Global uniqueness enforcement across all primary emails and verified/pending backup emails
- Add / Change / Remove confirmation via 5-digit HMAC-hashed OTP codes (10 min TTL, 5 wrong tries,
  3 resends per 15 min, 30s cooldown, 5 changes per day, BACKUP_ACTIVATION_DELAY_HOURS)
- Resolves identifiers across username, primary email, or verified active backup email cleanly
"""
from datetime import datetime, timedelta, timezone
import logging
import math
from typing import Any

from config import Config
from services.device import format_attempt_reason
from services.otp import generate_otp_code, hash_otp_code, is_valid_otp_format, verify_otp_hash

logger = logging.getLogger("mfbas.recovery")

RECOVERY_PURPOSE = "backup_recovery"
GMAIL_DOMAINS = frozenset({"gmail.com", "googlemail.com"})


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


def _is_sub_account(profile: dict | None) -> bool:
    return bool(profile) and (
        str(profile.get("account_type") or "main").lower() == "sub"
        or bool(profile.get("parent_id"))
    )


class RecoveryRuleError(Exception):
    """Domain validation / quota error mapped cleanly to JSON { code, message, ... }."""

    def __init__(self, status: int, code: str, message: str, extra: dict | None = None):
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message
        self.extra = extra or {}


def _pepper() -> str:
    return Config.OTP_PEPPER or Config.JWT_SECRET or Config.KEYSTROKE_ENC_KEY


def canonicalize_email(email: str | None) -> str:
    """
    Normalizes an email for uniqueness and matching:
    - Trims & lowercases
    - For gmail.com / googlemail.com: strips dots and +tags from local part, normalizes host to gmail.com
    """
    raw = str(email or "").strip().lower()
    if "@" not in raw:
        return raw
    local, domain = raw.split("@", 1)
    if domain in GMAIL_DOMAINS:
        local = local.split("+", 1)[0].replace(".", "")
        domain = "gmail.com"
    return f"{local}@{domain}"


def mask_email(email: str | None) -> str:
    """Masks an email address cleanly for UI and alerts (e.g. 'kvenkat@gmail.com' -> 'kv***@gmail.com')."""
    raw = str(email or "").strip()
    if "@" not in raw:
        return ""
    local, domain = raw.split("@", 1)
    if not local:
        return f"***@{domain}"
    prefix = local[:1] if len(local) == 1 else local[:2]
    return f"{prefix}***@{domain}"


def _audit_recovery(admin, user_id: str, ip: str, reason_base: str, device_class: str) -> None:
    try:
        admin.table("login_attempts").insert(
            {
                "user_id": user_id,
                "ip": ip or "unknown",
                "success": True,
                "reason": format_attempt_reason(reason_base, device_class),
                "created_at": datetime.now(timezone.utc).isoformat(),
            }
        ).execute()
    except Exception:
        logger.warning("recovery_audit_log_skipped")


def get_recovery_row(admin, user_id: str | None) -> dict | None:
    """Reads the account_recovery record for user_id if present."""
    if not user_id:
        return None
    try:
        res = (
            admin.table("account_recovery")
            .select(
                "id,user_id,backup_email,backup_email_norm,pending_email,pending_email_norm,"
                "status,code_hash,code_purpose,code_target_inbox,code_expires_at,code_attempts,"
                "resend_count_window,resend_window_started_at,last_code_sent_at,"
                "changes_count_day,changes_day_started_at,activation_at,verified_at,created_at,updated_at"
            )
            .eq("user_id", user_id)
            .limit(1)
            .execute()
        )
        return (res.data or [None])[0]
    except Exception:
        return None


def _is_backup_activated(row: dict | None, now: datetime | None = None) -> bool:
    if not row or not row.get("backup_email"):
        return False
    # If backup_email is set and verified (even while a subsequent change/remove code is pending), keep it usable after delay
    if row.get("status") == "none" or not row.get("verified_at"):
        return False
    cur = now or datetime.now(timezone.utc)
    act_dt = parse_iso_utc(row.get("activation_at"))
    if act_dt is not None and cur < act_dt:
        return False
    return True


def get_active_backup_email(admin, user_id: str | None) -> str | None:
    """Returns the verified & activated backup email for a MAIN account, or None."""
    if not user_id:
        return None
    row = get_recovery_row(admin, user_id)
    if _is_backup_activated(row):
        return row.get("backup_email")
    return None


def is_email_taken_globally(
    admin, candidate_email: str, *, exclude_user_id: str | None = None
) -> tuple[bool, str | None]:
    """
    Enforces uniqueness across ALL primary emails and ALL verified/pending backup emails
    (case-insensitive, Gmail dots & +tags normalized).
    Returns (taken, reason_code).
    """
    norm = canonicalize_email(candidate_email)
    raw_lower = candidate_email.strip().lower()
    if not norm or "@" not in norm:
        return True, "INVALID_EMAIL"

    try:
        prof_rows = admin.table("profiles").select("id,email").execute().data or []
    except Exception:
        prof_rows = []

    for p in prof_rows:
        p_email = str(p.get("email") or "").strip().lower()
        if not p_email:
            continue
        if p_email == raw_lower or canonicalize_email(p_email) == norm:
            if exclude_user_id and p.get("id") == exclude_user_id:
                return True, "SAME_AS_PRIMARY"
            return True, "EMAIL_EXISTS"

    try:
        rec_rows = (
            admin.table("account_recovery")
            .select("user_id,backup_email_norm,pending_email_norm,status")
            .execute()
            .data
            or []
        )
    except Exception:
        rec_rows = []

    for r in rec_rows:
        uid = r.get("user_id")
        if exclude_user_id and uid == exclude_user_id:
            continue
        if r.get("backup_email_norm") and r["backup_email_norm"] == norm:
            return True, "EMAIL_EXISTS"
        if r.get("status") == "pending" and r.get("pending_email_norm") == norm:
            return True, "EMAIL_EXISTS"

    return False, None


def resolve_profile_by_identifier(admin, identifier: str) -> tuple[dict | None, str | None, bool]:
    """
    Resolves username, primary email (exact or Gmail canonical), or verified active backup email
    to (profile, active_backup_email, logged_in_via_backup).
    Sub accounts never match a backup email.
    """
    ident = str(identifier or "").strip()
    if not ident:
        return None, None, False

    select_cols = (
        "id,username,display_name,bio,email,role,tier,tier_locked,enrollment_status,"
        "avatar_path,avatar_updated_at,account_type,parent_id,session_version,last_login_at,created_at"
    )

    if "@" not in ident:
        prof = (
            admin.table("profiles").select(select_cols).eq("username", ident).limit(1).execute().data or [None]
        )[0]
        if not prof:
            return None, None, False
        backup = None if _is_sub_account(prof) else get_active_backup_email(admin, prof["id"])
        return prof, backup, False

    raw_lower = ident.lower()
    norm = canonicalize_email(ident)

    # 1. Exact lowercase primary email lookup
    prof = (
        admin.table("profiles").select(select_cols).eq("email", raw_lower).limit(1).execute().data or [None]
    )[0]

    # 2. Canonical Gmail variant fallback against primary profiles
    if not prof and norm.endswith("@gmail.com"):
        try:
            all_profs = admin.table("profiles").select(select_cols).execute().data or []
            for candidate in all_profs:
                if canonicalize_email(candidate.get("email")) == norm:
                    prof = candidate
                    break
        except Exception:
            prof = None

    if prof:
        backup = None if _is_sub_account(prof) else get_active_backup_email(admin, prof["id"])
        return prof, backup, False

    # 3. Verified active backup email lookup
    try:
        rec = (
            admin.table("account_recovery")
            .select("user_id,backup_email,backup_email_norm,status,activation_at,verified_at")
            .eq("backup_email_norm", norm)
            .limit(1)
            .execute()
            .data
            or [None]
        )[0]
    except Exception:
        rec = None

    if rec and _is_backup_activated(rec):
        owner = (
            admin.table("profiles")
            .select(select_cols)
            .eq("id", rec["user_id"])
            .limit(1)
            .execute()
            .data
            or [None]
        )[0]
        if owner and not _is_sub_account(owner):
            return owner, rec.get("backup_email"), True

    return None, None, False


def _refresh_day_and_resend_counters(row: dict | None, now: datetime) -> tuple[int, str, int, str]:
    day_count = int((row or {}).get("changes_count_day") or 0)
    day_start_raw = (row or {}).get("changes_day_started_at")
    day_start_dt = parse_iso_utc(day_start_raw)
    if day_start_dt is None or (now - day_start_dt) >= timedelta(days=1):
        day_count = 0
        day_start_iso = now.isoformat()
    else:
        day_start_iso = day_start_raw or now.isoformat()

    resend_count = int((row or {}).get("resend_count_window") or 0)
    resend_start_raw = (row or {}).get("resend_window_started_at")
    resend_start_dt = parse_iso_utc(resend_start_raw)
    if resend_start_dt is None or (now - resend_start_dt) >= timedelta(minutes=15):
        resend_count = 0
        resend_start_iso = now.isoformat()
    else:
        resend_start_iso = resend_start_raw or now.isoformat()

    return day_count, day_start_iso, resend_count, resend_start_iso


def serialize_recovery_state(row: dict | None, now: datetime | None = None) -> dict[str, Any]:
    """Serializes non-sensitive Backup Access UI state (emails ALWAYS masked, zero hashes)."""
    cur = now or datetime.now(timezone.utc)
    if not row:
        return {
            "status": "none",
            "hasBackup": False,
            "isActive": False,
            "activationPending": False,
            "maskedBackupEmail": None,
            "maskedPendingEmail": None,
            "pendingPurpose": None,
            "codeTargetInbox": None,
            "codeExpiresAt": None,
            "codeTtlSeconds": Config.BACKUP_CODE_TTL_SECONDS,
            "resendCooldownSeconds": 0,
            "changesUsedToday": 0,
            "maxChangesPerDay": Config.BACKUP_MAX_CHANGES_PER_DAY,
            "activationAt": None,
            "verifiedAt": None,
        }

    status = row.get("status") or "none"
    backup_email = row.get("backup_email")
    pending_email = row.get("pending_email")
    act_dt = parse_iso_utc(row.get("activation_at"))
    is_active_now = _is_backup_activated(row, cur)
    activation_pending = bool(backup_email and row.get("verified_at") and act_dt and cur < act_dt)

    # Clear expired code cooldown info smoothly without throwing
    cooldown_left = 0
    last_sent_dt = parse_iso_utc(row.get("last_code_sent_at"))
    if status == "pending" and last_sent_dt is not None:
        elapsed = (cur - last_sent_dt).total_seconds()
        if elapsed < Config.BACKUP_RESEND_COOLDOWN_SECONDS:
            cooldown_left = max(1, int(math.ceil(Config.BACKUP_RESEND_COOLDOWN_SECONDS - elapsed)))

    day_count, _, _, _ = _refresh_day_and_resend_counters(row, cur)

    return {
        "status": status,
        "hasBackup": bool(backup_email),
        "isActive": is_active_now,
        "activationPending": activation_pending,
        "maskedBackupEmail": mask_email(backup_email) if backup_email else None,
        "maskedPendingEmail": mask_email(pending_email) if (status == "pending" and pending_email) else None,
        "pendingPurpose": row.get("code_purpose") if status == "pending" else None,
        "codeTargetInbox": row.get("code_target_inbox") if status == "pending" else None,
        "codeExpiresAt": row.get("code_expires_at") if status == "pending" else None,
        "codeTtlSeconds": Config.BACKUP_CODE_TTL_SECONDS,
        "resendCooldownSeconds": cooldown_left,
        "changesUsedToday": day_count,
        "maxChangesPerDay": Config.BACKUP_MAX_CHANGES_PER_DAY,
        "activationAt": row.get("activation_at"),
        "verifiedAt": row.get("verified_at"),
    }


def _upsert_recovery(admin, user_id: str, existing: dict | None, fields: dict) -> dict:
    payload = {"user_id": user_id, **fields}
    if existing and existing.get("id"):
        res = admin.table("account_recovery").update(fields).eq("user_id", user_id).execute()
    else:
        res = admin.table("account_recovery").insert(payload).execute()
    row = (res.data or [None])[0]
    if row:
        return row
    return {**(existing or {}), **payload}


def begin_backup_add_or_change(
    admin,
    user: dict,
    new_backup_email: str,
    *,
    ip: str = "unknown",
    device_class: str = "desktop",
) -> tuple[dict, str, str]:
    """
    Validates backup candidate, enforces 5/day limit + cooldown + global uniqueness,
    stores hashed 5-digit verification code (10-min TTL), and returns (row, plain_code, purpose).
    """
    if _is_sub_account(user):
        raise RecoveryRuleError(
            403,
            "BACKUP_NOT_FOR_SUB_ACCOUNT",
            "Backup recovery email is only available on main accounts.",
        )

    clean_email = new_backup_email.strip().lower()
    cand_norm = canonicalize_email(clean_email)
    primary_norm = canonicalize_email(user.get("email"))
    if cand_norm == primary_norm:
        raise RecoveryRuleError(
            422,
            "SAME_AS_PRIMARY",
            "Backup email must be different from your primary email address.",
        )

    taken, reason_code = is_email_taken_globally(admin, clean_email, exclude_user_id=user["id"])
    if taken:
        raise RecoveryRuleError(
            409 if reason_code == "EMAIL_EXISTS" else 422,
            reason_code or "EMAIL_EXISTS",
            "That email address is already linked to an account.",
        )

    existing = get_recovery_row(admin, user["id"])
    now = datetime.now(timezone.utc)
    now_iso = now.isoformat()
    day_count, day_start_iso, resend_count, resend_start_iso = _refresh_day_and_resend_counters(existing, now)

    if day_count >= Config.BACKUP_MAX_CHANGES_PER_DAY:
        raise RecoveryRuleError(
            429,
            "BACKUP_DAILY_LIMIT",
            f"Maximum {Config.BACKUP_MAX_CHANGES_PER_DAY} backup email changes per day reached. Try tomorrow.",
        )

    # Check active 30s cooldown if already pending
    if existing and existing.get("status") == "pending":
        last_dt = parse_iso_utc(existing.get("last_code_sent_at"))
        if last_dt is not None:
            elapsed = (now - last_dt).total_seconds()
            if elapsed < Config.BACKUP_RESEND_COOLDOWN_SECONDS:
                wait_sec = max(1, int(math.ceil(Config.BACKUP_RESEND_COOLDOWN_SECONDS - elapsed)))
                raise RecoveryRuleError(
                    429,
                    "BACKUP_RATE_LIMITED",
                    f"Please wait {wait_sec}s before requesting another code.",
                    {"retryAfterSeconds": wait_sec},
                )

    has_existing_backup = bool(existing and existing.get("backup_email"))
    if has_existing_backup and canonicalize_email(existing.get("backup_email")) == cand_norm:
        raise RecoveryRuleError(
            422,
            "SAME_BACKUP_EMAIL",
            "That is already your verified backup email address.",
        )

    purpose = "change" if has_existing_backup else "add"
    code = generate_otp_code(Config.BACKUP_CODE_LENGTH)
    code_hash = hash_otp_code(code, f"{user['id']}:{purpose}:{cand_norm}", _pepper(), purpose=RECOVERY_PURPOSE)
    expires_iso = (now + timedelta(seconds=Config.BACKUP_CODE_TTL_SECONDS)).isoformat()

    fields = {
        "pending_email": clean_email,
        "pending_email_norm": cand_norm,
        "status": "pending",
        "code_hash": code_hash,
        "code_purpose": purpose,
        "code_target_inbox": "backup",
        "code_expires_at": expires_iso,
        "code_attempts": 0,
        "resend_count_window": 0 if not existing or existing.get("status") != "pending" else resend_count,
        "resend_window_started_at": resend_start_iso,
        "last_code_sent_at": now_iso,
        "changes_count_day": day_count,
        "changes_day_started_at": day_start_iso,
        "updated_at": now_iso,
    }
    updated = _upsert_recovery(admin, user["id"], existing, fields)
    if purpose == "add":
        _audit_recovery(admin, user["id"], ip, "BACKUP_ADDED", device_class)
    return updated, code, purpose


def begin_backup_remove(
    admin,
    user: dict,
    *,
    use_backup_inbox: bool = False,
    ip: str = "unknown",
    device_class: str = "desktop",
) -> tuple[dict, str, str]:
    """
    Initiates backup email removal: sends a 5-digit confirmation code to the PRIMARY email
    (or the active backup email if primary inbox is unavailable).
    """
    if _is_sub_account(user):
        raise RecoveryRuleError(
            403,
            "BACKUP_NOT_FOR_SUB_ACCOUNT",
            "Backup recovery email is only available on main accounts.",
        )

    existing = get_recovery_row(admin, user["id"])
    if not existing or not existing.get("backup_email"):
        raise RecoveryRuleError(404, "NO_BACKUP_EMAIL", "No active backup recovery email is configured.")

    now = datetime.now(timezone.utc)
    now_iso = now.isoformat()
    day_count, day_start_iso, resend_count, resend_start_iso = _refresh_day_and_resend_counters(existing, now)

    if day_count >= Config.BACKUP_MAX_CHANGES_PER_DAY:
        raise RecoveryRuleError(
            429,
            "BACKUP_DAILY_LIMIT",
            f"Maximum {Config.BACKUP_MAX_CHANGES_PER_DAY} backup email changes per day reached. Try tomorrow.",
        )

    if existing.get("status") == "pending":
        last_dt = parse_iso_utc(existing.get("last_code_sent_at"))
        if last_dt is not None:
            elapsed = (now - last_dt).total_seconds()
            if elapsed < Config.BACKUP_RESEND_COOLDOWN_SECONDS:
                wait_sec = max(1, int(math.ceil(Config.BACKUP_RESEND_COOLDOWN_SECONDS - elapsed)))
                raise RecoveryRuleError(
                    429,
                    "BACKUP_RATE_LIMITED",
                    f"Please wait {wait_sec}s before requesting another code.",
                    {"retryAfterSeconds": wait_sec},
                )

    target_inbox = "backup" if use_backup_inbox else "primary"
    recipient = existing["backup_email"] if use_backup_inbox else user["email"]
    target_norm = canonicalize_email(recipient)

    code = generate_otp_code(Config.BACKUP_CODE_LENGTH)
    code_hash = hash_otp_code(code, f"{user['id']}:remove:{target_norm}", _pepper(), purpose=RECOVERY_PURPOSE)
    expires_iso = (now + timedelta(seconds=Config.BACKUP_CODE_TTL_SECONDS)).isoformat()

    fields = {
        "pending_email": existing["backup_email"],
        "pending_email_norm": canonicalize_email(existing["backup_email"]),
        "status": "pending",
        "code_hash": code_hash,
        "code_purpose": "remove",
        "code_target_inbox": target_inbox,
        "code_expires_at": expires_iso,
        "code_attempts": 0,
        "resend_count_window": resend_count if existing.get("status") == "pending" else 0,
        "resend_window_started_at": resend_start_iso,
        "last_code_sent_at": now_iso,
        "changes_count_day": day_count,
        "changes_day_started_at": day_start_iso,
        "updated_at": now_iso,
    }
    updated = _upsert_recovery(admin, user["id"], existing, fields)
    return updated, code, recipient


def resend_backup_code(admin, user: dict) -> tuple[dict, str, str, str]:
    """Resends pending backup verification/remove code respecting 30s cooldown & 3 resends / 15 min."""
    if _is_sub_account(user):
        raise RecoveryRuleError(
            403,
            "BACKUP_NOT_FOR_SUB_ACCOUNT",
            "Backup recovery email is only available on main accounts.",
        )

    existing = get_recovery_row(admin, user["id"])
    if not existing or existing.get("status") != "pending" or not existing.get("code_purpose"):
        raise RecoveryRuleError(400, "NO_PENDING_RECOVERY", "No pending backup verification to resend.")

    now = datetime.now(timezone.utc)
    now_iso = now.isoformat()
    day_count, day_start_iso, resend_count, resend_start_iso = _refresh_day_and_resend_counters(existing, now)

    last_dt = parse_iso_utc(existing.get("last_code_sent_at"))
    if last_dt is not None:
        elapsed = (now - last_dt).total_seconds()
        if elapsed < Config.BACKUP_RESEND_COOLDOWN_SECONDS:
            wait_sec = max(1, int(math.ceil(Config.BACKUP_RESEND_COOLDOWN_SECONDS - elapsed)))
            raise RecoveryRuleError(
                429,
                "BACKUP_RATE_LIMITED",
                f"Please wait {wait_sec}s before resending the code.",
                {"retryAfterSeconds": wait_sec},
            )

    if resend_count >= Config.BACKUP_MAX_RESENDS_PER_15M:
        raise RecoveryRuleError(
            429,
            "BACKUP_RATE_LIMITED",
            f"Maximum {Config.BACKUP_MAX_RESENDS_PER_15M} resends per 15 minutes reached. Wait before retrying.",
        )

    purpose = existing["code_purpose"]
    target_inbox = existing.get("code_target_inbox") or ("primary" if purpose == "remove" else "backup")
    if purpose == "remove":
        recipient = existing["backup_email"] if target_inbox == "backup" else user["email"]
    else:
        recipient = existing.get("pending_email") or ""

    if not recipient:
        raise RecoveryRuleError(400, "NO_PENDING_RECOVERY", "Pending target email is missing.")

    target_norm = canonicalize_email(recipient)
    code = generate_otp_code(Config.BACKUP_CODE_LENGTH)
    code_hash = hash_otp_code(code, f"{user['id']}:{purpose}:{target_norm}", _pepper(), purpose=RECOVERY_PURPOSE)
    expires_iso = (now + timedelta(seconds=Config.BACKUP_CODE_TTL_SECONDS)).isoformat()

    fields = {
        "code_hash": code_hash,
        "code_expires_at": expires_iso,
        "code_attempts": 0,
        "resend_count_window": resend_count + 1,
        "resend_window_started_at": resend_start_iso,
        "last_code_sent_at": now_iso,
        "changes_count_day": day_count,
        "changes_day_started_at": day_start_iso,
        "updated_at": now_iso,
    }
    updated = _upsert_recovery(admin, user["id"], existing, fields)
    return updated, code, recipient, purpose


def cancel_pending_recovery(admin, user: dict) -> dict:
    """Cancels a pending add/change/remove verification cleanly without deleting prior active backup."""
    if _is_sub_account(user):
        raise RecoveryRuleError(
            403,
            "BACKUP_NOT_FOR_SUB_ACCOUNT",
            "Backup recovery email is only available on main accounts.",
        )

    existing = get_recovery_row(admin, user["id"])
    if not existing:
        return serialize_recovery_state(None)

    has_active = bool(existing.get("backup_email"))
    now_iso = datetime.now(timezone.utc).isoformat()
    fields = {
        "status": "active" if has_active else "none",
        "pending_email": None,
        "pending_email_norm": None,
        "code_hash": None,
        "code_purpose": None,
        "code_target_inbox": None,
        "code_expires_at": None,
        "code_attempts": 0,
        "updated_at": now_iso,
    }
    updated = _upsert_recovery(admin, user["id"], existing, fields)
    return serialize_recovery_state(updated)


def verify_backup_code(
    admin,
    user: dict,
    submitted_code: str,
    *,
    expected_purpose: str | None = None,
    ip: str = "unknown",
    device_class: str = "desktop",
) -> dict[str, Any]:
    """
    Verifies a 5-digit recovery code (add/change/remove), updates account_recovery atomically,
    records BACKUP_VERIFIED / BACKUP_CHANGED / BACKUP_REMOVED, and returns metadata for alerts.
    """
    if _is_sub_account(user):
        raise RecoveryRuleError(
            403,
            "BACKUP_NOT_FOR_SUB_ACCOUNT",
            "Backup recovery email is only available on main accounts.",
        )

    existing = get_recovery_row(admin, user["id"])
    if not existing or existing.get("status") != "pending" or not existing.get("code_hash"):
        raise RecoveryRuleError(
            422,
            "BACKUP_NO_PENDING",
            "No pending verification code. Start again.",
        )

    purpose = existing.get("code_purpose") or "add"
    if expected_purpose and purpose != expected_purpose:
        raise RecoveryRuleError(
            422,
            "BACKUP_NO_PENDING",
            "No active verification code for this action.",
        )

    clean_code = str(submitted_code or "").strip()
    if not is_valid_otp_format(clean_code, Config.BACKUP_CODE_LENGTH):
        raise RecoveryRuleError(
            422,
            "BACKUP_CODE_INVALID",
            f"Enter the {Config.BACKUP_CODE_LENGTH}-digit verification code.",
        )

    now = datetime.now(timezone.utc)
    now_iso = now.isoformat()

    exp_dt = parse_iso_utc(existing.get("code_expires_at"))
    if exp_dt is None or now > exp_dt:
        has_active = bool(existing.get("backup_email"))
        _upsert_recovery(
            admin,
            user["id"],
            existing,
            {
                "status": "active" if has_active else "none",
                "code_hash": None,
                "code_expires_at": None,
                "updated_at": now_iso,
            },
        )
        raise RecoveryRuleError(
            410,
            "BACKUP_CODE_EXPIRED",
            "Verification code expired. Request a new code.",
        )

    attempts = int(existing.get("code_attempts") or 0)
    if attempts >= Config.BACKUP_MAX_ATTEMPTS:
        raise RecoveryRuleError(
            423,
            "BACKUP_CODE_LOCKED",
            "Too many wrong verification codes. Request a new code.",
        )

    if purpose == "remove":
        target_inbox = existing.get("code_target_inbox") or "primary"
        recipient = existing["backup_email"] if target_inbox == "backup" else user["email"]
        target_norm = canonicalize_email(recipient)
    else:
        target_norm = existing.get("pending_email_norm") or canonicalize_email(existing.get("pending_email"))

    if not verify_otp_hash(
        clean_code,
        existing.get("code_hash") or "",
        f"{user['id']}:{purpose}:{target_norm}",
        _pepper(),
        purpose=RECOVERY_PURPOSE,
    ):
        next_attempts = attempts + 1
        remaining = max(0, Config.BACKUP_MAX_ATTEMPTS - next_attempts)
        has_active = bool(existing.get("backup_email"))
        patch = {"code_attempts": next_attempts, "updated_at": now_iso}
        if next_attempts >= Config.BACKUP_MAX_ATTEMPTS:
            patch.update(
                {
                    "status": "active" if has_active else "none",
                    "code_hash": None,
                    "code_purpose": None,
                    "code_expires_at": None,
                    "pending_email": None,
                    "pending_email_norm": None,
                }
            )
        _upsert_recovery(admin, user["id"], existing, patch)
        msg = (
            f"Incorrect code. {remaining} tries left."
            if remaining > 0
            else "Too many wrong tries. Verification cancelled—request a fresh code."
        )
        raise RecoveryRuleError(
            422 if remaining > 0 else 423,
            "BACKUP_CODE_INVALID" if remaining > 0 else "BACKUP_CODE_LOCKED",
            msg,
            {"remainingAttempts": remaining},
        )

    day_count, day_start_iso, _, _ = _refresh_day_and_resend_counters(existing, now)

    if purpose == "remove":
        old_backup = existing.get("backup_email")
        fields = {
            "backup_email": None,
            "backup_email_norm": None,
            "pending_email": None,
            "pending_email_norm": None,
            "status": "none",
            "code_hash": None,
            "code_purpose": None,
            "code_target_inbox": None,
            "code_expires_at": None,
            "code_attempts": 0,
            "changes_count_day": day_count + 1,
            "changes_day_started_at": day_start_iso,
            "activation_at": None,
            "verified_at": None,
            "updated_at": now_iso,
        }
        updated = _upsert_recovery(admin, user["id"], existing, fields)
        _audit_recovery(admin, user["id"], ip, "BACKUP_REMOVED", device_class)
        return {
            "event": "removed",
            "oldBackupEmail": old_backup,
            "newBackupEmail": None,
            "recovery": serialize_recovery_state(updated, now),
        }

    # Add or Change verified -> re-check uniqueness just before commit
    new_email = str(existing.get("pending_email") or "").strip().lower()
    new_norm = canonicalize_email(new_email)
    taken, reason_code = is_email_taken_globally(admin, new_email, exclude_user_id=user["id"])
    if taken:
        raise RecoveryRuleError(
            409,
            reason_code or "EMAIL_EXISTS",
            "That email is no longer available. Choose another backup email.",
        )

    old_backup = existing.get("backup_email")
    activation_iso = (now + timedelta(hours=max(0, int(Config.BACKUP_ACTIVATION_DELAY_HOURS)))).isoformat()
    fields = {
        "backup_email": new_email,
        "backup_email_norm": new_norm,
        "pending_email": None,
        "pending_email_norm": None,
        "status": "active",
        "code_hash": None,
        "code_purpose": None,
        "code_target_inbox": None,
        "code_expires_at": None,
        "code_attempts": 0,
        "changes_count_day": day_count + 1,
        "changes_day_started_at": day_start_iso,
        "activation_at": activation_iso,
        "verified_at": now_iso,
        "updated_at": now_iso,
    }
    updated = _upsert_recovery(admin, user["id"], existing, fields)
    audit_code = "BACKUP_CHANGED" if (purpose == "change" or old_backup) else "BACKUP_VERIFIED"
    _audit_recovery(admin, user["id"], ip, audit_code, device_class)
    if purpose == "add" and audit_code == "BACKUP_VERIFIED":
        # Initial binding already logs BACKUP_ADDED at request and BACKUP_VERIFIED here
        pass

    return {
        "event": "changed" if old_backup else "verified",
        "oldBackupEmail": old_backup,
        "newBackupEmail": new_email,
        "recovery": serialize_recovery_state(updated, now),
    }
