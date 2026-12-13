"""
Sub-Account Service & Full Ordered User Cleanup Helpers
- Shared across BOTH USER and ADMIN main accounts (identical rules, config-driven role escalation)
- Enforces MAX_SUB_ACCOUNTS via per-parent synchronization + Postgres BEFORE INSERT FOR UPDATE trigger
- Rejects nested sub accounts cleanly (403 SUB_ACCOUNT_CANNOT_ADD)
- Provides shared full cleanup (pre-delete email, private Storage avatar, DB cascades, Auth user)
"""
from datetime import datetime, timezone
import logging
import math
import re
import threading
from typing import Any

from config import Config, get_band_bounds_by_name
from services.analytics import invalidate_analytics_cache
from services.avatar import delete_avatar_object_best_effort, get_signed_avatar_url
from services.vault_storage import delete_user_vault_objects_best_effort
from services.vault_pipeline import invalidate_user_vault_cache
from services.device import format_attempt_reason
from services.lockdown import get_active_lockdown_for_user, parse_iso_utc
from services.notify import (
    send_sub_account_added_notice_email,
    send_sub_account_created_email,
    send_sub_account_deleted_notice_email,
)

logger = logging.getLogger("mfbas.accounts")

UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)

_PARENT_LOCKS_GUARD = threading.Lock()
_PARENT_LOCKS: dict[str, threading.Lock] = {}


class AccountCleanupError(Exception):
    """Raised when a specific cleanup step fails so the API stays retryable and explicit."""

    def __init__(self, step_name: str, cause: Exception):
        super().__init__(f"Cleanup failed at {step_name}")
        self.step_name = step_name
        self.cause = cause


class SubAccountRuleError(Exception):
    """Structured domain error mapped cleanly to { code, message } JSON responses."""

    def __init__(self, status: int, code: str, message: str):
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message


def _get_parent_lock(parent_id: str) -> threading.Lock:
    with _PARENT_LOCKS_GUARD:
        lock = _PARENT_LOCKS.get(parent_id)
        if lock is None:
            lock = threading.Lock()
            _PARENT_LOCKS[parent_id] = lock
        return lock


def is_sub_account(profile: dict | None) -> bool:
    return bool(profile) and (
        str(profile.get("account_type") or "main").lower() == "sub"
        or bool(profile.get("parent_id"))
    )


def get_parent_username(admin, profile: dict | None) -> str | None:
    """Resolves parent main username for sub accounts cleanly without leaking main email/metadata."""
    if not profile or not is_sub_account(profile):
        return None
    parent_id = profile.get("parent_id")
    if not parent_id:
        return None
    try:
        res = admin.table("profiles").select("username").eq("id", parent_id).limit(1).execute()
        row = (res.data or [None])[0]
        return row.get("username") if row else None
    except Exception:
        return None


def serialize_session_user(
    profile: dict,
    *,
    auth_method: str = "keystroke",
    switch_context: dict | None = None,
    parent_username: str | None = None,
    signed_in_via_backup: bool = False,
) -> dict[str, Any]:
    """Shapes consistent public user DTO across /login, /otp/verify, /me, /session, and /accounts/switch."""
    enrollment_status = profile.get("enrollment_status") or "full"
    if enrollment_status == "otp_only" or profile.get("tier") == "OTP Only":
        band_start_val, band_end_val = None, None
    else:
        band_start, band_end = get_band_bounds_by_name(profile.get("tier") or "")
        band_start_val = int(band_start)
        band_end_val = None if math.isinf(band_end) else int(band_end)

    acct_type = "sub" if is_sub_account(profile) else "main"
    active_switch = bool(switch_context) and acct_type == "sub"
    resolved_parent_username = (
        parent_username
        or (switch_context.get("parent_username") if active_switch else None)
    )
    return {
        "id": profile["id"],
        "username": profile["username"],
        "displayName": profile.get("display_name") or "",
        "bio": profile.get("bio") or "",
        "email": profile["email"],
        "role": profile["role"],
        "tier": profile.get("tier") or "OTP Only",
        "tier_locked": bool(profile.get("tier_locked", False)),
        "enrollmentStatus": enrollment_status,
        "accountType": acct_type,
        "parentId": profile.get("parent_id"),
        "parentUsername": resolved_parent_username if acct_type == "sub" else None,
        "switchedFromPrimary": active_switch,
        "subSlot": int(switch_context["slot"]) if active_switch and switch_context.get("slot") else None,
        "signedInViaBackup": bool(signed_in_via_backup) and acct_type == "main",
        "avatarPath": profile.get("avatar_path"),
        "avatarUpdatedAt": profile.get("avatar_updated_at"),
        "bandStart": band_start_val,
        "bandEnd": band_end_val,
        "last_login_at": profile.get("last_login_at"),
        "authMethod": auth_method,
    }


def resolve_child_slot(admin, parent_id: str, sub_id: str) -> tuple[dict, int] | tuple[None, int]:
    """Finds an owned child sub account and its deterministic 1-based slot (1 or 2) ordered by creation."""
    rows = (
        admin.table("profiles")
        .select(
            "id,username,display_name,bio,email,role,tier,tier_locked,enrollment_status,avatar_path,avatar_updated_at,account_type,parent_id,session_version,last_login_at,created_at"
        )
        .eq("parent_id", parent_id)
        .order("created_at", desc=False)
        .limit(Config.MAX_SUB_ACCOUNTS + 5)
        .execute()
    ).data or []
    for idx, row in enumerate(rows, start=1):
        if row.get("id") == sub_id and is_sub_account(row):
            return row, idx
    return None, 0


def switch_primary_to_sub_account(
    admin,
    main_profile: dict,
    sub_id: str,
    *,
    ip: str = "unknown",
    device_class: str = "desktop",
) -> tuple[dict, int]:
    """
    Passwordlessly switches an authenticated MAIN account (USER or ADMIN) into one of its own sub accounts
    and writes timestamped shift audit entries for both the primary and sub account.
    """
    if is_sub_account(main_profile):
        raise SubAccountRuleError(
            403,
            "SUB_ACCOUNT_CANNOT_ADD",
            "Sub accounts cannot switch into nested accounts.",
        )
    if not UUID_RE.match(sub_id or ""):
        raise SubAccountRuleError(404, "NOT_FOUND", "Sub account not found.")

    sub_row, slot = resolve_child_slot(admin, main_profile["id"], sub_id)
    if not sub_row:
        raise SubAccountRuleError(404, "NOT_FOUND", "Sub account not found.")

    if get_active_lockdown_for_user(admin, sub_row["id"]):
        raise SubAccountRuleError(
            403,
            "SUB_ACCOUNT_LOCKED",
            "This sub account is currently under Security Lockdown.",
        )

    now_iso = datetime.now(timezone.utc).isoformat()
    try:
        admin.table("profiles").update({"last_login_at": now_iso}).eq("id", sub_row["id"]).execute()
    except Exception:
        logger.warning("sub_switch_last_login_update_skipped")

    updated_sub = {**sub_row, "last_login_at": now_iso}
    for uid, base_reason in (
        (sub_row["id"], f"SHIFT_PRIMARY_TO_SUB_{slot}"),
        (main_profile["id"], f"SHIFT_TO_SUB_{slot}"),
    ):
        try:
            admin.table("login_attempts").insert(
                {
                    "user_id": uid,
                    "ip": ip,
                    "success": True,
                    "reason": format_attempt_reason(base_reason, device_class),
                    "created_at": now_iso,
                }
            ).execute()
        except Exception:
            logger.warning("sub_switch_audit_skipped")

    return updated_sub, slot


def validate_parent_for_return(admin, switch_context: dict | None) -> tuple[dict, int]:
    """Validates a primary-switch session return claim against current parent state and session version."""
    if not switch_context or not switch_context.get("parent_id"):
        raise SubAccountRuleError(
            403,
            "NOT_SWITCHED_SESSION",
            "Only a primary-switched sub session can return directly to a primary account.",
        )

    parent_id = switch_context["parent_id"]
    rows = (
        admin.table("profiles")
        .select(
            "id,username,display_name,bio,email,role,tier,tier_locked,enrollment_status,avatar_path,avatar_updated_at,account_type,parent_id,session_version,last_login_at,created_at"
        )
        .eq("id", parent_id)
        .limit(1)
        .execute()
    ).data or []
    parent = rows[0] if rows else None
    if not parent or is_sub_account(parent):
        raise SubAccountRuleError(
            401,
            "SESSION_REVOKED",
            "Primary account session is no longer active. Please sign in again.",
        )

    if int(parent.get("session_version", 1)) != int(switch_context.get("parent_session_version", -1)):
        raise SubAccountRuleError(
            401,
            "SESSION_REVOKED",
            "Primary account security state changed. Please sign in again.",
        )

    slot = int(switch_context.get("slot") or 1)
    return parent, slot


def record_return_to_primary_audit(
    admin,
    *,
    sub_id: str | None,
    parent_id: str,
    slot: int,
    ip: str = "unknown",
    device_class: str = "desktop",
) -> None:
    """Logs return-to-primary shift audit rows cleanly on both child (if still present) and primary."""
    now_iso = datetime.now(timezone.utc).isoformat()
    entries = [(parent_id, f"RETURNED_FROM_SUB_{slot}")]
    if sub_id:
        entries.insert(0, (sub_id, f"SHIFT_SUB_{slot}_TO_PRIMARY"))
    for uid, base_reason in entries:
        try:
            admin.table("login_attempts").insert(
                {
                    "user_id": uid,
                    "ip": ip,
                    "success": True,
                    "reason": format_attempt_reason(base_reason, device_class),
                    "created_at": now_iso,
                }
            ).execute()
        except Exception:
            logger.warning("sub_return_audit_skipped")


def validate_sub_role_allowed(caller_profile: dict, requested_role: str) -> None:
    """
    Centralizes role assignment check for sub accounts across both USER and ADMIN main dashboards.
    - When Config.ENFORCE_SAME_ROLE_FOR_SUB is True (default), sub accounts strictly inherit the
      primary account's role (ADMIN primary -> ADMIN subs only; USER primary -> USER subs only).
    - Security note: if ENFORCE_SAME_ROLE_FOR_SUB is disabled and ALLOW_SUB_ROLE_ESCALATION is False,
      a USER main account is still blocked from creating ADMIN sub accounts cleanly.
    """
    caller_role = str(caller_profile.get("role") or "USER").upper()
    target_role = str(requested_role or caller_role).upper()
    if target_role not in ("ADMIN", "USER"):
        raise SubAccountRuleError(422, "VALIDATION_ERROR", "Role must be ADMIN or USER.")
    if Config.ENFORCE_SAME_ROLE_FOR_SUB and target_role != caller_role:
        raise SubAccountRuleError(
            403,
            "SUB_ROLE_MISMATCH",
            f"Sub accounts must match your primary {caller_role} role.",
        )
    if not Config.ALLOW_SUB_ROLE_ESCALATION and caller_role != "ADMIN" and target_role == "ADMIN":
        raise SubAccountRuleError(
            403,
            "ROLE_ESCALATION_FORBIDDEN",
            "USER main accounts cannot create ADMIN sub accounts under current policy.",
        )


def _derive_sub_status(row: dict, locked_user_ids: set[str]) -> str:
    if row.get("id") in locked_user_ids:
        return "Locked"
    if (row.get("enrollment_status") or "otp_only") == "full":
        return "Active"
    return "Keystroke not set"


def _serialize_sub_row(
    admin,
    row: dict,
    locked_user_ids: set[str] | None = None,
    include_signed_avatar: bool = True,
    slot_number: int | None = None,
) -> dict[str, Any]:
    """Shapes sanitized public summary for a child account (never exposes secrets or parent internals)."""
    locked_set = locked_user_ids or set()
    avatar_path = row.get("avatar_path")
    has_avatar = bool(avatar_path)
    avatar_url = None
    if has_avatar and include_signed_avatar:
        try:
            avatar_url = get_signed_avatar_url(admin, row["id"], avatar_path)
        except Exception:
            avatar_url = None

    return {
        "id": row["id"],
        "slotNumber": slot_number,
        "username": row["username"],
        "displayName": row.get("display_name") or "",
        "role": row["role"],
        "createdAt": row.get("created_at"),
        "lastLoginAt": row.get("last_login_at"),
        "status": _derive_sub_status(row, locked_set),
        "enrollmentStatus": row.get("enrollment_status") or "otp_only",
        "hasAvatar": has_avatar,
        "avatarUrl": avatar_url,
    }


def _find_locked_child_ids(admin, child_ids: list[str]) -> set[str]:
    """Checks active/extended non-expired lockdowns for listed child IDs cleanly."""
    if not child_ids:
        return set()
    locked: set[str] = set()
    now = datetime.now(timezone.utc)
    for cid in child_ids:
        try:
            res = (
                admin.table("lockdowns")
                .select("status,locked_until")
                .eq("user_id", cid)
                .order("started_at", desc=True)
                .limit(3)
                .execute()
            )
            for row in res.data or []:
                if row.get("status") in ("active", "extended"):
                    until_dt = parse_iso_utc(row.get("locked_until"))
                    if until_dt is None or now < until_dt:
                        locked.add(cid)
                        break
        except Exception:
            continue
    return locked


def list_sub_accounts_summary(
    admin, user_profile: dict, include_items: bool = True
) -> dict[str, Any]:
    """
    Returns sub-account slot usage and sanitized child list for a main account,
    or safe parent-link metadata ONLY for a sub account.
    """
    max_slots = int(Config.MAX_SUB_ACCOUNTS)
    if is_sub_account(user_profile):
        parent_username = get_parent_username(admin, user_profile)
        return {
            "accountType": "sub",
            "parentUsername": parent_username or "Main Account",
            "maxSubAccounts": max_slots,
            "slotsUsed": 0,
            "slotsLabel": "",
            "items": [],
        }

    query = (
        admin.table("profiles")
        .select(
            "id,username,display_name,role,tier,enrollment_status,avatar_path,last_login_at,created_at,parent_id,account_type"
        )
        .eq("parent_id", user_profile["id"])
        .order("created_at", desc=False)
        .limit(max_slots + 5)
    )
    rows = query.execute().data or []
    slots_used = len(rows)

    items = []
    if include_items and rows:
        child_ids = [r["id"] for r in rows if r.get("id")]
        locked_ids = _find_locked_child_ids(admin, child_ids)
        items = [
            _serialize_sub_row(
                admin,
                r,
                locked_user_ids=locked_ids,
                slot_number=idx,
            )
            for idx, r in enumerate(rows, start=1)
        ]

    return {
        "accountType": "main",
        "parentUsername": None,
        "maxSubAccounts": max_slots,
        "slotsUsed": slots_used,
        "slotsLabel": f"{slots_used} of {max_slots} used",
        "items": items,
    }


def create_sub_account(
    admin,
    main_profile: dict,
    *,
    role: str,
    username: str,
    email: str,
    password: str,
    display_name: str = "",
    ip: str = "unknown",
    user_agent: str = "",
    device_class: str = "desktop",
) -> dict[str, Any]:
    """
    Creates an OTP-ZEN-ready sub account directly under main_profile cleanly with rollback on failure.
    Uses per-parent mutex + Postgres row-locked trigger so concurrent callers cannot exceed MAX_SUB_ACCOUNTS.
    """
    if is_sub_account(main_profile):
        raise SubAccountRuleError(403, "SUB_ACCOUNT_CANNOT_ADD", "Sub accounts cannot create sub accounts.")

    validate_sub_role_allowed(main_profile, role)

    main_id = main_profile["id"]
    clean_username = username.strip()
    clean_email = email.strip().lower()
    clean_display = (display_name or "").strip()
    target_role = str(role).upper()
    now_iso = datetime.now(timezone.utc).isoformat()

    lock = _get_parent_lock(main_id)
    with lock:
        current_children = (
            admin.table("profiles")
            .select("id")
            .eq("parent_id", main_id)
            .limit(Config.MAX_SUB_ACCOUNTS + 1)
            .execute()
        ).data or []

        if len(current_children) >= Config.MAX_SUB_ACCOUNTS:
            raise SubAccountRuleError(
                409,
                "SUB_ACCOUNT_LIMIT",
                f"You already have {Config.MAX_SUB_ACCOUNTS} sub accounts.",
            )

        from services.recovery import is_email_taken_globally

        existing_u = admin.table("profiles").select("id").eq("username", clean_username).limit(1).execute()
        taken, _reason = is_email_taken_globally(admin, clean_email)
        if (existing_u.data or []) or taken:
            raise SubAccountRuleError(409, "ACCOUNT_EXISTS", "Username or email is already registered.")

        created = admin.auth.admin.create_user(
            {
                "email": clean_email,
                "password": password,
                "email_confirm": True,
                "user_metadata": {
                    "username": clean_username,
                    "role": target_role,
                    "account_type": "sub",
                    "parent_id": main_id,
                },
            }
        )
        sub_user_id = created.user.id

        profile_row = {
            "id": sub_user_id,
            "username": clean_username,
            "display_name": clean_display or None,
            "email": clean_email,
            "role": target_role,
            "tier": "OTP Only",
            "tier_locked": False,
            "enrollment_status": "otp_only",
            "account_type": "sub",
            "parent_id": main_id,
            "created_by": main_id,
            "created_at": now_iso,
        }

        try:
            admin.table("profiles").insert(profile_row).execute()
        except Exception as exc:
            logger.warning(f"sub_profile_insert_failed reason={type(exc).__name__}")
            try:
                admin.table("profiles").delete().eq("id", sub_user_id).execute()
            except Exception:
                pass
            try:
                admin.auth.admin.delete_user(sub_user_id)
            except Exception:
                pass
            raise

    # Audit log strictly reason-coded under main user (no passwords/secrets)
    try:
        admin.table("login_attempts").insert(
            {
                "user_id": main_id,
                "ip": ip,
                "success": True,
                "reason": f"SUB_ACCOUNT_CREATED__{device_class.upper()}",
                "created_at": now_iso,
            }
        ).execute()
    except Exception:
        logger.warning("sub_account_created_audit_skipped")

    # Queue both non-blocking background emails cleanly after commit
    email_ctx = {"ip": ip, "user_agent": user_agent, "device_class": device_class}
    send_sub_account_created_email(profile_row, main_profile, email_ctx)
    send_sub_account_added_notice_email(main_profile, profile_row, email_ctx)

    slots_used = min(Config.MAX_SUB_ACCOUNTS, len(current_children) + 1)
    return {
        "account": _serialize_sub_row(
            admin,
            profile_row,
            include_signed_avatar=False,
            slot_number=slots_used,
        ),
        "slotsUsed": slots_used,
        "maxSubAccounts": Config.MAX_SUB_ACCOUNTS,
        "slotsLabel": f"{slots_used} of {Config.MAX_SUB_ACCOUNTS} used",
    }


def delete_optional_vault_rows(admin, target_id: str) -> None:
    """Deletes File Vault & ABAC rows for target_id (silently skips un-migrated environments)."""
    for table_name, col in (
        ("vault_audit", "user_id"),
        ("quarantine_files", "owner_id"),
        ("file_scan_results", "owner_id"),
        ("import_jobs", "owner_id"),
        ("vault_files", "owner_id"),
        ("google_connections", "user_id"),
    ):
        try:
            admin.table(table_name).delete().eq(col, target_id).execute()
        except Exception as exc:
            err_str = str(exc)
            if "PGRST205" in err_str or "Could not find the table" in err_str:
                continue
            raise AccountCleanupError(table_name, exc) from exc
    invalidate_user_vault_cache(target_id)


def delete_user_full_cleanup(
    admin,
    target_profile: dict,
    *,
    notify_sub_main_username: str | None = None,
    ip: str = "unknown",
) -> None:
    """
    Shared idempotent user deletion sequence:
    - Sends pre-delete notice email to sub account (if notify_sub_main_username provided)
    - Removes Storage avatar & Vault/Quarantine files first
    - Deletes Vault/ABAC rows, lockdowns, recovery, templates, sessions, otp_codes, attempts, resets, profiles, and Auth user
    """
    target_id = target_profile["id"]

    if notify_sub_main_username:
        send_sub_account_deleted_notice_email(
            target_profile, notify_sub_main_username, {"ip": ip}
        )

    delete_avatar_object_best_effort(admin, target_id, target_profile.get("avatar_path"))
    delete_user_vault_objects_best_effort(admin, target_id)
    delete_optional_vault_rows(admin, target_id)

    cleanup_steps = (
        ("lockdowns", lambda: admin.table("lockdowns").delete().eq("user_id", target_id).execute()),
        ("account_recovery", lambda: admin.table("account_recovery").delete().eq("user_id", target_id).execute()),
        ("keystroke_templates", lambda: admin.table("keystroke_templates").delete().eq("user_id", target_id).execute()),
        ("keystroke_sessions", lambda: admin.table("keystroke_sessions").delete().eq("user_id", target_id).execute()),
        ("otp_codes", lambda: admin.table("otp_codes").delete().eq("user_id", target_id).execute()),
        ("login_attempts", lambda: admin.table("login_attempts").delete().eq("user_id", target_id).execute()),
        ("password_resets", lambda: admin.table("password_resets").delete().eq("user_id", target_id).execute()),
        ("profiles", lambda: admin.table("profiles").delete().eq("id", target_id).execute()),
        ("auth_user", lambda: admin.auth.admin.delete_user(target_id)),
    )

    for step_name, run_step in cleanup_steps:
        try:
            run_step()
        except Exception as exc:
            logger.error(f"user_cleanup_failed step={step_name} err={type(exc).__name__}")
            raise AccountCleanupError(step_name, exc) from exc

    invalidate_analytics_cache(target_id)
