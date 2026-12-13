"""
Non-Blocking Background Email Notification Dispatcher
- Runs deliveries on a ThreadPoolExecutor(max_workers=4) so API responses never block
- Retries 2 times with short backoff (1s, 2s) and logs ONLY failure reason (no bodies/secrets)
- Silently skips if mail config is missing or Gmail fails, never breaking auth flows
- Rate-limits login emails to at most 1 per user per 60 seconds (LOGIN_EMAIL_COOLDOWN_SECONDS)
"""
from concurrent.futures import ThreadPoolExecutor
import logging
import threading
import time

from config import Config
from services.email_templates import (
    build_account_deleted_email,
    build_email_change_notice_email,
    build_email_change_otp_email,
    build_forgot_password_email,
    build_keystroke_reset_email,
    build_lockdown_email,
    build_login_email,
    build_otp_email,
    build_password_changed_email,
    build_profile_updated_email,
    build_recovery_code_email,
    build_recovery_status_alert_email,
    build_register_email,
    build_mail_test_email,
    build_risk_increase_email,
    build_risk_lockdown_email,
    build_sub_account_added_notice_email,
    build_sub_account_created_email,
    build_sub_account_deleted_notice_email,
)
from services.mailer import (
    _get_gmail_access_token,
    _open_smtp_connection,
    is_mail_configured,
    send_email,
    warm_mail_transport,
)

logger = logging.getLogger("mfbas.notify")

_EXECUTOR = ThreadPoolExecutor(max_workers=4, thread_name_prefix="mfbas-mail")
_COOLDOWN_LOCK = threading.Lock()
_LAST_LOGIN_SENT: dict[str, float] = {}
_RISK_ALERT_LOCK = threading.Lock()
_LAST_RISK_SENT: dict[str, tuple[float, str]] = {}

# Ephemeral OTP email delivery tracker keyed by normalized identifier/user_id (no OTP/email values stored)
_OTP_STATUS_LOCK = threading.Lock()
_OTP_STATUS: dict[str, dict[str, object]] = {}


def _mask_addr(email: str | None) -> str:
    raw = str(email or "").strip()
    if "@" not in raw:
        return ""
    local, domain = raw.split("@", 1)
    if not local:
        return f"***@{domain}"
    prefix = local[:1] if len(local) == 1 else local[:2]
    return f"{prefix}***@{domain}"


def _resolve_backup_email_best_effort(user: dict, ctx: dict | None = None) -> str | None:
    """Reads pre-resolved backup_email synchronously with zero network blocking on the caller thread."""
    explicit = (ctx or {}).get("backup_email") or user.get("_backup_email") or user.get("backup_email")
    if explicit:
        return str(explicit).strip().lower()
    return None


def _status_keys(user: dict, backup_email: str | None = None) -> list[str]:
    keys = []
    if user.get("id"):
        keys.append(f"uid:{str(user['id']).lower()}")
    if user.get("username"):
        keys.append(f"id:{str(user['username']).strip().lower()}")
    if user.get("email"):
        keys.append(f"id:{str(user['email']).strip().lower()}")
    if backup_email:
        keys.append(f"id:{str(backup_email).strip().lower()}")
    return keys


def _set_otp_status(keys: list[str], status: str, reason: str = "") -> None:
    now = time.monotonic()
    with _OTP_STATUS_LOCK:
        stale = [k for k, v in _OTP_STATUS.items() if now - float(v.get("ts", 0)) > 600.0]
        for k in stale:
            del _OTP_STATUS[k]
        entry = {"status": status, "reason": reason, "ts": now}
        for k in keys:
            _OTP_STATUS[k] = dict(entry)


def get_otp_delivery_status(identifier_or_uid: str) -> dict[str, object]:
    """Reads non-sensitive OTP email delivery status ('queued' | 'sent' | 'failed' | 'unknown')."""
    key_id = f"id:{str(identifier_or_uid or '').strip().lower()}"
    key_uid = f"uid:{str(identifier_or_uid or '').strip().lower()}"
    with _OTP_STATUS_LOCK:
        entry = _OTP_STATUS.get(key_uid) or _OTP_STATUS.get(key_id)
        if not entry:
            return {"status": "unknown", "reason": ""}
        return {"status": entry.get("status", "unknown"), "reason": entry.get("reason", "")}


def warm_mail_workers() -> None:
    """Pre-warms SMTP worker connections at startup so first OTP mail sends immediately."""
    if not is_mail_configured():
        return
    try:
        for _ in range(2):
            _EXECUTOR.submit(warm_mail_transport)
    except Exception:
        pass


def _deliver_with_retries(
    event_name: str,
    recipient: str,
    subject: str,
    html_body: str,
    text_body: str,
    on_failure=None,
    status_keys: list[str] | None = None,
) -> None:
    """Executes warm SMTP / Gmail API send with 2 fast retries + logs duration_ms only."""
    delays = (0.35, 0.75)
    last_exc: Exception | None = None
    t0 = time.perf_counter()

    for attempt in range(len(delays) + 1):
        try:
            send_email(recipient, subject, html_body, text_body)
            elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 1)
            logger.info(
                f"mail_delivery_ok event={event_name} duration_ms={elapsed_ms} attempt={attempt + 1}"
            )
            if status_keys:
                _set_otp_status(status_keys, "sent")
            return
        except Exception as exc:
            last_exc = exc
            if attempt < len(delays):
                time.sleep(delays[attempt])

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 1)
    reason = type(last_exc).__name__ if last_exc else "UnknownMailError"
    logger.warning(f"mail_delivery_failed event={event_name} reason={reason} duration_ms={elapsed_ms}")
    if status_keys:
        _set_otp_status(status_keys, "failed", reason=reason)
    if callable(on_failure):
        try:
            on_failure()
        except Exception as cb_exc:
            logger.warning(f"mail_failure_callback_failed event={event_name} reason={type(cb_exc).__name__}")


def _enqueue(
    event_name: str,
    recipient: str | None,
    subject: str,
    html_body: str,
    text_body: str,
    on_failure=None,
    status_keys: list[str] | None = None,
) -> bool:
    """Queues email asynchronously on warm worker when configured; silently no-ops if missing creds."""
    if not recipient or not is_mail_configured():
        return False

    try:
        _EXECUTOR.submit(
            _deliver_with_retries,
            event_name,
            recipient,
            subject,
            html_body,
            text_body,
            on_failure,
            status_keys,
        )
        return True
    except Exception as exc:
        logger.warning(f"mail_enqueue_failed event={event_name} reason={type(exc).__name__}")
        return False


def _allow_login_email(user_key: str) -> bool:
    """Allows at most 1 login email per user every LOGIN_EMAIL_COOLDOWN_SECONDS (60s default)."""
    now = time.monotonic()
    cooldown = max(0, int(Config.LOGIN_EMAIL_COOLDOWN_SECONDS))
    with _COOLDOWN_LOCK:
        stale = [k for k, ts in _LAST_LOGIN_SENT.items() if now - ts > cooldown * 5]
        for k in stale:
            del _LAST_LOGIN_SENT[k]

        last = _LAST_LOGIN_SENT.get(user_key)
        if last is not None and (now - last) < cooldown:
            return False
        _LAST_LOGIN_SENT[user_key] = now
        return True


def send_register_email(user: dict) -> bool:
    """Sends welcome email once after registration is committed."""
    recipient = user.get("email")
    if not recipient or not is_mail_configured():
        return False
    subject, html_body, text_body = build_register_email(user)
    return _enqueue("register_success", recipient, subject, html_body, text_body)


def send_login_email(user: dict, ctx: dict | None = None) -> bool:
    """Sends welcome-back alert after verified login (both primary & verified backup inboxes)."""
    recipient = user.get("email")
    if not recipient or not is_mail_configured():
        return False
    user_key = str(user.get("id") or recipient).lower()
    if not _allow_login_email(user_key):
        return False

    backup_email = _resolve_backup_email_best_effort(user, ctx)
    base_ctx = dict(ctx or {})
    if backup_email and backup_email.lower() != recipient.lower():
        prim_ctx = {**base_ctx, "copy_notice": f"Copy also sent to backup {_mask_addr(backup_email)}"}
        bak_ctx = {**base_ctx, "copy_notice": f"Backup inbox alert for primary {_mask_addr(recipient)}"}
        s1, h1, t1 = build_login_email(user, prim_ctx)
        s2, h2, t2 = build_login_email(user, bak_ctx)
        ok1 = _enqueue("login_success", recipient, s1, h1, t1)
        ok2 = _enqueue("login_success_backup", backup_email, s2, h2, t2)
        return ok1 or ok2

    subject, html_body, text_body = build_login_email(user, base_ctx)
    return _enqueue("login_success", recipient, subject, html_body, text_body)


def send_account_deleted_email(user: dict, ctx: dict | None = None) -> bool:
    """Sends account deletion confirmation when NOTIFY_ON_ACCOUNT_DELETED is true."""
    if not Config.NOTIFY_ON_ACCOUNT_DELETED:
        return False
    recipient = user.get("email")
    if not recipient or not is_mail_configured():
        return False
    subject, html_body, text_body = build_account_deleted_email(user, ctx)
    return _enqueue("account_deleted", recipient, subject, html_body, text_body)


def send_keystroke_reset_email(user: dict, ctx: dict | None = None) -> bool:
    """Sends keystroke re-enrollment confirmation when NOTIFY_ON_KEYSTROKE_RESET is true (dual inboxes)."""
    if not Config.NOTIFY_ON_KEYSTROKE_RESET:
        return False
    recipient = user.get("email")
    if not recipient or not is_mail_configured():
        return False
    backup_email = _resolve_backup_email_best_effort(user, ctx)
    base_ctx = dict(ctx or {})
    if backup_email and backup_email.lower() != recipient.lower():
        s1, h1, t1 = build_keystroke_reset_email(
            user, {**base_ctx, "copy_notice": f"Copy also sent to backup {_mask_addr(backup_email)}"}
        )
        s2, h2, t2 = build_keystroke_reset_email(
            user, {**base_ctx, "copy_notice": f"Primary inbox: {_mask_addr(recipient)}"}
        )
        ok1 = _enqueue("keystroke_reset", recipient, s1, h1, t1)
        ok2 = _enqueue("keystroke_reset_backup", backup_email, s2, h2, t2)
        return ok1 or ok2
    subject, html_body, text_body = build_keystroke_reset_email(user, base_ctx)
    return _enqueue("keystroke_reset", recipient, subject, html_body, text_body)


def send_password_changed_email(user: dict, ctx: dict | None = None) -> bool:
    """Sends password change confirmation when NOTIFY_ON_PASSWORD_CHANGED is true (dual inboxes)."""
    if not Config.NOTIFY_ON_PASSWORD_CHANGED:
        return False
    recipient = user.get("email")
    if not recipient or not is_mail_configured():
        return False
    backup_email = _resolve_backup_email_best_effort(user, ctx)
    base_ctx = dict(ctx or {})
    if backup_email and backup_email.lower() != recipient.lower():
        s1, h1, t1 = build_password_changed_email(
            user, {**base_ctx, "copy_notice": f"Copy also sent to backup {_mask_addr(backup_email)}"}
        )
        s2, h2, t2 = build_password_changed_email(
            user, {**base_ctx, "copy_notice": f"Primary inbox: {_mask_addr(recipient)}"}
        )
        ok1 = _enqueue("password_changed", recipient, s1, h1, t1)
        ok2 = _enqueue("password_changed_backup", backup_email, s2, h2, t2)
        return ok1 or ok2
    subject, html_body, text_body = build_password_changed_email(user, base_ctx)
    return _enqueue("password_changed", recipient, subject, html_body, text_body)


# Dispatch 5-digit OTP ZEN login code in background thread to BOTH primary & verified backup inboxes
def send_otp_email(user: dict, code: str, ctx: dict | None = None, on_failure=None) -> bool:
    """Dispatches OTP ZEN verification code on warm worker pool (never blocks, never logs code)."""
    recipient = user.get("email")
    backup_email = _resolve_backup_email_best_effort(user, ctx)
    keys = _status_keys(user, backup_email=backup_email)
    if not recipient or not is_mail_configured():
        _set_otp_status(keys, "failed", reason="MailNotConfigured")
        return False
    _set_otp_status(keys, "queued")
    base_ctx = dict(ctx or {})

    if backup_email and backup_email.lower() != recipient.lower():
        s1, h1, t1 = build_otp_email(
            user,
            code,
            {**base_ctx, "copy_notice": f"Code also sent to backup {_mask_addr(backup_email)}"},
        )
        s2, h2, t2 = build_otp_email(
            user,
            code,
            {**base_ctx, "copy_notice": f"Primary inbox: {_mask_addr(recipient)}"},
        )
        ok1 = _enqueue(
            "otp_zen_code",
            recipient,
            s1,
            h1,
            t1,
            on_failure=on_failure,
            status_keys=keys,
        )
        ok2 = _enqueue("otp_zen_code_backup", backup_email, s2, h2, t2)
        if not ok1 and not ok2:
            _set_otp_status(keys, "failed", reason="EnqueueFailed")
        return ok1 or ok2

    subject, html_body, text_body = build_otp_email(user, code, base_ctx)
    queued = _enqueue(
        "otp_zen_code",
        recipient,
        subject,
        html_body,
        text_body,
        on_failure=on_failure,
        status_keys=keys,
    )
    if not queued:
        _set_otp_status(keys, "failed", reason="EnqueueFailed")
    return queued


def send_profile_updated_email(user: dict, changed_fields: list[str], ctx: dict | None = None) -> bool:
    """Confirmation email sent when NOTIFY_ON_PROFILE_UPDATE is true."""
    if not Config.NOTIFY_ON_PROFILE_UPDATE:
        return False
    recipient = user.get("email")
    if not recipient or not is_mail_configured():
        return False
    subject, html_body, text_body = build_profile_updated_email(user, changed_fields, ctx)
    return _enqueue("profile_updated", recipient, subject, html_body, text_body)


def send_email_change_otp_email(user: dict, code: str, new_email: str, ctx: dict | None = None) -> bool:
    """Dispatches 5-digit OTP confirmation code to the NEW email address."""
    if not new_email or not is_mail_configured():
        return False
    subject, html_body, text_body = build_email_change_otp_email(user, code, new_email, ctx)
    return _enqueue("email_change_otp", new_email, subject, html_body, text_body)


def send_email_change_notice_email(user: dict, old_email: str, new_email: str, ctx: dict | None = None) -> bool:
    """Sends security alert to OLD email address once email change completes."""
    if not old_email or not is_mail_configured():
        return False
    subject, html_body, text_body = build_email_change_notice_email(user, old_email, new_email, ctx)
    return _enqueue("email_change_notice", old_email, subject, html_body, text_body)


def send_lockdown_email(user: dict, ctx: dict | None = None) -> bool:
    """Dispatches Security Lockdown email asynchronously to primary AND verified backup inbox (same tokens work from either)."""
    recipient = user.get("email")
    if not recipient or not is_mail_configured():
        return False
    backup_email = _resolve_backup_email_best_effort(user, ctx)
    base_ctx = dict(ctx or {})
    if backup_email and backup_email.lower() != recipient.lower():
        s1, h1, t1 = build_lockdown_email(
            user, {**base_ctx, "copy_notice": f"Alert also sent to backup {_mask_addr(backup_email)}"}
        )
        s2, h2, t2 = build_lockdown_email(
            user, {**base_ctx, "copy_notice": f"Primary inbox: {_mask_addr(recipient)}"}
        )
        ok1 = _enqueue("security_lockdown", recipient, s1, h1, t1)
        ok2 = _enqueue("security_lockdown_backup", backup_email, s2, h2, t2)
        return ok1 or ok2
    subject, html_body, text_body = build_lockdown_email(user, base_ctx)
    return _enqueue("security_lockdown", recipient, subject, html_body, text_body)


def send_risk_lockdown_email(user: dict, ctx: dict | None = None) -> bool:
    """Dispatches 3-hour Critical Risk Lockdown security alert to primary & verified backup inbox."""
    recipient = user.get("email")
    if not recipient or not is_mail_configured():
        return False
    backup_email = _resolve_backup_email_best_effort(user, ctx)
    base_ctx = dict(ctx or {})
    if backup_email and backup_email.lower() != recipient.lower():
        s1, h1, t1 = build_risk_lockdown_email(
            user, {**base_ctx, "copy_notice": f"Alert also sent to backup {_mask_addr(backup_email)}"}
        )
        s2, h2, t2 = build_risk_lockdown_email(
            user, {**base_ctx, "copy_notice": f"Primary inbox: {_mask_addr(recipient)}"}
        )
        ok1 = _enqueue("risk_lockdown_primary", recipient, s1, h1, t1)
        ok2 = _enqueue("risk_lockdown_backup", backup_email, s2, h2, t2)
        return ok1 or ok2
    subject, html_body, text_body = build_risk_lockdown_email(user, base_ctx)
    return _enqueue("risk_lockdown", recipient, subject, html_body, text_body)


def _allow_risk_increase_email(user_key: str, band: str, previous_band: str | None = None) -> bool:
    """
    Prevents alert floods within RISK_ALERT_EMAIL_COOLDOWN_SECONDS while IMMEDIATELY allowing
    alerts when an escalation crosses into a higher severity band (e.g. LOW -> MODERATE -> HIGH).
    """
    now = time.monotonic()
    cooldown = max(0, int(Config.RISK_ALERT_EMAIL_COOLDOWN_SECONDS))
    band_norm = str(band or "LOW").upper()
    prev_norm = str(previous_band or "").upper()
    escalated_band = bool(prev_norm and prev_norm != band_norm)

    with _RISK_ALERT_LOCK:
        stale = [k for k, (ts, _b) in _LAST_RISK_SENT.items() if now - ts > max(300, cooldown * 5)]
        for k in stale:
            del _LAST_RISK_SENT[k]

        entry = _LAST_RISK_SENT.get(user_key)
        if entry is not None:
            last_ts, last_band = entry
            if not escalated_band and last_band == band_norm and (now - last_ts) < cooldown:
                return False
        _LAST_RISK_SENT[user_key] = (now, band_norm)
        return True


def send_risk_increase_email(user: dict, ctx: dict | None = None) -> bool:
    """
    Sends a friendly MFBAS Risk Report + remediation guidance email asynchronously to both
    primary & verified backup Gmail inboxes whenever score rises above RISK_ALERT_MIN_DELTA.
    """
    if not Config.NOTIFY_ON_RISK_INCREASE:
        return False
    recipient = user.get("email")
    if not recipient or not is_mail_configured():
        return False

    info = ctx or {}
    user_key = str(user.get("id") or recipient).lower()
    if not _allow_risk_increase_email(user_key, str(info.get("band") or ""), info.get("previous_band")):
        return False

    backup_email = _resolve_backup_email_best_effort(user, ctx)
    base_ctx = dict(info)
    if backup_email and backup_email.lower() != recipient.lower():
        s1, h1, t1 = build_risk_increase_email(
            user, {**base_ctx, "copy_notice": f"Report also sent to backup {_mask_addr(backup_email)}"}
        )
        s2, h2, t2 = build_risk_increase_email(
            user, {**base_ctx, "copy_notice": f"Primary inbox: {_mask_addr(recipient)}"}
        )
        ok1 = _enqueue("risk_increase_report_primary", recipient, s1, h1, t1)
        ok2 = _enqueue("risk_increase_report_backup", backup_email, s2, h2, t2)
        return ok1 or ok2

    subject, html_body, text_body = build_risk_increase_email(user, base_ctx)
    return _enqueue("risk_increase_report", recipient, subject, html_body, text_body)


def run_mail_health_and_test(user: dict, send_test: bool = False) -> dict[str, object]:
    """
    Performs live synchronous Gmail diagnostic (and optional test email delivery to the signed-in user's inbox)
    returning non-sensitive delivery diagnostics without ever exposing passwords or OAuth secrets.
    """
    configured = is_mail_configured()
    sender_masked = _mask_addr(Config.GMAIL_EMAIL)
    recipient = str(user.get("email") or "").strip()
    result: dict[str, object] = {
        "configured": configured,
        "transport": Config.MAIL_TRANSPORT,
        "senderMasked": sender_masked,
        "recipientMasked": _mask_addr(recipient),
        "smtpAuthOk": False,
        "testDelivered": False,
        "latencyMs": 0.0,
        "error": "",
    }
    if not configured or not recipient:
        result["error"] = "GMAIL_NOT_CONFIGURED" if not configured else "NO_USER_EMAIL"
        return result

    t0 = time.perf_counter()
    try:
        if send_test:
            subject, html_body, text_body = build_mail_test_email(user)
            send_email(recipient, subject, html_body, text_body)
            result["smtpAuthOk"] = True
            result["testDelivered"] = True
        else:
            if Config.MAIL_TRANSPORT == "gmail_api":
                _get_gmail_access_token()
            else:
                conn = _open_smtp_connection()
                try:
                    conn.noop()
                finally:
                    try:
                        conn.quit()
                    except Exception:
                        pass
            result["smtpAuthOk"] = True
    except Exception as exc:
        result["error"] = f"{type(exc).__name__}: {str(exc)[:140]}"
    result["latencyMs"] = round((time.perf_counter() - t0) * 1000.0, 1)
    return result


def send_forgot_password_dual_email(
    primary_email: str,
    reset_url: str,
    backup_email: str | None = None,
) -> bool:
    """Sends password-reset link to primary inbox and verified backup inbox (other inbox masked)."""
    if not primary_email or not is_mail_configured():
        return False
    if backup_email and backup_email.lower() != primary_email.lower():
        s1, h1, t1 = build_forgot_password_email(
            reset_url,
            copy_notice=f"Security copy: also sent to your verified backup email ({_mask_addr(backup_email)}).",
        )
        s2, h2, t2 = build_forgot_password_email(
            reset_url,
            copy_notice=f"Security copy for primary account ({_mask_addr(primary_email)}).",
        )
        ok1 = _enqueue("forgot_password_primary", primary_email, s1, h1, t1)
        ok2 = _enqueue("forgot_password_backup", backup_email, s2, h2, t2)
        return ok1 or ok2
    s, h, t = build_forgot_password_email(reset_url)
    return _enqueue("forgot_password", primary_email, s, h, t)


def send_recovery_code_email(
    user: dict,
    code: str,
    target_email: str,
    purpose: str = "add",
    ctx: dict | None = None,
) -> bool:
    """Sends 5-digit Backup Recovery add/change/remove verification code to the designated inbox."""
    if not target_email or not is_mail_configured():
        return False
    subject, html_body, text_body = build_recovery_code_email(
        user, code, _mask_addr(target_email), purpose=purpose, ctx=ctx
    )
    return _enqueue(f"backup_code_{purpose}", target_email, subject, html_body, text_body)


def send_recovery_status_alert_email(
    user: dict,
    event_type: str,
    new_backup_email: str | None = None,
    old_backup_email: str | None = None,
    ctx: dict | None = None,
) -> bool:
    """Sends backup recovery change/verify/remove alerts to primary and backup inbox(es)."""
    primary_email = user.get("email")
    if not primary_email or not is_mail_configured():
        return False

    affected = new_backup_email or old_backup_email
    masked_affected = _mask_addr(affected)
    masked_primary = _mask_addr(primary_email)

    s_p, h_p, t_p = build_recovery_status_alert_email(
        user,
        event_type=event_type,
        masked_backup=masked_affected,
        masked_other=f"Primary: {masked_primary}",
        ctx=ctx,
    )
    sent = _enqueue(f"backup_alert_{event_type}_primary", primary_email, s_p, h_p, t_p)

    recipients: list[str] = []
    for addr in (new_backup_email, old_backup_email):
        if addr and addr.lower() != primary_email.lower() and addr.lower() not in [r.lower() for r in recipients]:
            recipients.append(addr)

    for addr in recipients:
        s_b, h_b, t_b = build_recovery_status_alert_email(
            user,
            event_type=event_type,
            masked_backup=_mask_addr(addr),
            masked_other=f"Primary: {masked_primary}",
            ctx=ctx,
        )
        sent = _enqueue(f"backup_alert_{event_type}_backup", addr, s_b, h_b, t_b) or sent
    return sent


def send_sub_account_created_email(
    sub_user: dict, main_user: dict, ctx: dict | None = None
) -> bool:
    """Dispatches onboarding security notice to newly added sub account email (non-blocking)."""
    recipient = sub_user.get("email")
    if not recipient or not is_mail_configured():
        return False
    subject, html_body, text_body = build_sub_account_created_email(dict(sub_user), dict(main_user), ctx)
    return _enqueue("sub_account_created", recipient, subject, html_body, text_body)


def send_sub_account_added_notice_email(
    main_user: dict, sub_user: dict, ctx: dict | None = None
) -> bool:
    """Dispatches confirmation email to main account when a linked sub account is added."""
    recipient = main_user.get("email")
    if not recipient or not is_mail_configured():
        return False
    subject, html_body, text_body = build_sub_account_added_notice_email(dict(main_user), dict(sub_user), ctx)
    return _enqueue("sub_account_added_notice", recipient, subject, html_body, text_body)


def send_sub_account_deleted_notice_email(
    sub_user: dict, main_username: str, ctx: dict | None = None
) -> bool:
    """Dispatches pre-deletion notice to sub account prior to sub removal or main cascade delete."""
    recipient = sub_user.get("email")
    if not recipient or not is_mail_configured():
        return False
    subject, html_body, text_body = build_sub_account_deleted_notice_email(dict(sub_user), main_username, ctx)
    return _enqueue("sub_account_deleted_notice", recipient, subject, html_body, text_body)
