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
    build_keystroke_reset_email,
    build_lockdown_email,
    build_login_email,
    build_otp_email,
    build_password_changed_email,
    build_profile_updated_email,
    build_register_email,
    build_sub_account_added_notice_email,
    build_sub_account_created_email,
    build_sub_account_deleted_notice_email,
)
from services.mailer import is_mail_configured, send_email, warm_mail_transport

logger = logging.getLogger("mfbas.notify")

_EXECUTOR = ThreadPoolExecutor(max_workers=4, thread_name_prefix="mfbas-mail")
_COOLDOWN_LOCK = threading.Lock()
_LAST_LOGIN_SENT: dict[str, float] = {}

# Ephemeral OTP email delivery tracker keyed by normalized identifier/user_id (no OTP/email values stored)
_OTP_STATUS_LOCK = threading.Lock()
_OTP_STATUS: dict[str, dict[str, object]] = {}


def _status_keys(user: dict) -> list[str]:
    keys = []
    if user.get("id"):
        keys.append(f"uid:{str(user['id']).lower()}")
    if user.get("username"):
        keys.append(f"id:{str(user['username']).strip().lower()}")
    if user.get("email"):
        keys.append(f"id:{str(user['email']).strip().lower()}")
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
    """Sends welcome-back alert after verified login (throttled per user every 60s)."""
    recipient = user.get("email")
    if not recipient or not is_mail_configured():
        return False
    user_key = str(user.get("id") or recipient).lower()
    if not _allow_login_email(user_key):
        return False
    subject, html_body, text_body = build_login_email(user, ctx)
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
    """Sends keystroke re-enrollment confirmation when NOTIFY_ON_KEYSTROKE_RESET is true."""
    if not Config.NOTIFY_ON_KEYSTROKE_RESET:
        return False
    recipient = user.get("email")
    if not recipient or not is_mail_configured():
        return False
    subject, html_body, text_body = build_keystroke_reset_email(user, ctx)
    return _enqueue("keystroke_reset", recipient, subject, html_body, text_body)


def send_password_changed_email(user: dict, ctx: dict | None = None) -> bool:
    """Sends password change confirmation when NOTIFY_ON_PASSWORD_CHANGED is true."""
    if not Config.NOTIFY_ON_PASSWORD_CHANGED:
        return False
    recipient = user.get("email")
    if not recipient or not is_mail_configured():
        return False
    subject, html_body, text_body = build_password_changed_email(user, ctx)
    return _enqueue("password_changed", recipient, subject, html_body, text_body)


# Dispatch 5-digit OTP ZEN login code in background thread & track queued/sent/failed delivery state
def send_otp_email(user: dict, code: str, ctx: dict | None = None, on_failure=None) -> bool:
    """Dispatches OTP ZEN verification code on warm worker pool (never blocks, never logs code)."""
    recipient = user.get("email")
    keys = _status_keys(user)
    if not recipient or not is_mail_configured():
        _set_otp_status(keys, "failed", reason="MailNotConfigured")
        return False
    _set_otp_status(keys, "queued")
    subject, html_body, text_body = build_otp_email(user, code, ctx)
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
    """Dispatches Security Lockdown email asynchronously cleanly without delaying 423 response."""
    recipient = user.get("email")
    if not recipient or not is_mail_configured():
        return False
    subject, html_body, text_body = build_lockdown_email(user, ctx)
    return _enqueue("security_lockdown", recipient, subject, html_body, text_body)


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
