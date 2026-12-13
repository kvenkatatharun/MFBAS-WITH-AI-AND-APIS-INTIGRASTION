"""
Warm Gmail Delivery Transport Service
- Maintains per-worker thread-local reusable SMTP connections (NOOP healthcheck + auto-reconnect)
- Supports Gmail API with pooled httpx.Client session & cached OAuth2 access tokens
- Sanitizes headers to prevent CRLF injection; never logs passwords or email bodies
"""
import base64
from email.message import EmailMessage
import json
import logging
import smtplib
import ssl
import threading
import time

import httpx

from config import Config
from services.email_templates import build_forgot_password_email

logger = logging.getLogger("mfbas.mailer")

_SMTP_LOCAL = threading.local()
_SSL_CONTEXT = ssl.create_default_context()

_GMAIL_HTTP_LOCK = threading.Lock()
_GMAIL_HTTP_CLIENT: httpx.Client | None = None
_OAUTH_TOKEN_CACHE: dict[str, object] = {"token": "", "expires_at": 0.0}


def sanitize_header(value: str | None) -> str:
    """Strips CR, LF, and null bytes from header values to prevent email header injection."""
    if not value:
        return ""
    return str(value).replace("\r", " ").replace("\n", " ").replace("\x00", "").strip()


def is_mail_configured() -> bool:
    """Returns True when the selected Gmail transport has valid non-empty credentials."""
    if Config.MAIL_TRANSPORT == "gmail_api":
        return bool(
            Config.GMAIL_EMAIL
            and Config.GMAIL_CLIENT_ID
            and Config.GMAIL_CLIENT_SECRET
            and Config.GMAIL_OAUTH_REFRESH_TOKEN
        )
    return bool(Config.GMAIL_EMAIL and Config.GMAIL_APP_PASSWORD)


def _open_smtp_connection():
    """Creates and authenticates a fresh Gmail SMTP connection."""
    if not Config.GMAIL_EMAIL or not Config.GMAIL_APP_PASSWORD:
        raise RuntimeError("GMAIL_USER/GMAIL_EMAIL and GMAIL_APP_PASSWORD are required for SMTP.")

    if Config.SMTP_PORT == 465:
        server = smtplib.SMTP_SSL(
            Config.SMTP_SERVER,
            Config.SMTP_PORT,
            context=_SSL_CONTEXT,
            timeout=10,
        )
    else:
        server = smtplib.SMTP(Config.SMTP_SERVER, Config.SMTP_PORT, timeout=10)
        server.starttls(context=_SSL_CONTEXT)
    server.login(Config.GMAIL_EMAIL, Config.GMAIL_APP_PASSWORD)
    return server


def _close_cached_smtp() -> None:
    conn = getattr(_SMTP_LOCAL, "conn", None)
    _SMTP_LOCAL.conn = None
    if conn is not None:
        try:
            conn.quit()
        except Exception:
            pass


def _get_warm_smtp_connection():
    """Returns thread-local warm SMTP connection, checking NOOP keepalive first."""
    conn = getattr(_SMTP_LOCAL, "conn", None)
    if conn is not None:
        try:
            status_code, _ = conn.noop()
            if status_code == 250:
                return conn
        except Exception:
            pass
        _close_cached_smtp()

    conn = _open_smtp_connection()
    _SMTP_LOCAL.conn = conn
    return conn


def _send_via_smtp(msg: EmailMessage) -> None:
    """Sends using thread-local reusable SMTP socket; reconnects once automatically if stale."""
    for attempt in range(2):
        try:
            server = _get_warm_smtp_connection()
            server.send_message(msg)
            return
        except (smtplib.SMTPException, OSError):
            _close_cached_smtp()
            if attempt == 1:
                raise


def _get_gmail_http_client() -> httpx.Client:
    """Returns pooled HTTP client reused across Gmail API requests."""
    global _GMAIL_HTTP_CLIENT
    with _GMAIL_HTTP_LOCK:
        if _GMAIL_HTTP_CLIENT is None:
            _GMAIL_HTTP_CLIENT = httpx.Client(
                timeout=httpx.Timeout(10.0, connect=5.0),
                limits=httpx.Limits(max_connections=10, max_keepalive_connections=5),
            )
        return _GMAIL_HTTP_CLIENT


def _get_gmail_access_token() -> str:
    """Returns cached Google OAuth2 access token or refreshes cleanly when expired."""
    now = time.monotonic()
    with _GMAIL_HTTP_LOCK:
        cached = str(_OAUTH_TOKEN_CACHE.get("token") or "")
        exp = float(_OAUTH_TOKEN_CACHE.get("expires_at") or 0.0)
        if cached and now < exp:
            return cached

    client = _get_gmail_http_client()
    resp = client.post(
        "https://oauth2.googleapis.com/token",
        data={
            "client_id": Config.GMAIL_CLIENT_ID,
            "client_secret": Config.GMAIL_CLIENT_SECRET,
            "refresh_token": Config.GMAIL_OAUTH_REFRESH_TOKEN,
            "grant_type": "refresh_token",
        },
    )
    if resp.status_code >= 300:
        raise RuntimeError("Failed to refresh Gmail OAuth2 access token.")
    payload = resp.json()
    token = payload["access_token"]
    ttl = max(60, int(payload.get("expires_in", 3600)) - 60)

    with _GMAIL_HTTP_LOCK:
        _OAUTH_TOKEN_CACHE["token"] = token
        _OAUTH_TOKEN_CACHE["expires_at"] = time.monotonic() + ttl
    return token


def _send_via_gmail_api(msg: EmailMessage) -> None:
    if not (
        Config.GMAIL_CLIENT_ID
        and Config.GMAIL_CLIENT_SECRET
        and Config.GMAIL_OAUTH_REFRESH_TOKEN
    ):
        raise RuntimeError("Gmail API OAuth2 credentials are incomplete.")

    access_token = _get_gmail_access_token()
    raw_b64 = base64.urlsafe_b64encode(msg.as_bytes()).decode("ascii")
    client = _get_gmail_http_client()

    resp = client.post(
        "https://gmail.googleapis.com/gmail/v1/users/me/messages/send",
        headers={
            "Authorization": f"Bearer {access_token}",
            "Content-Type": "application/json",
        },
        content=json.dumps({"raw": raw_b64}),
    )
    # Retry once if cached access token was revoked early
    if resp.status_code == 401:
        with _GMAIL_HTTP_LOCK:
            _OAUTH_TOKEN_CACHE["token"] = ""
            _OAUTH_TOKEN_CACHE["expires_at"] = 0.0
        access_token = _get_gmail_access_token()
        resp = client.post(
            "https://gmail.googleapis.com/gmail/v1/users/me/messages/send",
            headers={
                "Authorization": f"Bearer {access_token}",
                "Content-Type": "application/json",
            },
            content=json.dumps({"raw": raw_b64}),
        )

    if resp.status_code >= 300:
        raise RuntimeError("Gmail API failed to send email.")


def warm_mail_transport() -> None:
    """Warms the current thread's SMTP connection or OAuth2 client cleanly."""
    if not is_mail_configured():
        return
    try:
        if Config.MAIL_TRANSPORT == "gmail_api":
            _get_gmail_access_token()
        else:
            _get_warm_smtp_connection()
    except Exception as exc:
        logger.warning(f"mail_warmup_skipped reason={type(exc).__name__}")


def send_email(recipient: str, subject: str, html_body: str, text_body: str) -> None:
    """Sends a multipart/alternative (text + inline-CSS HTML) message via configured transport."""
    clean_to = sanitize_header(recipient)
    clean_subject = sanitize_header(subject)
    clean_from_name = sanitize_header(Config.MAIL_FROM_NAME or "MFBAS Security")
    clean_from_email = sanitize_header(Config.GMAIL_EMAIL)

    if not clean_to or "\n" in clean_to or not clean_from_email:
        raise ValueError("Invalid sender or recipient email address.")

    msg = EmailMessage()
    msg["Subject"] = clean_subject
    msg["From"] = f"{clean_from_name} <{clean_from_email}>"
    msg["To"] = clean_to
    msg.set_content(text_body)
    msg.add_alternative(html_body, subtype="html")

    if Config.MAIL_TRANSPORT == "gmail_api":
        _send_via_gmail_api(msg)
    else:
        _send_via_smtp(msg)


def send_password_reset_email(
    recipient: str,
    reset_url: str,
    copy_notice: str | None = None,
) -> None:
    """Sends the restyled forgot-password email using the warm mail transport."""
    subject, html_body, text_body = build_forgot_password_email(reset_url, copy_notice=copy_notice)
    send_email(recipient, subject, html_body, text_body)
