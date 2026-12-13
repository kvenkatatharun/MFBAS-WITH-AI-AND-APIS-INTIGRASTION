"""Unit tests for MFBAS Gmail templates, XSS/CRLF escaping, cooldown throttling, and non-blocking async dispatch."""
import time

from config import Config
from services import email_templates, mailer, notify


def test_templates_escape_html_and_exclude_secrets():
    evil_user = {
        "username": "<script>alert(1)</script>",
        "email": "user@example.com",
        "role": "ADMIN",
        "tier": "Initiate",
        "band_start": 75,
        "band_end": 80,
    }
    subj, html_body, text_body = email_templates.build_register_email(evil_user)
    assert "Your profile is ready" in subj
    assert "<script>" not in html_body
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_body
    assert "What is MFBAS" in text_body
    assert "AES-256-GCM" in text_body

    login_subj, login_html, login_text = email_templates.build_login_email(
        evil_user,
        {
            "ip": "203.0.113.5",
            "user_agent": "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0) Safari/604.1 <img src=x>",
            "band_start": 75,
            "band_end": 80,
        },
    )
    assert "Welcome back" in login_subj
    assert "IST" in login_html
    assert "Apple Safari on iPhone (iOS)" in login_html
    assert "<img" not in login_html
    assert "Reset your password now" in login_text


def test_header_injection_stripped():
    clean = mailer.sanitize_header("Hello\r\nBcc: attacker@evil.com\n")
    assert "\r" not in clean
    assert "\n" not in clean


def test_login_email_cooldown_and_nonblocking(monkeypatch):
    monkeypatch.setattr(Config, "GMAIL_EMAIL", "sender@gmail.com")
    monkeypatch.setattr(Config, "GMAIL_APP_PASSWORD", "abcd1234efgh5678")
    monkeypatch.setattr(Config, "LOGIN_EMAIL_COOLDOWN_SECONDS", 60)
    notify._LAST_LOGIN_SENT.clear()

    sent_calls = []

    def slow_mock_send(to, subject, html_body, text_body):
        time.sleep(0.25)
        sent_calls.append((to, subject))

    monkeypatch.setattr(notify, "send_email", slow_mock_send)

    user = {"id": "u-cool-1", "username": "alice", "email": "alice@example.com", "tier": "Sentinel"}
    t0 = time.perf_counter()
    first = notify.send_login_email(user, {"ip": "1.2.3.4", "user_agent": "Chrome/130 Windows NT"})
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    second = notify.send_login_email(user, {"ip": "1.2.3.4", "user_agent": "Chrome/130 Windows NT"})

    assert first is True
    assert second is False  # Throttled inside 60s window
    assert elapsed_ms < 50.0  # Caller returns instantaneously without waiting for SMTP

    # Wait briefly for background worker to complete slow mock
    time.sleep(0.35)
    assert len(sent_calls) == 1


def test_missing_mail_config_skips_silently(monkeypatch):
    monkeypatch.setattr(Config, "GMAIL_EMAIL", "")
    monkeypatch.setattr(Config, "GMAIL_APP_PASSWORD", "")
    user = {"id": "u-none", "username": "bob", "email": "bob@example.com", "role": "USER", "tier": "Initiate"}
    assert notify.send_register_email(user) is False
    assert notify.send_login_email(user, {"ip": "127.0.0.1"}) is False


def test_risk_increase_email_template_escapes_and_includes_recovery_steps():
    from services import email_templates

    user = {
        "id": "u-xss",
        "username": "alice<script>alert(1)</script>",
        "email": "alice@example.com",
        "role": "USER",
        "tier": "Initiate",
    }
    subject, html_body, text_body = email_templates.build_risk_increase_email(
        user,
        {
            "score": 24,
            "band": "MODERATE",
            "previous_band": "LOW",
            "delta": 12,
            "source": "abac",
            "reason_label": "Cross-user <img onerror=alert(9)> denied",
            "ip": "203.0.113.5",
            "device_class": "desktop",
            "user_agent": "Mozilla/5.0 Chrome/130",
        },
    )
    assert subject == "MFBAS Risk Report: Score increased to 24/100 (MODERATE)"
    assert "<script>" not in html_body
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_body
    assert "&lt;img onerror=alert(9)&gt;" in html_body
    assert "How to Solve &amp; Lower Your Risk Score" in html_body
    assert "Open Risk Analysis" in html_body
    assert "-7 pts" in text_body
    assert "-8 pts" in text_body
    assert "Backup Gmail" in text_body


def test_risk_increase_dual_inbox_cooldown_and_band_escalation(monkeypatch):
    monkeypatch.setattr(Config, "GMAIL_EMAIL", "sender@mfbas.test")
    monkeypatch.setattr(Config, "GMAIL_APP_PASSWORD", "abcd" * 4)
    monkeypatch.setattr(Config, "MAIL_TRANSPORT", "smtp")
    monkeypatch.setattr(Config, "NOTIFY_ON_RISK_INCREASE", True)
    monkeypatch.setattr(Config, "RISK_ALERT_MIN_DELTA", 4.0)
    monkeypatch.setattr(Config, "RISK_ALERT_EMAIL_COOLDOWN_SECONDS", 180)
    with notify._RISK_ALERT_LOCK:
        notify._LAST_RISK_SENT.clear()

    sent_calls = []

    def mock_send(to, subject, html_body, text_body):
        sent_calls.append((to, subject))

    monkeypatch.setattr(notify, "send_email", mock_send)

    user = {"id": "u-risk-mail", "username": "alice", "email": "alice@example.com", "tier": "Initiate"}

    # First spike (+4 within LOW) -> sent to BOTH primary & verified backup Gmail
    ok1 = notify.send_risk_increase_email(
        user,
        {
            "score": 12,
            "band": "LOW",
            "previous_band": "LOW",
            "delta": 4,
            "reason_label": "Keystroke rhythm failure",
            "backup_email": "alice.backup@gmail.com",
        },
    )
    assert ok1 is True

    # Repeat spike in same band inside 180s cooldown -> throttled
    ok2 = notify.send_risk_increase_email(
        user,
        {
            "score": 16,
            "band": "LOW",
            "previous_band": "LOW",
            "delta": 4,
            "reason_label": "Keystroke rhythm failure",
            "backup_email": "alice.backup@gmail.com",
        },
    )
    assert ok2 is False

    # Band escalation (LOW -> MODERATE) bypasses cooldown immediately
    ok3 = notify.send_risk_increase_email(
        user,
        {
            "score": 28,
            "band": "MODERATE",
            "previous_band": "LOW",
            "delta": 12,
            "reason_label": "Unauthorized ABAC target",
            "backup_email": "alice.backup@gmail.com",
        },
    )
    assert ok3 is True

    time.sleep(0.25)
    assert [c[0] for c in sent_calls] == [
        "alice@example.com",
        "alice.backup@gmail.com",
        "alice@example.com",
        "alice.backup@gmail.com",
    ]
