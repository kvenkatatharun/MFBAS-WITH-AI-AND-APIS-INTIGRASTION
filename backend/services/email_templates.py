"""
MFBAS Email Templates (Email-Safe Table HTML + Plain-Text Alternative)
- Strictly non-neon dark glass-inspired palette (#07050D bg, #2A1B4E->#6B4FBB header, #1A1230 card, #B9A7E8 borders, #F5F3FA text)
- Works across Gmail Web, Gmail Mobile, Outlook & Apple Mail (no backdrop-filter, no external images)
- Escapes all dynamic fields cleanly via html.escape
"""
from datetime import datetime, timedelta, timezone
import html
import math
import re
from string import Template
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from config import Config, get_band_bounds_by_name
from services.device import classify_device_from_headers, device_display_label


# Pre-built at module load once so send-time only substitutes $safe_title and $body_content
_EMAIL_SHELL_TEMPLATE = Template("""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <meta name="color-scheme" content="dark">
  <title>$safe_title</title>
</head>
<body style="margin:0;padding:24px 12px;background-color:#07050D;font-family:'Segoe UI',Arial,Helvetica,sans-serif;color:#F5F3FA;">
  <table role="presentation" width="100%" cellspacing="0" cellpadding="0" bgcolor="#07050D" style="background-color:#07050D;">
    <tr>
      <td align="center">
        <table role="presentation" width="100%" cellspacing="0" cellpadding="0" bgcolor="#1A1230" style="max-width:600px;background-color:#1A1230;border:1px solid #B9A7E8;border-radius:18px;overflow:hidden;">
          <tr>
            <td bgcolor="#2A1B4E" style="padding:26px 28px;background-color:#2A1B4E;background-image:linear-gradient(135deg,#2A1B4E,#6B4FBB);border-bottom:1px solid #B9A7E8;">
              <div style="font-size:22px;font-weight:800;letter-spacing:6px;color:#F5F3FA;text-transform:uppercase;margin-bottom:4px;">MFBAS</div>
              <div style="font-size:12px;letter-spacing:0.6px;color:#E5DFF5;">Multi-Factor Biometric Authentication System</div>
            </td>
          </tr>
          <tr>
            <td bgcolor="#1A1230" style="padding:26px 28px;background-color:#1A1230;">
              $body_content
            </td>
          </tr>
          <tr>
            <td bgcolor="#120C22" style="padding:16px 28px;background-color:#120C22;border-top:1px solid #3C2D66;font-size:11px;line-height:1.5;color:#B9A7E8;">
              This is an automated security message from MFBAS. Please do not reply.
            </td>
          </tr>
        </table>
      </td>
    </tr>
  </table>
</body>
</html>""")


def _resolve_tz(tz_name: str):
    """Resolves configured IANA timezone cleanly even on Windows without tzdata."""
    try:
        return ZoneInfo(tz_name)
    except (ZoneInfoNotFoundError, Exception):
        if tz_name in ("Asia/Kolkata", "Asia/Calcutta", "IST"):
            return timezone(timedelta(hours=5, minutes=30), name="IST")
        return timezone.utc


def format_timestamp_tz(dt: datetime | None = None, tz_name: str | None = None) -> str:
    """Formats datetime like '10 Dec 2026, 09:42 PM IST'."""
    target_tz = _resolve_tz((tz_name or Config.MAIL_TZ or "Asia/Kolkata").strip())
    moment = (dt or datetime.now(timezone.utc)).astimezone(target_tz)
    label = moment.tzname() or "IST"
    if label in ("India Standard Time", "+0530"):
        label = "IST"
    return moment.strftime(f"%d %b %Y, %I:%M %p {label}")


def parse_user_agent(ua: str | None) -> str:
    """Parses raw HTTP User-Agent string into readable 'Browser on OS'."""
    raw = (ua or "").strip()
    if not raw:
        return "Unknown browser on Unknown device"

    if "Edg/" in raw:
        browser = "Microsoft Edge"
    elif "OPR/" in raw or "Opera" in raw:
        browser = "Opera"
    elif "Chrome/" in raw and "Chromium" not in raw:
        browser = "Google Chrome"
    elif "Firefox/" in raw:
        browser = "Mozilla Firefox"
    elif "Safari/" in raw and "Chrome/" not in raw:
        browser = "Apple Safari"
    else:
        browser = "Web Browser"

    if "iPhone" in raw:
        os_name = "iPhone (iOS)"
    elif "iPad" in raw:
        os_name = "iPadOS"
    elif "Android" in raw:
        os_name = "Android"
    elif "Windows NT" in raw:
        os_name = "Windows"
    elif "Mac OS X" in raw or "Macintosh" in raw:
        os_name = "macOS"
    elif "Linux" in raw:
        os_name = "Linux"
    else:
        os_name = "Desktop"

    return f"{browser} on {os_name}"


def format_band_summary(band_name: str | None, band_start: int | None = None, band_end: int | None = None) -> str:
    """Formats band & speed range cleanly, e.g. 'Initiate, 75 to 80 WPM' or 'Phantom, 95+ WPM'."""
    name = (band_name or "Initiate").strip()
    if band_start is None:
        start_val, end_val = get_band_bounds_by_name(name)
        band_start = int(start_val)
        band_end = None if math.isinf(end_val) else int(end_val)

    if band_end is None:
        return f"{name}, {band_start}+ WPM"
    return f"{name}, {band_start} to {band_end} WPM"


def _esc(val: object) -> str:
    return html.escape(str(val if val is not None else ""), quote=True)


def _about_mfbas_html() -> str:
    bullets = [
        "MFBAS = Multi-Factor Biometric Authentication System.",
        "Three layers: Password, Keystroke Dynamics (your typing rhythm and speed), and Attribute-Based Access Control (ABAC).",
        "AI Risk Analysis and Malware Detection watch for threats.",
        "Your typing pattern is encrypted (AES-256-GCM). Your raw keystrokes and password are never emailed or stored in plain text.",
    ]
    items_html = "".join(
        f'<tr><td valign="top" style="padding:4px 8px 4px 0;color:#B9A7E8;font-size:13px;">&#8226;</td>'
        f'<td style="padding:4px 0;color:#E5DFF5;font-size:13px;line-height:1.5;">{_esc(line)}</td></tr>'
        for line in bullets
    )
    return (
        '<table role="presentation" width="100%" cellspacing="0" cellpadding="0" '
        'style="margin:18px 0 0 0;background-color:#130D24;border:1px solid #4A3880;border-radius:12px;">'
        '<tr><td style="padding:16px 18px;">'
        '<div style="font-size:11px;font-weight:700;letter-spacing:1.6px;text-transform:uppercase;color:#B9A7E8;margin-bottom:8px;">What is MFBAS</div>'
        f'<table role="presentation" width="100%" cellspacing="0" cellpadding="0">{items_html}</table>'
        '</td></tr></table>'
    )


def _about_mfbas_text() -> str:
    return (
        "What is MFBAS:\n"
        "- MFBAS = Multi-Factor Biometric Authentication System.\n"
        "- Three layers: Password, Keystroke Dynamics (your typing rhythm and speed), and Attribute-Based Access Control (ABAC).\n"
        "- AI Risk Analysis and Malware Detection watch for threats.\n"
        "- Your typing pattern is encrypted (AES-256-GCM). Your raw keystrokes and password are never emailed or stored in plain text."
    )


def render_email(
    title: str,
    blocks: list[dict],
    include_about: bool = True,
    show_dashboard_button: bool = True,
) -> tuple[str, str]:
    """
    Reusable glass-styled email base layout:
    - Table structure, max-width 600px, #07050D page background, #2A1B4E->#6B4FBB header, #1A1230 card
    - Block types supported: 'heading', 'paragraph', 'info_rows', 'badge', 'button', 'security_note', 'otp_code'
    Returns (html_body, plain_text_body).
    """
    dashboard_url = f"{Config.FRONTEND_URL}/auth/dashboard"
    rendered_blocks: list[str] = []
    text_parts: list[str] = ["MFBAS - Multi-Factor Biometric Authentication System", ""]

    for block in blocks:
        kind = block.get("type")
        if kind == "heading":
            txt = _esc(block["text"])
            rendered_blocks.append(
                f'<h1 style="margin:0 0 12px 0;font-size:21px;line-height:1.35;font-weight:700;color:#F5F3FA;">{txt}</h1>'
            )
            text_parts.append(str(block["text"]))
        elif kind == "paragraph":
            txt = _esc(block["text"])
            rendered_blocks.append(
                f'<p style="margin:0 0 14px 0;font-size:14px;line-height:1.6;color:#E5DFF5;">{txt}</p>'
            )
            text_parts.append(str(block["text"]))
        elif kind == "badge":
            lbl = _esc(block.get("label", "Band"))
            val = _esc(block["text"])
            rendered_blocks.append(
                '<table role="presentation" cellspacing="0" cellpadding="0" style="margin:10px 0 14px 0;">'
                '<tr><td style="padding:7px 14px;background-color:#2A1B4E;border:1px solid #B9A7E8;border-radius:999px;font-size:12px;font-weight:600;color:#F5F3FA;">'
                f'<span style="color:#B9A7E8;">{lbl}:</span> {val}'
                '</td></tr></table>'
            )
            text_parts.append(f"{block.get('label', 'Band')}: {block['text']}")
        elif kind == "info_rows":
            rows_html = ""
            for label, value in block.get("rows", []):
                rows_html += (
                    '<tr>'
                    f'<td style="padding:7px 10px 7px 0;font-size:12px;font-weight:600;color:#B9A7E8;border-bottom:1px solid #2F2352;width:36%;">{_esc(label)}</td>'
                    f'<td style="padding:7px 0;font-size:13px;color:#F5F3FA;border-bottom:1px solid #2F2352;">{_esc(value)}</td>'
                    '</tr>'
                )
                text_parts.append(f"- {label}: {value}")
            rendered_blocks.append(
                '<table role="presentation" width="100%" cellspacing="0" cellpadding="0" '
                'style="margin:12px 0 16px 0;background-color:#130D24;border:1px solid #533D8B;border-radius:12px;">'
                f'<tr><td style="padding:12px 16px;"><table role="presentation" width="100%" cellspacing="0" cellpadding="0">{rows_html}</table></td></tr>'
                '</table>'
            )
        elif kind == "tips_card":
            heading = _esc(block.get("title", "How to Lower Risk & Keep Your Data Safe"))
            items = block.get("items") or []
            li_html = "".join(
                f'<tr><td valign="top" style="padding:4px 8px 4px 0;color:#B9A7E8;font-size:13px;">&#10003;</td>'
                f'<td style="padding:4px 0;color:#F5F3FA;font-size:13px;line-height:1.5;">{_esc(it)}</td></tr>'
                for it in items
            )
            rendered_blocks.append(
                '<table role="presentation" width="100%" cellspacing="0" cellpadding="0" '
                'style="margin:14px 0 16px 0;background-color:#1A1230;border:1px solid #6B4FBB;border-radius:12px;">'
                '<tr><td style="padding:14px 16px;">'
                f'<div style="font-size:11px;font-weight:700;letter-spacing:1.4px;text-transform:uppercase;color:#B9A7E8;margin-bottom:8px;">{heading}</div>'
                f'<table role="presentation" width="100%" cellspacing="0" cellpadding="0">{li_html}</table>'
                '</td></tr></table>'
            )
            text_parts.append(f"\n{block.get('title', 'How to Lower Risk & Keep Your Data Safe')}:")
            for it in items:
                text_parts.append(f"* {it}")
        elif kind == "button":
            btn_label = _esc(block["text"])
            btn_url = _esc(block["url"])
            rendered_blocks.append(
                '<table role="presentation" cellspacing="0" cellpadding="0" border="0" style="margin:18px 0 12px 0;">'
                '<tr><td align="center" bgcolor="#6B4FBB" '
                'style="border-radius:12px;background-color:#6B4FBB;border:1px solid #B9A7E8;mso-padding-alt:12px 24px;">'
                f'<a href="{btn_url}" target="_blank" '
                'style="display:inline-block;min-width:160px;min-height:44px;line-height:44px;padding:0 24px;'
                'font-family:\'Segoe UI\',Arial,sans-serif;font-size:14px;font-weight:700;letter-spacing:0.4px;'
                f'color:#F5F3FA;text-decoration:none;text-align:center;">{btn_label}</a>'
                '</td></tr></table>'
            )
            text_parts.append(f"{block['text']}: {block['url']}")
        elif kind == "security_note":
            txt = _esc(block["text"])
            rendered_blocks.append(
                f'<p style="margin:14px 0 8px 0;font-size:13px;line-height:1.5;color:#B9A7E8;font-weight:600;">{txt}</p>'
            )
            text_parts.append(str(block["text"]))
        # OTP ZEN code card block (#1A1230 card with #B9A7E8 border and spaced digits)
        elif kind == "otp_code":
            spaced = _esc(" ".join(list(str(block["code"]).strip())))
            caption = _esc(block.get("caption", "One-Time Verification Code"))
            rendered_blocks.append(
                '<table role="presentation" width="100%" cellspacing="0" cellpadding="0" '
                'style="margin:16px 0 18px 0;background-color:#1A1230;border:1px solid #B9A7E8;border-radius:14px;">'
                '<tr><td align="center" style="padding:20px 16px;">'
                f'<div style="font-size:11px;font-weight:600;letter-spacing:1.4px;text-transform:uppercase;color:#B9A7E8;margin-bottom:8px;">{caption}</div>'
                f'<div style="font-size:32px;font-weight:800;letter-spacing:10px;color:#F5F3FA;font-family:\'Segoe UI\',Arial,monospace;">{spaced}</div>'
                '</td></tr></table>'
            )
            text_parts.append(f"{block.get('caption', 'Code')}: {spaced}")

    if include_about:
        rendered_blocks.append(_about_mfbas_html())
        text_parts.append("")
        text_parts.append(_about_mfbas_text())

    # Default bulletproof dashboard shortcut if caller did not already include Open Dashboard
    if show_dashboard_button and all(b.get("url") != dashboard_url for b in blocks if b.get("type") == "button"):
        rendered_blocks.append(
            '<table role="presentation" cellspacing="0" cellpadding="0" border="0" style="margin:20px 0 6px 0;">'
            '<tr><td align="center" bgcolor="#6B4FBB" '
            'style="border-radius:12px;background-color:#6B4FBB;border:1px solid #B9A7E8;mso-padding-alt:12px 24px;">'
            f'<a href="{_esc(dashboard_url)}" target="_blank" '
            'style="display:inline-block;min-width:160px;min-height:44px;line-height:44px;padding:0 24px;'
            'font-family:\'Segoe UI\',Arial,sans-serif;font-size:14px;font-weight:700;color:#F5F3FA;'
            'text-decoration:none;text-align:center;">Open Dashboard</a>'
            '</td></tr></table>'
        )
        text_parts.append(f"Open Dashboard: {dashboard_url}")

    text_parts.append("")
    text_parts.append("This is an automated security message from MFBAS. Please do not reply.")

    body_content = "\n".join(rendered_blocks)
    safe_title = _esc(title)
    html_out = _EMAIL_SHELL_TEMPLATE.substitute(safe_title=safe_title, body_content=body_content)

    # Clean blank lines in plain text
    plain_text = re.sub(r"\n{3,}", "\n\n", "\n".join(text_parts)).strip()
    return html_out, plain_text


def build_register_email(user: dict) -> tuple[str, str, str]:
    """Builds Subject, HTML, and Plain Text for Register Success notification (desktop or mobile otp_only)."""
    username = str(user.get("username") or "User")
    role = str(user.get("role") or "USER")
    enrollment_status = str(user.get("enrollment_status") or "full")
    timestamp_str = format_timestamp_tz(tz_name=Config.MAIL_TZ)

    subject = f"Welcome to MFBAS, {username}. Your profile is ready"
    if enrollment_status == "otp_only":
        blocks = [
            {"type": "heading", "text": f"Welcome to MFBAS, {username}"},
            {
                "type": "paragraph",
                "text": "Sign in with OTP ZEN. Add your Keystroke profile later from a desktop or laptop.",
            },
            {
                "type": "info_rows",
                "rows": [
                    ("Username", username),
                    ("Role", role),
                    ("Access Mode", "OTP ZEN (Keystroke pending desktop)"),
                    ("Registered At", timestamp_str),
                ],
            },
            {"type": "button", "text": "Open Dashboard", "url": f"{Config.FRONTEND_URL}/auth/dashboard"},
        ]
    else:
        band_summary = format_band_summary(user.get("tier"), user.get("band_start"), user.get("band_end"))
        blocks = [
            {"type": "heading", "text": f"Welcome to MFBAS, {username}"},
            {"type": "paragraph", "text": "Your biometric authentication profile has been enrolled and secured."},
            {"type": "badge", "label": "Locked Speed Band", "text": band_summary},
            {
                "type": "info_rows",
                "rows": [
                    ("Username", username),
                    ("Role", role),
                    ("Enrolled Band", band_summary),
                    ("Registered At", timestamp_str),
                ],
            },
            {"type": "button", "text": "Open Dashboard", "url": f"{Config.FRONTEND_URL}/auth/dashboard"},
        ]
    html_body, text_body = render_email(subject, blocks, include_about=True)
    return subject, html_body, text_body


def build_login_email(user: dict, ctx: dict | None = None) -> tuple[str, str, str]:
    """
    Builds Subject, HTML, and Plain Text for Login Success notification.
    - Shows single 'Locked Band' row (no duplicate badge/row)
    - Uses 'Verified by: Email OTP' for OTP ZEN (never claiming band verification)
    - Displays device class ('Mobile' | 'Tablet' | 'Desktop') alongside browser
    """
    info = ctx or {}
    username = str(user.get("username") or "User")
    timestamp_str = format_timestamp_tz(tz_name=Config.MAIL_TZ)
    ua_raw = info.get("user_agent")
    browser_os = parse_user_agent(ua_raw)
    device_cls = info.get("device_class") or classify_device_from_headers(ua_raw, hint=None)
    device_label = device_display_label(device_cls)
    device_browser = f"{device_label} - {browser_os}"
    ip_addr = str(info.get("ip") or "Unknown")

    if user.get("enrollment_status") == "otp_only" or user.get("tier") == "OTP Only":
        band_summary = "Not enrolled yet (Add on desktop)"
    else:
        band_summary = format_band_summary(user.get("tier"), info.get("band_start"), info.get("band_end"))

    auth_method = str(info.get("auth_method") or "keystroke")
    is_otp = auth_method == "otp_zen"
    method_label = "OTP ZEN" if is_otp else "Keystroke Analysis"
    verified_by = "Email OTP" if is_otp else "Keystroke Biometrics"
    summary_text = (
        "Your account passed MFBAS credential and Email OTP verification."
        if is_otp
        else "Your account passed MFBAS credential and keystroke biometric verification."
    )
    forgot_url = f"{Config.FRONTEND_URL}/auth/login?forgot=1"

    subject = f"Welcome back, {username}. Login at {timestamp_str}"
    rows = [
        ("Login Time", timestamp_str),
        ("Method", method_label),
        ("Verified by", verified_by),
        ("Device & Browser", device_browser),
        ("IP Address", ip_addr),
        ("Locked Band", band_summary),
    ]
    if info.get("via_backup"):
        rows.append(("Access Status", "Signed in with backup email"))
    if info.get("copy_notice"):
        rows.append(("Security Copy", str(info["copy_notice"])))

    blocks = [
        {"type": "heading", "text": f"Welcome back, {username}"},
        {"type": "paragraph", "text": summary_text},
    ]
    if info.get("via_backup"):
        blocks.append({"type": "badge", "label": "Login Alert", "text": "Signed in with backup email"})
    blocks.extend(
        [
            {"type": "info_rows", "rows": rows},
            {"type": "security_note", "text": "Wasn't you? Reset your password now."},
            {"type": "button", "text": "Reset Password", "url": forgot_url},
        ]
    )
    html_body, text_body = render_email(subject, blocks, include_about=True)
    return subject, html_body, text_body


def build_otp_email(user: dict, code: str, ctx: dict | None = None) -> tuple[str, str, str]:
    """Builds Subject, HTML, and Plain Text for the OTP ZEN 5-digit verification email."""
    info = ctx or {}
    username = str(user.get("username") or "User")
    timestamp_str = format_timestamp_tz(tz_name=Config.MAIL_TZ)
    ua_raw = info.get("user_agent")
    browser_os = parse_user_agent(ua_raw)
    device_cls = info.get("device_class") or classify_device_from_headers(ua_raw, hint=None)
    device_browser = f"{device_display_label(device_cls)} - {browser_os}"
    ip_addr = str(info.get("ip") or "Unknown")
    ttl_minutes = max(1, int(Config.OTP_TTL_SECONDS // 60))

    subject = "Your MFBAS verification code"
    otp_rows = [
        ("Request Time", timestamp_str),
        ("Device & Browser", device_browser),
        ("IP Address", ip_addr),
    ]
    if info.get("copy_notice"):
        otp_rows.append(("Security Copy", str(info["copy_notice"])))
    blocks = [
        {"type": "heading", "text": f"Hi {username},"},
        {"type": "otp_code", "caption": "OTP ZEN Verification Code", "code": code},
        {
            "type": "paragraph",
            "text": f"This code expires in {ttl_minutes} minutes. Use it once. Never share it.",
        },
        {"type": "info_rows", "rows": otp_rows},
        {
            "type": "security_note",
            "text": "Did not request this? Ignore this email and reset your password.",
        },
        {"type": "button", "text": "Reset Password", "url": f"{Config.FRONTEND_URL}/auth/login?forgot=1"},
    ]
    html_body, text_body = render_email(
        subject,
        blocks,
        include_about=False,
        show_dashboard_button=False,
    )
    return subject, html_body, text_body


def build_forgot_password_email(
    reset_url: str,
    copy_notice: str | None = None,
) -> tuple[str, str, str]:
    """Restyles the existing forgot-password email using the shared MFBAS render_email template."""
    subject = "MFBAS - Password Reset Request"
    blocks = [
        {"type": "heading", "text": "Reset your account password"},
        {
            "type": "paragraph",
            "text": "We received a request to reset your MFBAS password. Click below to create a new password, then sign in with your keystroke rhythm or OTP ZEN.",
        },
        {"type": "button", "text": "Create new password", "url": reset_url},
        {
            "type": "security_note",
            "text": f"This link expires in {Config.RESET_TOKEN_TTL_MINUTES} minutes and can only be used once. If you didn't request this, safely ignore it.",
        },
    ]
    if copy_notice:
        blocks.append({"type": "paragraph", "text": str(copy_notice)})
    html_body, text_body = render_email(subject, blocks, include_about=False)
    return subject, html_body, text_body


def build_account_deleted_email(user: dict, ctx: dict | None = None) -> tuple[str, str, str]:
    """Optional confirmation sent after account deletion completes cleanly."""
    info = ctx or {}
    username = str(user.get("username") or "User")
    timestamp_str = format_timestamp_tz(tz_name=Config.MAIL_TZ)
    subject = f"MFBAS account deleted: {username}"
    blocks = [
        {"type": "heading", "text": f"Account deleted for {username}"},
        {"type": "paragraph", "text": "Your MFBAS profile, encrypted keystroke template, audit logs, and login credentials have been permanently removed."},
        {
            "type": "info_rows",
            "rows": [
                ("Account", username),
                ("Deleted At", timestamp_str),
                ("IP Address", str(info.get("ip") or "Unknown")),
            ],
        },
        {"type": "security_note", "text": "If you did not perform this deletion, contact support immediately."},
    ]
    html_body, text_body = render_email(subject, blocks, include_about=False)
    return subject, html_body, text_body


def build_keystroke_reset_email(user: dict, ctx: dict | None = None) -> tuple[str, str, str]:
    """Optional confirmation sent after Dashboard 3-round keystroke reset completes."""
    info = ctx or {}
    username = str(user.get("username") or "User")
    timestamp_str = format_timestamp_tz(tz_name=Config.MAIL_TZ)
    band_summary = format_band_summary(
        info.get("tier") or user.get("tier"),
        info.get("band_start"),
        info.get("band_end"),
    )
    subject = f"MFBAS keystroke profile updated: {username}"
    reset_rows = [
        ("Updated At", timestamp_str),
        ("Enrolled Speed", f"{info.get('enrolled_wpm', '—')} WPM"),
        ("IP Address", str(info.get("ip") or "Unknown")),
    ]
    if info.get("copy_notice"):
        reset_rows.append(("Security Copy", str(info["copy_notice"])))
    blocks = [
        {"type": "heading", "text": f"Keystroke pattern updated for {username}"},
        {"type": "paragraph", "text": "A fresh 3-round biometric enrollment updated your encrypted keystroke template and locked speed band."},
        {"type": "badge", "label": "New Locked Band", "text": band_summary},
        {"type": "info_rows", "rows": reset_rows},
        {"type": "security_note", "text": "Wasn't you? Reset your password now."},
        {"type": "button", "text": "Open Dashboard", "url": f"{Config.FRONTEND_URL}/auth/dashboard"},
    ]
    html_body, text_body = render_email(subject, blocks, include_about=True)
    return subject, html_body, text_body


def build_password_changed_email(user: dict, ctx: dict | None = None) -> tuple[str, str, str]:
    """Optional confirmation sent after password reset succeeds."""
    info = ctx or {}
    username = str(user.get("username") or "User")
    timestamp_str = format_timestamp_tz(tz_name=Config.MAIL_TZ)
    subject = f"MFBAS password changed: {username}"
    pw_rows = [
        ("Account", username),
        ("Changed At", timestamp_str),
        ("IP Address", str(info.get("ip") or "Unknown")),
    ]
    if info.get("copy_notice"):
        pw_rows.append(("Security Copy", str(info["copy_notice"])))
    blocks = [
        {"type": "heading", "text": f"Password changed for {username}"},
        {"type": "paragraph", "text": "Your MFBAS password was updated and all prior sessions were signed out."},
        {"type": "info_rows", "rows": pw_rows},
        {"type": "security_note", "text": "Wasn't you? Reset your password now."},
        {"type": "button", "text": "Sign In", "url": f"{Config.FRONTEND_URL}/auth/login"},
    ]
    html_body, text_body = render_email(subject, blocks, include_about=False)
    return subject, html_body, text_body


def build_profile_updated_email(user: dict, changed_fields: list[str], ctx: dict | None = None) -> tuple[str, str, str]:
    """Confirmation sent when Edit Profile metadata (username, display name, bio) changes."""
    info = ctx or {}
    username = str(user.get("username") or "User")
    timestamp_str = format_timestamp_tz(tz_name=Config.MAIL_TZ)
    fields_text = ", ".join(changed_fields) if changed_fields else "Profile details"
    subject = f"MFBAS profile updated: {username}"
    blocks = [
        {"type": "heading", "text": f"Profile updated for {username}"},
        {"type": "paragraph", "text": "Your MFBAS profile metadata was updated from your Dashboard."},
        {
            "type": "info_rows",
            "rows": [
                ("Username", username),
                ("Updated Fields", fields_text),
                ("Updated At", timestamp_str),
                ("IP Address", str(info.get("ip") or "Unknown")),
            ],
        },
        {"type": "security_note", "text": "Wasn't you? Reset your password immediately."},
        {"type": "button", "text": "Open Dashboard", "url": f"{Config.FRONTEND_URL}/auth/dashboard"},
    ]
    html_body, text_body = render_email(subject, blocks, include_about=False)
    return subject, html_body, text_body


def build_email_change_otp_email(user: dict, code: str, new_email: str, ctx: dict | None = None) -> tuple[str, str, str]:
    """OTP ZEN verification code sent to the NEW email address during email change."""
    info = ctx or {}
    username = str(user.get("username") or "User")
    timestamp_str = format_timestamp_tz(tz_name=Config.MAIL_TZ)
    ttl_minutes = max(1, int(Config.OTP_TTL_SECONDS // 60))
    subject = "Verify your new MFBAS email address"
    blocks = [
        {"type": "heading", "text": f"Hi {username}, confirm your new email"},
        {"type": "otp_code", "caption": "Email Change Verification Code", "code": code},
        {
            "type": "paragraph",
            "text": f"Enter this 5-digit code to move your MFBAS account to {new_email}. Expires in {ttl_minutes} minutes.",
        },
        {
            "type": "info_rows",
            "rows": [
                ("Requested At", timestamp_str),
                ("New Email", new_email),
                ("IP Address", str(info.get("ip") or "Unknown")),
            ],
        },
        {"type": "security_note", "text": "Did not request an email change? Ignore this message."},
    ]
    html_body, text_body = render_email(subject, blocks, include_about=False, show_dashboard_button=False)
    return subject, html_body, text_body


def build_email_change_notice_email(user: dict, old_email: str, new_email: str, ctx: dict | None = None) -> tuple[str, str, str]:
    """Security notice sent to the OLD email address after verified email change completes."""
    info = ctx or {}
    username = str(user.get("username") or "User")
    timestamp_str = format_timestamp_tz(tz_name=Config.MAIL_TZ)
    subject = f"MFBAS security alert: email changed for {username}"
    blocks = [
        {"type": "heading", "text": "Your MFBAS email address was changed"},
        {"type": "paragraph", "text": "Your verified email address has been updated following OTP confirmation."},
        {
            "type": "info_rows",
            "rows": [
                ("Account", username),
                ("Previous Email", old_email),
                ("New Email", new_email),
                ("Changed At", timestamp_str),
                ("IP Address", str(info.get("ip") or "Unknown")),
            ],
        },
        {"type": "security_note", "text": "Wasn't you? Secure your account immediately via Reset Password."},
        {"type": "button", "text": "Reset Password", "url": f"{Config.FRONTEND_URL}/auth/login?forgot=1"},
    ]
    html_body, text_body = render_email(subject, blocks, include_about=False, show_dashboard_button=False)
    return subject, html_body, text_body


def build_lockdown_email(user: dict, ctx: dict | None = None) -> tuple[str, str, str]:
    """
    Purple MFBAS base template with a deep red security alert accent:
    - Sent asynchronously when 8 post-password Keystroke failures or 1 wrong OTP ZEN triggers lockdown
    - Contains two min-44px bulletproof table buttons ([ IT'S ME ] violet, [ NO, NOT ME ] muted red)
    - Uses FRONTEND_URL links exclusively; escapes all dynamic values; zero passwords/codes/timings
    """
    info = ctx or {}
    username = str(user.get("username") or "User")
    timestamp_str = format_timestamp_tz(tz_name=Config.MAIL_TZ)
    ua_raw = info.get("user_agent")
    browser_os = parse_user_agent(ua_raw)
    device_cls = info.get("device_class") or classify_device_from_headers(ua_raw, hint=None)
    device_browser = f"{device_display_label(device_cls)} - {browser_os}"
    ip_addr = str(info.get("ip") or "Unknown")
    gateway_label = "OTP ZEN" if info.get("gateway") == "otp_zen" else "Keystroke Analysis"

    its_me_url = str(info.get("its_me_url") or f"{Config.FRONTEND_URL}/auth/login")
    not_me_url = str(info.get("not_me_url") or f"{Config.FRONTEND_URL}/auth/login?forgot=1")

    subject = "Security alert: too many login attempts on your MFBAS account"

    body_html = f"""
      <table role="presentation" width="100%" cellspacing="0" cellpadding="0"
        style="margin:0 0 16px 0;background-color:#2C0A14;border:1px solid #B54A5B;border-radius:12px;">
        <tr>
          <td style="padding:14px 16px;">
            <div style="font-size:11px;font-weight:700;letter-spacing:1.8px;text-transform:uppercase;color:#F0A3B0;margin-bottom:4px;">
              SECURITY LOCKDOWN TRIGGERED
            </div>
            <h1 style="margin:0 0 8px 0;font-size:20px;line-height:1.35;font-weight:700;color:#F5F3FA;">
              Hi {_esc(username)}, protect your Dashboard
            </h1>
            <p style="margin:0;font-size:14px;line-height:1.6;color:#F2DCE2;">
              Your account has too many login attempts to the Dashboard. For your protection, it is locked for 2 minutes.
            </p>
          </td>
        </tr>
      </table>

      <table role="presentation" width="100%" cellspacing="0" cellpadding="0"
        style="margin:0 0 18px 0;background-color:#130D24;border:1px solid #533D8B;border-radius:12px;">
        <tr>
          <td style="padding:12px 16px;">
            <table role="presentation" width="100%" cellspacing="0" cellpadding="0">
              <tr>
                <td style="padding:7px 10px 7px 0;font-size:12px;font-weight:600;color:#B9A7E8;border-bottom:1px solid #2F2352;width:36%;">Alert Time</td>
                <td style="padding:7px 0;font-size:13px;color:#F5F3FA;border-bottom:1px solid #2F2352;">{_esc(timestamp_str)}</td>
              </tr>
              <tr>
                <td style="padding:7px 10px 7px 0;font-size:12px;font-weight:600;color:#B9A7E8;border-bottom:1px solid #2F2352;width:36%;">Gateway</td>
                <td style="padding:7px 0;font-size:13px;color:#F5F3FA;border-bottom:1px solid #2F2352;">{_esc(gateway_label)}</td>
              </tr>
              <tr>
                <td style="padding:7px 10px 7px 0;font-size:12px;font-weight:600;color:#B9A7E8;border-bottom:1px solid #2F2352;width:36%;">Device &amp; Browser</td>
                <td style="padding:7px 0;font-size:13px;color:#F5F3FA;border-bottom:1px solid #2F2352;">{_esc(device_browser)}</td>
              </tr>
              <tr>
                <td style="padding:7px 10px 7px 0;font-size:12px;font-weight:600;color:#B9A7E8;width:36%;">IP Address</td>
                <td style="padding:7px 0;font-size:13px;color:#F5F3FA;">{_esc(ip_addr)}</td>
              </tr>
              {f'<tr><td style="padding:7px 10px 7px 0;font-size:12px;font-weight:600;color:#B9A7E8;border-top:1px solid #2F2352;width:36%;">Dual Alert</td><td style="padding:7px 0;font-size:13px;color:#F5F3FA;border-top:1px solid #2F2352;">{_esc(str(info.get("copy_notice")))}</td></tr>' if info.get("copy_notice") else ''}
            </table>
          </td>
        </tr>
      </table>

      <table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="margin:6px 0 14px 0;">
        <tr>
          <td align="left" valign="top" style="padding:0 8px 10px 0;">
            <table role="presentation" cellspacing="0" cellpadding="0" border="0">
              <tr>
                <td align="center" bgcolor="#6B4FBB"
                  style="border-radius:12px;background-color:#6B4FBB;border:1px solid #B9A7E8;mso-padding-alt:12px 22px;">
                  <a href="{_esc(its_me_url)}" target="_blank"
                    style="display:inline-block;min-width:156px;min-height:44px;line-height:44px;padding:0 22px;font-family:'Segoe UI',Arial,sans-serif;font-size:14px;font-weight:700;letter-spacing:0.6px;color:#F5F3FA;text-decoration:none;text-align:center;">
                    IT'S ME
                  </a>
                </td>
              </tr>
            </table>
          </td>
          <td align="left" valign="top" style="padding:0 0 10px 0;">
            <table role="presentation" cellspacing="0" cellpadding="0" border="0">
              <tr>
                <td align="center" bgcolor="#8E293D"
                  style="border-radius:12px;background-color:#8E293D;border:1px solid #E39BB8;mso-padding-alt:12px 22px;">
                  <a href="{_esc(not_me_url)}" target="_blank"
                    style="display:inline-block;min-width:156px;min-height:44px;line-height:44px;padding:0 22px;font-family:'Segoe UI',Arial,sans-serif;font-size:14px;font-weight:700;letter-spacing:0.6px;color:#F5F3FA;text-decoration:none;text-align:center;">
                    NO, NOT ME
                  </a>
                </td>
              </tr>
            </table>
          </td>
        </tr>
      </table>

      <p style="margin:6px 0 0 0;font-size:13px;line-height:1.55;color:#E5DFF5;">
        If you do nothing, the lock ends in 2 minutes. If this was not you, choose NOT ME and reset your password.
      </p>
    """

    html_body = _EMAIL_SHELL_TEMPLATE.substitute(
        safe_title=_esc(subject),
        body_content=body_html,
    )
    text_body = "\n".join(
        [
            "MFBAS - Multi-Factor Biometric Authentication System",
            "",
            subject,
            "Your account has too many login attempts to the Dashboard. For your protection, it is locked for 2 minutes.",
            "",
            f"- Alert Time: {timestamp_str}",
            f"- Gateway: {gateway_label}",
            f"- Device & Browser: {device_browser}",
            f"- IP Address: {ip_addr}",
            "",
            f"IT'S ME (clear lock): {its_me_url}",
            f"NO, NOT ME (extend 5 min & reset password): {not_me_url}",
            "",
            "If you do nothing, the lock ends in 2 minutes. If this was not you, choose NOT ME and reset your password.",
            "",
            "This is an automated security message from MFBAS. Please do not reply.",
        ]
    )
    return subject, html_body, text_body


def build_sub_account_created_email(
    sub_user: dict, main_user: dict, ctx: dict | None = None
) -> tuple[str, str, str]:
    """
    Purple MFBAS template sent to a newly created sub account email:
    - States creator main username and OTP ZEN sign-in guidance
    - Includes 'I did not expect this' button linking to the forgot-password flow
    - Never includes passwords, tokens, or secret keys
    """
    info = ctx or {}
    sub_username = str(sub_user.get("username") or "User")
    sub_role = str(sub_user.get("role") or "USER")
    main_username = str(main_user.get("username") or "Main Account")
    timestamp_str = format_timestamp_tz(tz_name=Config.MAIL_TZ)
    forgot_url = f"{Config.FRONTEND_URL}/auth/login?forgot=1"

    subject = "A MFBAS account was created for you"
    blocks = [
        {"type": "heading", "text": f"Hi {sub_username}, your MFBAS sub account is ready"},
        {
            "type": "paragraph",
            "text": (
                f"Created by {main_username}. Sign in with your email, password and OTP ZEN. "
                "Add your Keystroke profile later from a desktop or laptop."
            ),
        },
        {
            "type": "info_rows",
            "rows": [
                ("Sub Account", sub_username),
                ("Role", sub_role),
                ("Linked Main Account", main_username),
                ("Sign-In Mode", "Email + Password + OTP ZEN"),
                ("Created At", timestamp_str),
                ("Request IP", str(info.get("ip") or "Unknown")),
            ],
        },
        {
            "type": "security_note",
            "text": "I did not expect this? Secure your email access or reset the password right away.",
        },
        {"type": "button", "text": "I did not expect this", "url": forgot_url},
    ]
    html_body, text_body = render_email(subject, blocks, include_about=True, show_dashboard_button=True)
    return subject, html_body, text_body


def build_sub_account_added_notice_email(
    main_user: dict, sub_user: dict, ctx: dict | None = None
) -> tuple[str, str, str]:
    """Notification sent to the MAIN account email whenever a linked sub account is added."""
    info = ctx or {}
    main_username = str(main_user.get("username") or "User")
    sub_username = str(sub_user.get("username") or "Sub Account")
    sub_role = str(sub_user.get("role") or "USER")
    timestamp_str = format_timestamp_tz(tz_name=Config.MAIL_TZ)
    browser_os = parse_user_agent(info.get("user_agent"))
    device_cls = info.get("device_class") or classify_device_from_headers(info.get("user_agent"), hint=None)
    device_browser = f"{device_display_label(device_cls)} - {browser_os}"

    subject = f"A sub account {sub_username} was added"
    blocks = [
        {"type": "heading", "text": f"A sub account {sub_username} was added"},
        {
            "type": "paragraph",
            "text": f"Hi {main_username}, a new sub account ({sub_username}) is now linked to your MFBAS main account.",
        },
        {
            "type": "info_rows",
            "rows": [
                ("Sub Account Username", sub_username),
                ("Assigned Role", sub_role),
                ("Auth Method", "OTP ZEN (Keystroke pending desktop)"),
                ("Added At", timestamp_str),
                ("Device & Browser", device_browser),
                ("IP Address", str(info.get("ip") or "Unknown")),
            ],
        },
        {
            "type": "security_note",
            "text": "Wasn't you? Open Dashboard Accounts to remove this sub account and reset your password.",
        },
    ]
    html_body, text_body = render_email(subject, blocks, include_about=False, show_dashboard_button=True)
    return subject, html_body, text_body


def build_sub_account_deleted_notice_email(
    sub_user: dict, main_username: str, ctx: dict | None = None
) -> tuple[str, str, str]:
    """Notice sent to a sub account before removal (either direct remove or main cascade delete)."""
    info = ctx or {}
    sub_username = str(sub_user.get("username") or "User")
    timestamp_str = format_timestamp_tz(tz_name=Config.MAIL_TZ)

    subject = f"MFBAS sub account removed: {sub_username}"
    blocks = [
        {"type": "heading", "text": f"Sub account {sub_username} removed"},
        {
            "type": "paragraph",
            "text": (
                f"Your MFBAS sub account linked to {main_username} has been permanently deleted "
                "along with its biometric templates, avatar, OTP codes, and login history."
            ),
        },
        {
            "type": "info_rows",
            "rows": [
                ("Sub Account", sub_username),
                ("Main Account", str(main_username or "Main Account")),
                ("Removed At", timestamp_str),
                ("IP Address", str(info.get("ip") or "Unknown")),
            ],
        },
        {"type": "security_note", "text": "If this deletion was unexpected, contact your account administrator."},
    ]
    html_body, text_body = render_email(subject, blocks, include_about=False, show_dashboard_button=False)
    return subject, html_body, text_body


def build_recovery_code_email(
    user: dict,
    code: str,
    masked_target: str,
    purpose: str = "add",
    ctx: dict | None = None,
) -> tuple[str, str, str]:
    """5-digit Backup Recovery confirmation email for add/change/remove (10-min TTL)."""
    info = ctx or {}
    username = str(user.get("username") or "User")
    timestamp_str = format_timestamp_tz(tz_name=Config.MAIL_TZ)
    ua_raw = info.get("user_agent")
    browser_os = parse_user_agent(ua_raw)
    device_cls = info.get("device_class") or classify_device_from_headers(ua_raw, hint=None)
    device_browser = f"{device_display_label(device_cls)} - {browser_os}"
    ip_addr = str(info.get("ip") or "Unknown")
    ttl_minutes = max(1, int(Config.BACKUP_CODE_TTL_SECONDS // 60))

    if purpose == "remove":
        subject = "Confirm removal of your MFBAS backup recovery email"
        heading = f"Confirm backup email removal for {username}"
        desc = (
            f"Enter this {Config.BACKUP_CODE_LENGTH}-digit code to permanently remove your backup recovery email "
            f"({masked_target}). Never share this code."
        )
        caption = "Backup Removal Confirmation Code"
    elif purpose == "change":
        subject = "Verify your new MFBAS backup recovery email"
        heading = f"Verify your new backup email for {username}"
        desc = (
            f"Enter this {Config.BACKUP_CODE_LENGTH}-digit code to update your backup recovery access to "
            f"{masked_target}. OTPs and security alerts will also be sent here."
        )
        caption = "Backup Recovery Verification Code"
    else:
        subject = "Verify your MFBAS backup recovery email"
        heading = f"Verify backup access for {username}"
        desc = (
            f"Enter this {Config.BACKUP_CODE_LENGTH}-digit code to bind {masked_target} as your backup recovery email. "
            "Once active, you can log in with this address and receive security alerts."
        )
        caption = "Backup Recovery Verification Code"

    blocks = [
        {"type": "heading", "text": heading},
        {"type": "otp_code", "caption": caption, "code": code},
        {"type": "paragraph", "text": f"{desc} Expires in {ttl_minutes} minutes."},
        {
            "type": "info_rows",
            "rows": [
                ("Request Time", timestamp_str),
                ("Target Address", masked_target),
                ("Device & Browser", device_browser),
                ("IP Address", ip_addr),
            ],
        },
        {
            "type": "security_note",
            "text": "Did not request this backup email action? Ignore it and reset your password immediately.",
        },
        {"type": "button", "text": "Reset Password", "url": f"{Config.FRONTEND_URL}/auth/login?forgot=1"},
    ]
    html_body, text_body = render_email(subject, blocks, include_about=False, show_dashboard_button=False)
    return subject, html_body, text_body


def build_recovery_status_alert_email(
    user: dict,
    event_type: str,
    masked_backup: str | None = None,
    masked_other: str | None = None,
    ctx: dict | None = None,
) -> tuple[str, str, str]:
    """Dual-inbox security alert whenever a backup recovery email is verified, changed, or removed."""
    info = ctx or {}
    username = str(user.get("username") or "User")
    timestamp_str = format_timestamp_tz(tz_name=Config.MAIL_TZ)
    ip_addr = str(info.get("ip") or "Unknown")
    ua_raw = info.get("user_agent")
    browser_os = parse_user_agent(ua_raw)
    device_cls = info.get("device_class") or classify_device_from_headers(ua_raw, hint=None)
    device_browser = f"{device_display_label(device_cls)} - {browser_os}"

    if event_type == "removed":
        subject = f"MFBAS security alert: backup email removed for {username}"
        heading = "Backup recovery email removed"
        desc = f"Your verified backup email ({masked_backup or 'removed'}) was removed from your MFBAS account."
    elif event_type == "changed":
        subject = f"MFBAS security alert: backup email changed for {username}"
        heading = "Backup recovery email changed"
        desc = f"Your MFBAS backup recovery email was updated to {masked_backup or 'your new backup address'}."
    else:
        subject = f"MFBAS security alert: backup recovery email active for {username}"
        heading = "Backup recovery email active"
        desc = (
            f"Your backup recovery email ({masked_backup or 'backup'}) is verified and active. "
            "This email can now be used to log in as backup and receive OTPs and security alerts."
        )

    rows = [
        ("Account", username),
        ("Updated At", timestamp_str),
        ("Device & Browser", device_browser),
        ("IP Address", ip_addr),
    ]
    if masked_other:
        rows.append(("Linked Inbox", masked_other))

    blocks = [
        {"type": "heading", "text": heading},
        {"type": "paragraph", "text": desc},
        {"type": "info_rows", "rows": rows},
        {"type": "security_note", "text": "Wasn't you? Reset your password and secure your account immediately."},
        {"type": "button", "text": "Reset Password", "url": f"{Config.FRONTEND_URL}/auth/login?forgot=1"},
    ]
    html_body, text_body = render_email(subject, blocks, include_about=False, show_dashboard_button=True)
    return subject, html_body, text_body


def build_risk_lockdown_email(user: dict, ctx: dict | None = None) -> tuple[str, str, str]:
    """
    Critical Risk Lockdown security alert sent to primary & verified backup inboxes
    when an account reaches score >= 80 and enters the 3-hour server-enforced lockdown.
    Notice: IT'S ME cannot unlock a critical risk lockdown; the email directs to Reset Password.
    """
    info = ctx or {}
    username = str(user.get("username") or "User")
    timestamp_str = format_timestamp_tz(tz_name=Config.MAIL_TZ)
    ua_raw = info.get("user_agent")
    browser_os = parse_user_agent(ua_raw)
    device_cls = info.get("device_class") or classify_device_from_headers(ua_raw, hint=None)
    device_browser = f"{device_display_label(device_cls)} - {browser_os}"
    ip_addr = str(info.get("ip") or "Unknown")
    risk_score = info.get("risk_score", 80)
    hours_label = max(1, round(int(Config.RISK_LOCKDOWN_SECONDS) / 3600))
    reason_label = str(info.get("reason_label") or "Critical risk score threshold reached")
    forgot_url = f"{Config.FRONTEND_URL}/auth/login?forgot=1"

    subject = f"CRITICAL SECURITY LOCKDOWN: {username} ({hours_label}-hour protection)"
    rows = [
        ("Alert Time", timestamp_str),
        ("Risk Score", f"{risk_score} / 100 (CRITICAL)"),
        ("Trigger", reason_label),
        ("Duration", f"{hours_label} hours (auto-resets to {int(Config.RISK_POST_LOCKDOWN_SCORE)})"),
        ("Device & Browser", device_browser),
        ("IP Address", ip_addr),
    ]
    if info.get("copy_notice"):
        rows.append(("Dual Alert", str(info["copy_notice"])))

    blocks = [
        {"type": "heading", "text": f"Critical Risk Lockdown Activated for {username}"},
        {
            "type": "paragraph",
            "text": (
                f"Your MFBAS Risk Analysis Engine detected high-severity security activity ({reason_label}). "
                f"All active sessions were signed out and the account is locked for {hours_label} hours."
            ),
        },
        {"type": "info_rows", "rows": rows},
        {
            "type": "security_note",
            "text": "Critical risk lockdowns cannot be cleared early via IT'S ME links. If this was unexpected, reset your password.",
        },
        {"type": "button", "text": "Reset Password", "url": forgot_url},
    ]
    html_body, text_body = render_email(subject, blocks, include_about=True, show_dashboard_button=False)
    return subject, html_body, text_body


def build_risk_increase_email(user: dict, ctx: dict | None = None) -> tuple[str, str, str]:
    """
    Friendly MFBAS Risk Security Report sent when an account's risk score increases:
    - Shows sanitized score, band, points added, trigger summary, device & time
    - Provides clear, friendly steps to recover score via clean logins & protect data safely
    """
    info = ctx or {}
    username = str(user.get("username") or "User")
    role = str(user.get("role") or "USER").upper()
    timestamp_str = format_timestamp_tz(tz_name=Config.MAIL_TZ)
    ua_raw = info.get("user_agent")
    browser_os = parse_user_agent(ua_raw)
    device_cls = info.get("device_class") or classify_device_from_headers(ua_raw, hint=None)
    device_browser = f"{device_display_label(device_cls)} - {browser_os}"
    ip_addr = str(info.get("ip") or "Unknown")

    score_int = int(round(float(info.get("score", 0) or 0)))
    delta = float(info.get("delta", 0) or 0)
    delta_str = f"+{int(delta) if delta.is_integer() else round(delta, 1)} pts"
    band = str(info.get("band") or "MODERATE").upper()
    prev_band = str(info.get("previous_band") or "").upper()
    reason_label = str(info.get("reason_label") or "Unusual authentication or Vault security event")
    source_name = str(info.get("source") or "risk").upper()

    risk_url = f"{Config.FRONTEND_URL}/auth/dashboard/risk"
    forgot_url = f"{Config.FRONTEND_URL}/auth/login?forgot=1"

    subject = f"MFBAS Risk Report: Score increased to {score_int}/100 ({band})"
    score_display = (
        f"{score_int} / 100 ({prev_band} -> {band})"
        if prev_band and prev_band != band
        else f"{score_int} / 100 ({band})"
    )

    rows = [
        ("Report Time", timestamp_str),
        ("Account", f"{username} ({role})"),
        ("Current Risk Score", score_display),
        ("Score Change", delta_str),
        ("Detected Trigger", f"[{source_name}] {reason_label}"),
        ("Device & Browser", device_browser),
        ("IP Address", ip_addr),
    ]
    if info.get("copy_notice"):
        rows.append(("Dual Alert", str(info["copy_notice"])))

    friendly_tips = [
        "Complete clean logins normally: verified Keystroke logins recover -7 pts (-2 biometric + -5 login) and OTP ZEN logins recover -8 pts (-3 OTP + -5 login), plus -1 pt on trusted devices (up to -15 pts per 24 hours).",
        "Keep your File Vault clean: upload only trusted, malware-free files (-0.5 pt per clean ClamAV scan & authorized Vault action, up to -3 pts/day) and avoid repeated blocked uploads.",
        "Keep your data & credentials safe: never share your password or OTP codes, keep a verified Backup Gmail active in your Dashboard, and review recent login activity if this attempt looks unfamiliar.",
        "Passive recovery: every 24 hours of quiet, normal activity automatically cools regular risk by -3 pts (confirmed malware penalties cool gradually with a 7-day half-life).",
    ]

    blocks = [
        {"type": "heading", "text": f"Security Risk Report for {username}"},
        {
            "type": "paragraph",
            "text": (
                f"Your MFBAS Risk Analysis Engine recorded a {delta_str} increase ({reason_label}), "
                f"bringing your live score to {score_int}/100 ({band}). Here is a friendly summary of how "
                "to bring your score back down and keep your account and files safe."
            ),
        },
        {"type": "badge", "label": "Risk Status", "text": f"{score_int}/100 · {band}"},
        {"type": "info_rows", "rows": rows},
        {"type": "tips_card", "title": "How to Solve & Lower Your Risk Score", "items": friendly_tips},
        {"type": "button", "text": "Open Risk Analysis", "url": risk_url},
        {
            "type": "security_note",
            "text": f"Did you not recognize this activity? Protect your account now via Reset Password: {forgot_url}",
        },
    ]
    html_body, text_body = render_email(subject, blocks, include_about=True, show_dashboard_button=True)
    return subject, html_body, text_body


def build_mail_test_email(user: dict) -> tuple[str, str, str]:
    """Builds a live Gmail verification report triggered cleanly from Dashboard / Risk Analysis."""
    username = str(user.get("username") or "User")
    timestamp_str = format_timestamp_tz(tz_name=Config.MAIL_TZ)
    subject = f"MFBAS Gmail Service Verified ({username})"
    blocks = [
        {"type": "heading", "text": f"Gmail Delivery Confirmed for {username}"},
        {
            "type": "paragraph",
            "text": (
                "Your MFBAS Gmail security notification service is active and working normally. "
                "Security alerts, OTP ZEN codes, and Risk Analysis Reports will arrive here."
            ),
        },
        {
            "type": "info_rows",
            "rows": [
                ("Verified At", timestamp_str),
                ("Transport", str(Config.MAIL_TRANSPORT or "smtp").upper()),
                ("Risk Reports", "Enabled" if Config.NOTIFY_ON_RISK_INCREASE else "Disabled"),
            ],
        },
        {
            "type": "tips_card",
            "title": "Keep Your Account & Data Safe",
            "items": [
                "Complete logins naturally to earn up to -15 recovery points per 24 hours.",
                "Always keep a verified Backup Recovery Gmail enabled in your Dashboard.",
                "Store documents through File Vault's 6-policy ClamAV & ABAC pipeline.",
            ],
        },
    ]
    html_body, text_body = render_email(subject, blocks, include_about=True, show_dashboard_button=True)
    return subject, html_body, text_body
