"""
Gmail Password Reset Email Service
Supports both:
1) Gmail SMTP with App Password (default: MAIL_TRANSPORT=smtp)
2) Gmail REST API with OAuth2 Refresh Token (MAIL_TRANSPORT=gmail_api)
Never logs raw reset tokens or passwords.
"""
import base64
import json
import smtplib
import ssl
import urllib.parse
import urllib.request
from email.message import EmailMessage

from config import Config


def _build_reset_html(reset_url: str) -> str:
    """Clean inline-CSS HTML email matching MFBAS purple/white/black aesthetic."""
    return f"""<!DOCTYPE html>
<html lang="en">
<head><meta charset="UTF-8"><title>MFBAS Password Reset</title></head>
<body style="margin:0;padding:32px 16px;background-color:#07050D;font-family:Arial,Helvetica,sans-serif;color:#F5F3FA;">
  <table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="max-width:540px;margin:0 auto;background:linear-gradient(145deg,#1D1338,#0E0A1B);border:1px solid #4A3880;border-radius:18px;padding:32px;">
    <tr>
      <td>
        <div style="font-size:13px;letter-spacing:4px;font-weight:700;color:#B9A7E8;text-transform:uppercase;margin-bottom:8px;">
          MFBAS SECURITY
        </div>
        <h1 style="margin:0 0 14px;font-size:22px;line-height:1.3;color:#F5F3FA;">
          Reset your account password
        </h1>
        <p style="margin:0 0 22px;font-size:14px;line-height:1.6;color:#DCD4F2;">
          We received a request to reset your MFBAS password. Click the button below to choose a new password, then sign in with your enrolled keystroke pattern.
        </p>
        <div style="margin:26px 0;">
          <a href="{reset_url}" style="display:inline-block;padding:13px 26px;background-color:#6B4FBB;color:#F5F3FA;text-decoration:none;border-radius:999px;font-weight:600;font-size:14px;border:1px solid #B9A7E8;">
            Create new password
          </a>
        </div>
        <p style="margin:0 0 10px;font-size:12px;line-height:1.5;color:#B9A7E8;">
          This link expires in {Config.RESET_TOKEN_TTL_MINUTES} minutes and can only be used once.
        </p>
        <p style="margin:0;font-size:12px;line-height:1.5;color:#8D7EB5;">
          Didn't request this? You can safely ignore this email—your account remains protected.
        </p>
      </td>
    </tr>
  </table>
</body>
</html>"""


def _send_via_smtp(recipient: str, msg: EmailMessage) -> None:
    if not Config.GMAIL_EMAIL or not Config.GMAIL_APP_PASSWORD:
        raise RuntimeError("GMAIL_EMAIL and GMAIL_APP_PASSWORD must be configured for SMTP.")

    context = ssl.create_default_context()
    if Config.SMTP_PORT == 465:
        with smtplib.SMTP_SSL(Config.SMTP_SERVER, Config.SMTP_PORT, context=context, timeout=15) as server:
            server.login(Config.GMAIL_EMAIL, Config.GMAIL_APP_PASSWORD)
            server.send_message(msg)
    else:
        with smtplib.SMTP(Config.SMTP_SERVER, Config.SMTP_PORT, timeout=15) as server:
            server.starttls(context=context)
            server.login(Config.GMAIL_EMAIL, Config.GMAIL_APP_PASSWORD)
            server.send_message(msg)


def _send_via_gmail_api(msg: EmailMessage) -> None:
    if not (
        Config.GMAIL_CLIENT_ID
        and Config.GMAIL_CLIENT_SECRET
        and Config.GMAIL_OAUTH_REFRESH_TOKEN
    ):
        raise RuntimeError("Gmail API OAuth2 credentials are incomplete.")

    # Exchange refresh token for short-lived access token
    token_data = urllib.parse.urlencode(
        {
            "client_id": Config.GMAIL_CLIENT_ID,
            "client_secret": Config.GMAIL_CLIENT_SECRET,
            "refresh_token": Config.GMAIL_OAUTH_REFRESH_TOKEN,
            "grant_type": "refresh_token",
        }
    ).encode("utf-8")

    token_req = urllib.request.Request(
        "https://oauth2.googleapis.com/token",
        data=token_data,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        method="POST",
    )
    with urllib.request.urlopen(token_req, timeout=15) as resp:
        access_token = json.loads(resp.read().decode("utf-8"))["access_token"]

    raw_b64 = base64.urlsafe_b64encode(msg.as_bytes()).decode("ascii")
    send_body = json.dumps({"raw": raw_b64}).encode("utf-8")
    send_req = urllib.request.Request(
        "https://gmail.googleapis.com/gmail/v1/users/me/messages/send",
        data=send_body,
        headers={
            "Authorization": f"Bearer {access_token}",
            "Content-Type": "application/json",
        },
        method="POST",
    )
    with urllib.request.urlopen(send_req, timeout=15) as resp:
        if resp.status >= 300:
            raise RuntimeError("Gmail API failed to send reset email.")


def send_password_reset_email(recipient: str, reset_url: str) -> None:
    """Sends the password reset email via configured Gmail transport."""
    msg = EmailMessage()
    msg["Subject"] = "MFBAS — Password Reset Request"
    msg["From"] = f"MFBAS Security <{Config.GMAIL_EMAIL}>"
    msg["To"] = recipient
    msg.set_content(
        f"Reset your MFBAS password using this link (valid {Config.RESET_TOKEN_TTL_MINUTES} minutes): {reset_url}\n"
        "If you did not request this, safely ignore this message."
    )
    msg.add_alternative(_build_reset_html(reset_url), subtype="html")

    if Config.MAIL_TRANSPORT == "gmail_api":
        _send_via_gmail_api(msg)
    else:
        _send_via_smtp(recipient, msg)
