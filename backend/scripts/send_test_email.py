r"""
Dev Email Preview & Gmail Test Sender Script
1. Generate browser previews without sending (default):
     .\.venv\Scripts\python.exe scripts\send_test_email.py
2. Send each template to your own address:
     .\.venv\Scripts\python.exe scripts\send_test_email.py --send your-email@gmail.com
"""
import argparse
import sys
from pathlib import Path

BACKEND_ROOT = Path(__file__).resolve().parents[1]
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from config import Config  # noqa: E402
from services.email_templates import (  # noqa: E402
    build_account_deleted_email,
    build_forgot_password_email,
    build_keystroke_reset_email,
    build_login_email,
    build_password_changed_email,
    build_register_email,
)
from services.mailer import is_mail_configured, send_email  # noqa: E402


def build_all_samples():
    sample_user = {
        "id": "demo-user-001",
        "username": "Venkata_Tharun",
        "email": Config.GMAIL_EMAIL or "demo@example.com",
        "role": "ADMIN",
        "tier": "Initiate",
        "band_start": 75,
        "band_end": 80,
    }
    sample_ctx = {
        "ip": "127.0.0.1",
        "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/134.0.0.0 Safari/537.36",
        "band_start": 75,
        "band_end": 80,
        "tier": "Sentinel",
        "enrolled_wpm": 82.4,
    }

    return {
        "register": ("preview_register.html", build_register_email(sample_user)),
        "login": ("preview_login.html", build_login_email(sample_user, sample_ctx)),
        "forgot": ("preview_forgot_password.html", build_forgot_password_email(f"{Config.FRONTEND_URL}/reset-password?token=demo-token")),
        "reset": ("preview_keystroke_reset.html", build_keystroke_reset_email(sample_user, sample_ctx)),
        "password": ("preview_password_changed.html", build_password_changed_email(sample_user, sample_ctx)),
        "deleted": ("preview_account_deleted.html", build_account_deleted_email(sample_user, sample_ctx)),
    }


def main():
    parser = argparse.ArgumentParser(description="Render HTML email previews or send live test emails.")
    parser.add_argument("--send", nargs="?", const=Config.GMAIL_EMAIL, help="Recipient Gmail address to deliver real test emails.")
    parser.add_argument("--type", default="all", choices=["all", "register", "login", "forgot", "reset", "password", "deleted"])
    args = parser.parse_args()

    out_dir = Path(__file__).resolve().parent / "email_previews"
    out_dir.mkdir(parents=True, exist_ok=True)

    samples = build_all_samples()
    selected = samples.items() if args.type == "all" else [(args.type, samples[args.type])]

    print("Rendering HTML previews:")
    for key, (filename, (subject, html_body, text_body)) in selected:
        target_path = out_dir / filename
        target_path.write_text(html_body, encoding="utf-8")
        print(f"  [{key}] -> {target_path} (Subject: {subject})")

        if args.send:
            if not is_mail_configured():
                print("  [SKIP SEND] Mail credentials missing in backend/.env")
                continue
            send_email(args.send, subject, html_body, text_body)
            print(f"  [SENT] Delivered '{key}' to {args.send}")


if __name__ == "__main__":
    main()
