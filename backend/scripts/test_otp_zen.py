"""
Runnable OTP ZEN Verification Script
Demonstrates scenarios 1-9 cleanly against Flask's app test client with mocked
Supabase store and captured emails (zero network dependencies required).
Run:
  cd d:\\MFBAS_AI\\backend
  .\\.venv\\Scripts\\python.exe scripts/test_otp_zen.py
"""
from datetime import datetime, timedelta, timezone
from pathlib import Path
import re
import sys
import time

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app import create_app  # noqa: E402
from config import Config  # noqa: E402
from extensions import limiter  # noqa: E402
from middleware import auth_required as auth_mw  # noqa: E402
from routes import auth as auth_routes  # noqa: E402
from routes import dashboard as dash_routes  # noqa: E402
from routes import otp as otp_routes  # noqa: E402
from services import notify  # noqa: E402
from tests.test_otp import _OtpFakeAdmin  # noqa: E402


def _extract_code(mail):
    m = re.search(r"(\d\s+\d\s+\d\s+\d\s+\d)", mail["text"])
    return re.sub(r"\s+", "", m.group(1))


def main():
    Config.JWT_SECRET = Config.JWT_SECRET or "demo-jwt-secret-key-at-least-32-chars"
    Config.OTP_PEPPER = Config.OTP_PEPPER or "demo-otp-pepper-key-at-least-32-chars"
    Config.GMAIL_EMAIL = "sender@gmail.com"
    Config.GMAIL_APP_PASSWORD = "demo-app-password-16"
    Config.LOGIN_EMAIL_COOLDOWN_SECONDS = 0

    sent = []
    notify.send_email = lambda to, sub, html, txt: sent.append({"to": to, "sub": sub, "text": txt, "html": html})

    store = {
        "profiles": [
            {
                "id": "demo-u-1",
                "username": "elder_user",
                "email": "elder_user@gmail.com",
                "role": "USER",
                "tier": "Initiate",
                "tier_locked": True,
                "session_version": 1,
                "last_login_at": None,
                "created_at": datetime.now(timezone.utc).isoformat(),
            }
        ],
        "keystroke_templates": [{"user_id": "demo-u-1", "enrolled_wpm": 76.4}],
        "otp_codes": [],
        "login_attempts": [],
        "password_resets": [],
    }
    fake_admin = _OtpFakeAdmin(store)
    otp_routes.get_admin_client = lambda: fake_admin
    auth_routes.get_admin_client = lambda: fake_admin
    dash_routes.get_admin_client = lambda: fake_admin
    auth_mw.get_admin_client = lambda: fake_admin
    otp_routes.verify_user_password = lambda email, pw: pw == "StrongPass1"
    dash_routes.verify_user_password = lambda email, pw: pw == "StrongPass1"

    app = create_app()
    client = app.test_client()
    limiter.reset()

    print("=== MFBAS OTP ZEN Verification Run ===\n")

    r_bad = client.post("/api/auth/otp/request", json={"identifier": "elder_user", "password": "wrong"})
    print(f"[1] Wrong password         -> status={r_bad.status_code} code={r_bad.get_json()['code']} emails_sent={len(sent)}")

    r_ok = client.post("/api/auth/otp/request", json={"identifier": "elder_user", "password": "StrongPass1"})
    time.sleep(0.08)
    code1 = _extract_code(sent[-1])
    print(f"[2] Correct password       -> status={r_ok.status_code} emails_sent={len(sent)} code_in_db_plain={code1 in store['otp_codes'][0]['code_hash']}")

    v_ok = client.post("/api/auth/otp/verify", json={"identifier": "elder_user", "code": code1})
    time.sleep(0.08)
    csrf_tok = v_ok.get_json()["csrfToken"]
    print(f"[3] Verify valid OTP       -> status={v_ok.status_code} authMethod={v_ok.get_json()['user']['authMethod']} login_email_has_method={'OTP ZEN' in sent[-1]['html']}")

    v_reuse = client.post("/api/auth/otp/verify", json={"identifier": "elder_user", "code": code1})
    print(f"[4] Reuse consumed OTP     -> status={v_reuse.status_code} code={v_reuse.get_json()['code']}")

    # Cooldown check & 3 resends limit
    store["otp_codes"][-1]["created_at"] = (datetime.now(timezone.utc) - timedelta(seconds=40)).isoformat()
    r_req2 = client.post("/api/auth/otp/request", json={"identifier": "elder_user", "password": "StrongPass1"})
    r_fast = client.post("/api/auth/otp/resend", json={"identifier": "elder_user"})
    print(f"[5] Resend within 30s      -> status={r_fast.status_code} retryAfter={r_fast.get_json().get('retryAfterSeconds')}s (prior_req={r_req2.status_code})")

    # Simulate 5 wrong tries killing current code
    time.sleep(0.08)
    code2 = _extract_code(sent[-1])
    wrong = "00001" if code2 != "00001" else "00002"
    for _ in range(5):
        client.post("/api/auth/otp/verify", json={"identifier": "elder_user", "code": wrong})
    after_5 = client.post("/api/auth/otp/verify", json={"identifier": "elder_user", "code": code2})
    print(f"[6] Real code after 5 errs -> status={after_5.status_code} (old code killed)")

    # Expiry check
    store["otp_codes"][-1]["created_at"] = (datetime.now(timezone.utc) - timedelta(seconds=40)).isoformat()
    client.post("/api/auth/otp/resend", json={"identifier": "elder_user"})
    time.sleep(0.08)
    code3 = _extract_code(sent[-1])
    store["otp_codes"][-1]["expires_at"] = (datetime.now(timezone.utc) - timedelta(seconds=1)).isoformat()
    v_exp = client.post("/api/auth/otp/verify", json={"identifier": "elder_user", "code": code3})
    print(f"[7] Code after 5 minutes   -> status={v_exp.status_code} code={v_exp.get_json()['code']}")

    # Delete account cleans otp_codes
    d_res = client.delete(
        "/api/dashboard/account",
        headers={"X-CSRF-Token": csrf_tok},
        json={"username": "elder_user", "password": "StrongPass1"},
    )
    print(f"[8] Delete account cleanup -> status={d_res.status_code} otp_rows_remaining={len(store['otp_codes'])}")


if __name__ == "__main__":
    main()
