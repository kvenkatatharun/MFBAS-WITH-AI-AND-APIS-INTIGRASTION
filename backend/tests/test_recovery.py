"""
Comprehensive Recovery Email (Backup Access) Test Suite:
- Gmail dot / +tag canonicalization & masking (kv***@gmail.com)
- Global uniqueness across primary and backup emails (409 EMAIL_EXISTS / 422 SAME_AS_PRIMARY)
- Sub-account guard (403 BACKUP_NOT_FOR_SUB_ACCOUNT) for both ADMIN & USER sub accounts
- Add, Change, Resend (30s cooldown & 3/15m limit), Expiry (10 min), 5-try Lock, 5/day Change Cap
- Remove via password + 5-digit code sent to Primary OR Backup fallback
- Keystroke & OTP ZEN login via backup email (password verified first, LOGIN_VIA_BACKUP, signedInViaBackup)
- Dual-inbox OTP ZEN, Login Alert, Password Reset (/forgot-password), and Lockdown IT'S ME / NO, NOT ME
- Delete Account cleanup deletes account_recovery row cleanly
"""
from datetime import datetime, timedelta, timezone
import re
import time
import uuid

from config import Config
from extensions import limiter
from middleware import auth_required as auth_mw
from routes import auth as auth_routes
from routes import dashboard as dash_routes
from routes import lockdown as lockdown_routes
from routes import otp as otp_routes
from routes import recovery as recovery_routes
from services import lockdown as lockdown_service
from services import notify
from services.crypto import encode_pg_bytea, encrypt_template
from services.keystroke import build_median_template
from services.recovery import canonicalize_email, mask_email
from tests.test_auth_rules import _sample_for_wpm
from tests.test_otp import _OtpFakeAdmin


def _extract_code(html_text: str) -> str:
    m = re.search(r"(\d\s+\d\s+\d\s+\d\s+\d)", html_text)
    assert m, f"Could not find 5-digit OTP code in email: {html_text[:250]}"
    return m.group(1).replace(" ", "")


def test_canonicalize_and_mask_email():
    assert canonicalize_email("User.Name+mfbas@GoogleMail.COM") == "username@gmail.com"
    assert canonicalize_email("u.s.e.r+tag@gmail.com") == "user@gmail.com"
    assert canonicalize_email("Alice+tag@Company.com") == "alice+tag@company.com"
    assert mask_email("kvenkat@gmail.com") == "kv***@gmail.com"
    assert mask_email("a@gmail.com") == "a***@gmail.com"


def _seed_recovery_env(monkeypatch):
    limiter.reset()
    notify._LAST_LOGIN_SENT.clear()
    monkeypatch.setattr(Config, "OTP_PEPPER", "pytest-recovery-pepper-32chars-minimum")
    monkeypatch.setattr(Config, "GMAIL_EMAIL", "sender@gmail.com")
    monkeypatch.setattr(Config, "GMAIL_APP_PASSWORD", "test-app-password-16")
    monkeypatch.setattr(Config, "LOGIN_EMAIL_COOLDOWN_SECONDS", 0)
    monkeypatch.setattr(Config, "BACKUP_ACTIVATION_DELAY_HOURS", 0)
    monkeypatch.setattr(Config, "BACKUP_RESEND_COOLDOWN_SECONDS", 30)
    monkeypatch.setattr(Config, "BACKUP_MAX_RESENDS_PER_15M", 3)
    monkeypatch.setattr(Config, "BACKUP_MAX_CHANGES_PER_DAY", 5)

    sent_emails = []
    monkeypatch.setattr(
        notify,
        "send_email",
        lambda to, subject, html_body, text_body: sent_emails.append(
            {"to": to, "subject": subject, "html": html_body, "text": text_body}
        ),
    )

    main_user_id = str(uuid.uuid4())
    main_admin_id = str(uuid.uuid4())
    other_user_id = str(uuid.uuid4())
    sub_user_id = str(uuid.uuid4())

    phrase = Config.ENROLLMENT_PHRASE
    s1, rhythm = _sample_for_wpm(phrase, target_wpm=78.0, seed=11)
    s2, _ = _sample_for_wpm(phrase, target_wpm=79.0, seed=12, pattern=rhythm)
    s3, _ = _sample_for_wpm(phrase, target_wpm=80.0, seed=13, pattern=rhythm)
    tpl = build_median_template([s1, s2, s3], 79.5)
    nonce_b, cipher_b = encrypt_template(tpl, Config.KEYSTROKE_ENC_KEY)

    store = {
        "profiles": [
            {
                "id": main_user_id,
                "username": "rec_user_main",
                "display_name": "Rec User",
                "bio": "",
                "email": "primary.user@gmail.com",
                "role": "USER",
                "tier": "Initiate",
                "tier_locked": True,
                "enrollment_status": "full",
                "account_type": "main",
                "parent_id": None,
                "avatar_path": None,
                "avatar_updated_at": None,
                "session_version": 1,
                "last_login_at": None,
                "created_at": datetime.now(timezone.utc).isoformat(),
            },
            {
                "id": main_admin_id,
                "username": "rec_admin_main",
                "display_name": "Rec Admin",
                "bio": "",
                "email": "primaryadmin@outlook.com",
                "role": "ADMIN",
                "tier": "Initiate",
                "tier_locked": True,
                "enrollment_status": "full",
                "account_type": "main",
                "parent_id": None,
                "avatar_path": None,
                "avatar_updated_at": None,
                "session_version": 1,
                "last_login_at": None,
                "created_at": datetime.now(timezone.utc).isoformat(),
            },
            {
                "id": other_user_id,
                "username": "other_person",
                "display_name": "Other",
                "bio": "",
                "email": "taken.other@gmail.com",
                "role": "USER",
                "tier": "Initiate",
                "tier_locked": True,
                "enrollment_status": "full",
                "account_type": "main",
                "parent_id": None,
                "session_version": 1,
                "last_login_at": None,
                "created_at": datetime.now(timezone.utc).isoformat(),
            },
            {
                "id": sub_user_id,
                "username": "rec_sub_child",
                "display_name": "",
                "bio": "",
                "email": "subchild@example.com",
                "role": "USER",
                "tier": "OTP Only",
                "tier_locked": False,
                "enrollment_status": "otp_only",
                "account_type": "sub",
                "parent_id": main_user_id,
                "session_version": 1,
                "last_login_at": None,
                "created_at": datetime.now(timezone.utc).isoformat(),
            },
        ],
        "keystroke_templates": [
            {
                "user_id": main_user_id,
                "nonce": encode_pg_bytea(nonce_b),
                "ciphertext": encode_pg_bytea(cipher_b),
                "enrolled_wpm": 79.5,
                "updated_at": datetime.now(timezone.utc).isoformat(),
            }
        ],
        "account_recovery": [],
        "otp_codes": [],
        "login_attempts": [],
        "password_resets": [],
        "lockdowns": [],
        "lockdown_tokens": [],
    }
    fake_admin = _OtpFakeAdmin(store)
    for mod in (recovery_routes, auth_routes, otp_routes, dash_routes, lockdown_routes, lockdown_service, auth_mw):
        monkeypatch.setattr(mod, "get_admin_client", lambda: fake_admin)

    def _mock_pw(email_addr, pw):
        return (
            (email_addr == "primary.user@gmail.com" and pw == "PrimaryPass123")
            or (email_addr == "primaryadmin@outlook.com" and pw == "AdminPass123")
        )

    for mod in (recovery_routes, auth_routes, otp_routes, dash_routes):
        monkeypatch.setattr(mod, "verify_user_password", _mock_pw)

    return store, fake_admin, sent_emails, rhythm, main_user_id, main_admin_id, sub_user_id


def test_recovery_sub_guard_uniqueness_verify_dual_login_and_remove(app_client, monkeypatch):
    store, _fake, sent_emails, rhythm, uid_user, uid_admin, uid_sub = _seed_recovery_env(monkeypatch)
    user_prof = next(p for p in store["profiles"] if p["id"] == uid_user)
    admin_prof = next(p for p in store["profiles"] if p["id"] == uid_admin)
    sub_prof = next(p for p in store["profiles"] if p["id"] == uid_sub)

    # 1. Sub accounts receive 403 BACKUP_NOT_FOR_SUB_ACCOUNT
    jwt_sub, csrf_sub = auth_mw.issue_session_tokens(sub_prof, auth_method="otp_zen")
    app_client.set_cookie(Config.SESSION_COOKIE_NAME, jwt_sub)
    sub_get = app_client.get("/api/recovery")
    assert sub_get.status_code == 403 and sub_get.get_json()["code"] == "BACKUP_NOT_FOR_SUB_ACCOUNT"
    sub_req = app_client.post(
        "/api/recovery/request",
        headers={"X-CSRF-Token": csrf_sub},
        json={"backupEmail": "fresh@gmail.com", "password": "PrimaryPass123"},
    )
    assert sub_req.status_code == 403 and sub_req.get_json()["code"] == "BACKUP_NOT_FOR_SUB_ACCOUNT"

    # 2. Both ADMIN & USER main accounts pass rules; test dot/+tag canonical collision
    jwt_adm, csrf_adm = auth_mw.issue_session_tokens(admin_prof, auth_method="keystroke")
    app_client.set_cookie(Config.SESSION_COOKIE_NAME, jwt_adm)
    adm_get = app_client.get("/api/recovery")
    assert adm_get.status_code == 200 and adm_get.get_json()["recovery"]["status"] == "none"

    jwt_u, csrf_u = auth_mw.issue_session_tokens(user_prof, auth_method="keystroke")
    app_client.set_cookie(Config.SESSION_COOKIE_NAME, jwt_u)

    # Wrong password -> 401
    bad_pw = app_client.post(
        "/api/recovery/request",
        headers={"X-CSRF-Token": csrf_u},
        json={"backupEmail": "kvenkat+bak@gmail.com", "password": "WrongPassword99"},
    )
    assert bad_pw.status_code == 401

    # Gmail dot/+tag matching own primary ('primary.user@gmail.com' == 'primaryuser+foo@googlemail.com') -> 422 SAME_AS_PRIMARY
    same_p = app_client.post(
        "/api/recovery/request",
        headers={"X-CSRF-Token": csrf_u},
        json={"backupEmail": "primaryuser+tag@googlemail.com", "password": "PrimaryPass123"},
    )
    assert same_p.status_code == 422 and same_p.get_json()["code"] == "SAME_AS_PRIMARY"

    # Gmail variant matching another account's email ('taken.other@gmail.com') -> 409 EMAIL_EXISTS
    other_p = app_client.post(
        "/api/recovery/request",
        headers={"X-CSRF-Token": csrf_u},
        json={"backupEmail": "TakenOther+alias@gmail.com", "password": "PrimaryPass123"},
    )
    assert other_p.status_code == 409 and other_p.get_json()["code"] == "EMAIL_EXISTS"

    # 3. Valid add request sends 5-digit code to NEW email & logs BACKUP_ADDED
    sent_before = len(sent_emails)
    req_ok = app_client.post(
        "/api/recovery/request",
        headers={"X-CSRF-Token": csrf_u},
        json={"backupEmail": "kvenkat.backup+tag@gmail.com", "password": "PrimaryPass123"},
    )
    assert req_ok.status_code == 200
    assert req_ok.get_json()["recovery"]["status"] == "pending"
    assert req_ok.get_json()["recovery"]["maskedPendingEmail"] == "kv***@gmail.com"
    assert any(a["reason"].startswith("BACKUP_ADDED") for a in store["login_attempts"])

    time.sleep(0.12)
    rec_mail = [m for m in sent_emails[sent_before:] if m["to"] == "kvenkat.backup+tag@gmail.com"][-1]
    verify_code = _extract_code(rec_mail["html"])

    # Wrong code fails cleanly with remaining tries
    wrong_try = app_client.post(
        "/api/recovery/verify",
        headers={"X-CSRF-Token": csrf_u},
        json={"code": "00000" if verify_code != "00000" else "99999"},
    )
    assert wrong_try.status_code == 422 and wrong_try.get_json()["remainingAttempts"] == 4

    # Resend respects 30s cooldown immediately
    rs_fast = app_client.post("/api/recovery/resend", headers={"X-CSRF-Token": csrf_u})
    assert rs_fast.status_code == 429 and rs_fast.get_json()["code"] == "BACKUP_RATE_LIMITED"

    # Verify succeeds -> Active pill, BACKUP_VERIFIED logged, alert sent to BOTH inboxes
    sent_before = len(sent_emails)
    ver_ok = app_client.post(
        "/api/recovery/verify",
        headers={"X-CSRF-Token": csrf_u},
        json={"code": verify_code},
    )
    assert ver_ok.status_code == 200
    rec_state = ver_ok.get_json()["recovery"]
    assert rec_state["status"] == "active" and rec_state["isActive"] is True
    assert rec_state["maskedBackupEmail"] == "kv***@gmail.com"
    assert any(a["reason"].startswith("BACKUP_VERIFIED") for a in store["login_attempts"])

    time.sleep(0.12)
    alert_recipients = {m["to"] for m in sent_emails[sent_before:]}
    assert "primary.user@gmail.com" in alert_recipients
    assert "kvenkat.backup+tag@gmail.com" in alert_recipients

    # 4. Login via Backup Email on BOTH Keystroke & OTP ZEN (normalized Gmail dot-less variant works!)
    app_client.delete_cookie(Config.SESSION_COOKIE_NAME)
    sample_login, _ = _sample_for_wpm(Config.ENROLLMENT_PHRASE, target_wpm=79.5, seed=21, pattern=rhythm)
    nonce = app_client.get("/api/auth/challenge").get_json()["challengeNonce"]

    # Password wrong using backup email -> identical 401 INVALID_CREDENTIALS
    bad_ks = app_client.post(
        "/api/auth/login",
        json={
            "identifier": "kvenkatbackup@gmail.com",
            "password": "WrongPassword99",
            "phrase": Config.ENROLLMENT_PHRASE,
            "events": sample_login,
            "challengeNonce": nonce,
        },
    )
    assert bad_ks.status_code == 401 and bad_ks.get_json()["code"] == "INVALID_CREDENTIALS"

    # Correct password + keystroke via normalized backup email -> signedInViaBackup + dual login alert
    nonce2 = app_client.get("/api/auth/challenge").get_json()["challengeNonce"]
    sent_before = len(sent_emails)
    ok_ks = app_client.post(
        "/api/auth/login",
        json={
            "identifier": "kvenkatbackup@gmail.com",
            "password": "PrimaryPass123",
            "phrase": Config.ENROLLMENT_PHRASE,
            "events": sample_login,
            "challengeNonce": nonce2,
        },
    )
    assert ok_ks.status_code == 200
    assert ok_ks.get_json()["user"]["id"] == uid_user
    assert ok_ks.get_json()["user"]["signedInViaBackup"] is True
    assert any(a["reason"].startswith("LOGIN_VIA_BACKUP") for a in store["login_attempts"])

    time.sleep(0.12)
    login_mail_tos = {m["to"] for m in sent_emails[sent_before:]}
    assert login_mail_tos >= {"primary.user@gmail.com", "kvenkat.backup+tag@gmail.com"}
    assert any("Signed in with backup email" in m["html"] for m in sent_emails[sent_before:])

    # OTP ZEN request + verify via backup email -> OTP & Login Alert sent to BOTH inboxes
    app_client.delete_cookie(Config.SESSION_COOKIE_NAME)
    sent_before = len(sent_emails)
    otp_req = app_client.post(
        "/api/auth/otp/request",
        json={"identifier": "kvenkat.backup+other@googlemail.com", "password": "PrimaryPass123"},
    )
    assert otp_req.status_code == 200
    time.sleep(0.12)
    otp_mails = sent_emails[sent_before:]
    assert {m["to"] for m in otp_mails} >= {"primary.user@gmail.com", "kvenkat.backup+tag@gmail.com"}
    otp_code = _extract_code(otp_mails[0]["html"])

    otp_ver = app_client.post(
        "/api/auth/otp/verify",
        json={"identifier": "kvenkatbackup@gmail.com", "code": otp_code},
    )
    assert otp_ver.status_code == 200
    assert otp_ver.get_json()["user"]["id"] == uid_user
    assert otp_ver.get_json()["user"]["signedInViaBackup"] is True

    # 5. Forgot Password accepts backup email & sends reset link to BOTH inboxes
    sent_before = len(sent_emails)
    fg = app_client.post("/api/auth/forgot-password", json={"email": "kvenkatbackup@gmail.com"})
    assert fg.status_code == 200
    time.sleep(0.12)
    fg_tos = {m["to"] for m in sent_emails[sent_before:]}
    assert fg_tos == {"primary.user@gmail.com", "kvenkat.backup+tag@gmail.com"}

    # 6. Lockdown triggered on OTP failure sends alert to BOTH inboxes and IT'S ME works from backup copy
    limiter.reset()
    app_client.delete_cookie(Config.SESSION_COOKIE_NAME)
    store["account_recovery"][0]["last_code_sent_at"] = (
        datetime.now(timezone.utc) - timedelta(minutes=2)
    ).isoformat()
    assert (
        app_client.post(
            "/api/auth/otp/request",
            json={"identifier": "kvenkatbackup@gmail.com", "password": "PrimaryPass123"},
        ).status_code
        == 200
    )
    sent_before = len(sent_emails)
    lock_res = app_client.post(
        "/api/auth/otp/verify",
        json={"identifier": "kvenkatbackup@gmail.com", "code": "00000"},
    )
    assert lock_res.status_code == 423
    time.sleep(0.12)
    lock_mails = [m for m in sent_emails[sent_before:] if "Security alert" in m["subject"]]
    assert {m["to"] for m in lock_mails} == {"primary.user@gmail.com", "kvenkat.backup+tag@gmail.com"}
    bak_lock_mail = next(m for m in lock_mails if m["to"] == "kvenkat.backup+tag@gmail.com")
    tok_match = re.search(r"/lockdown/decide\?t=([A-Za-z0-9_\-]+)", bak_lock_mail["html"])
    assert tok_match
    decide_res = app_client.post("/api/lockdown/decide", json={"token": tok_match.group(1)})
    assert decide_res.status_code == 200 and decide_res.get_json()["decidedBy"] == "its_me"

    # 7. Remove Backup via Password + 5-digit code sent to Primary -> BACKUP_REMOVED
    user_prof["session_version"] = int(user_prof["session_version"]) + 1
    jwt_u2, csrf_u2 = auth_mw.issue_session_tokens(user_prof, auth_method="keystroke")
    app_client.set_cookie(Config.SESSION_COOKIE_NAME, jwt_u2)
    sent_before = len(sent_emails)
    rem_req = app_client.post(
        "/api/recovery/remove/request",
        headers={"X-CSRF-Token": csrf_u2},
        json={"password": "PrimaryPass123", "useBackupInbox": False},
    )
    assert rem_req.status_code == 200
    time.sleep(0.12)
    rem_mail = [m for m in sent_emails[sent_before:] if m["to"] == "primary.user@gmail.com"][-1]
    rem_code = _extract_code(rem_mail["html"])

    rem_ver = app_client.post(
        "/api/recovery/remove/verify",
        headers={"X-CSRF-Token": csrf_u2},
        json={"password": "PrimaryPass123", "code": rem_code},
    )
    assert rem_ver.status_code == 200 and rem_ver.get_json()["recovery"]["status"] == "none"
    assert any(a["reason"].startswith("BACKUP_REMOVED") for a in store["login_attempts"])

    # 8. Delete Account clears account_recovery cleanly alongside profiles
    store["account_recovery"].append({"id": "rec-tmp", "user_id": uid_user, "status": "none"})
    del_res = app_client.delete(
        "/api/dashboard/account",
        headers={"X-CSRF-Token": csrf_u2},
        json={"username": user_prof["username"], "password": "PrimaryPass123"},
    )
    assert del_res.status_code == 200
    assert all(r.get("user_id") != uid_user for r in store["account_recovery"])


def test_recovery_limits_expiry_change_and_backup_inbox_remove(app_client, monkeypatch):
    store, _fake, sent_emails, _rhythm, _uid_user, uid_admin, _uid_sub = _seed_recovery_env(monkeypatch)
    admin_prof = next(p for p in store["profiles"] if p["id"] == uid_admin)
    jwt_adm, csrf_adm = auth_mw.issue_session_tokens(admin_prof, auth_method="keystroke")
    app_client.set_cookie(Config.SESSION_COOKIE_NAME, jwt_adm)

    # 1. Request initial backup, cancel cleanly -> status reverts to none
    assert (
        app_client.post(
            "/api/recovery/request",
            headers={"X-CSRF-Token": csrf_adm},
            json={"backupEmail": "adminbak1@gmail.com", "password": "AdminPass123"},
        ).status_code
        == 200
    )
    can_res = app_client.post("/api/recovery/cancel", headers={"X-CSRF-Token": csrf_adm})
    assert can_res.status_code == 200 and can_res.get_json()["recovery"]["status"] == "none"

    # 2. Request again (after cooldown bypass) & test 3 resends / 15m limit
    store["account_recovery"][0]["last_code_sent_at"] = (
        datetime.now(timezone.utc) - timedelta(seconds=35)
    ).isoformat()
    assert (
        app_client.post(
            "/api/recovery/request",
            headers={"X-CSRF-Token": csrf_adm},
            json={"backupEmail": "adminbak1@gmail.com", "password": "AdminPass123"},
        ).status_code
        == 200
    )
    for _ in range(3):
        store["account_recovery"][0]["last_code_sent_at"] = (
            datetime.now(timezone.utc) - timedelta(seconds=35)
        ).isoformat()
        assert app_client.post("/api/recovery/resend", headers={"X-CSRF-Token": csrf_adm}).status_code == 200

    store["account_recovery"][0]["last_code_sent_at"] = (
        datetime.now(timezone.utc) - timedelta(seconds=35)
    ).isoformat()
    rs_over = app_client.post("/api/recovery/resend", headers={"X-CSRF-Token": csrf_adm})
    assert rs_over.status_code == 429 and rs_over.get_json()["code"] == "BACKUP_RATE_LIMITED"

    # 3. Code expiration (>10 min) -> 410 BACKUP_CODE_EXPIRED
    store["account_recovery"][0]["code_expires_at"] = (
        datetime.now(timezone.utc) - timedelta(minutes=11)
    ).isoformat()
    exp_res = app_client.post(
        "/api/recovery/verify",
        headers={"X-CSRF-Token": csrf_adm},
        json={"code": "12345"},
    )
    assert exp_res.status_code == 410 and exp_res.get_json()["code"] == "BACKUP_CODE_EXPIRED"

    # 4. 5 wrong attempts lock active verification cleanly -> 423 BACKUP_CODE_LOCKED
    store["account_recovery"][0]["last_code_sent_at"] = (
        datetime.now(timezone.utc) - timedelta(seconds=35)
    ).isoformat()
    sent_before = len(sent_emails)
    assert (
        app_client.post(
            "/api/recovery/request",
            headers={"X-CSRF-Token": csrf_adm},
            json={"backupEmail": "adminbak1@gmail.com", "password": "AdminPass123"},
        ).status_code
        == 200
    )
    time.sleep(0.1)
    good_code = _extract_code(sent_emails[sent_before:][-1]["html"])
    wrong_code = "00000" if good_code != "00000" else "99999"
    for attempt_idx in range(5):
        w_res = app_client.post(
            "/api/recovery/verify",
            headers={"X-CSRF-Token": csrf_adm},
            json={"code": wrong_code},
        )
        expected_code = 423 if attempt_idx == 4 else 422
        assert w_res.status_code == expected_code

    # 5. Fresh verify, then change -> BACKUP_CHANGED alerts old + new + primary, then remove via backup inbox fallback
    store["account_recovery"][0]["last_code_sent_at"] = (
        datetime.now(timezone.utc) - timedelta(seconds=35)
    ).isoformat()
    sent_before = len(sent_emails)
    assert (
        app_client.post(
            "/api/recovery/request",
            headers={"X-CSRF-Token": csrf_adm},
            json={"backupEmail": "adminbak1@gmail.com", "password": "AdminPass123"},
        ).status_code
        == 200
    )
    time.sleep(0.1)
    c1 = _extract_code(sent_emails[sent_before:][-1]["html"])
    assert (
        app_client.post(
            "/api/recovery/verify",
            headers={"X-CSRF-Token": csrf_adm},
            json={"code": c1},
        ).status_code
        == 200
    )
    time.sleep(0.08)

    store["account_recovery"][0]["last_code_sent_at"] = (
        datetime.now(timezone.utc) - timedelta(seconds=35)
    ).isoformat()
    sent_before = len(sent_emails)
    assert (
        app_client.post(
            "/api/recovery/request",
            headers={"X-CSRF-Token": csrf_adm},
            json={"backupEmail": "adminbak2@gmail.com", "password": "AdminPass123"},
        ).status_code
        == 200
    )
    time.sleep(0.1)
    c2 = _extract_code(sent_emails[sent_before:][-1]["html"])
    sent_before = len(sent_emails)
    chg_ver = app_client.post(
        "/api/recovery/verify",
        headers={"X-CSRF-Token": csrf_adm},
        json={"code": c2},
    )
    assert chg_ver.status_code == 200
    assert any(a["reason"].startswith("BACKUP_CHANGED") for a in store["login_attempts"])
    time.sleep(0.12)
    chg_tos = {m["to"] for m in sent_emails[sent_before:]}
    assert chg_tos >= {"primaryadmin@outlook.com", "adminbak1@gmail.com", "adminbak2@gmail.com"}

    # Remove using useBackupInbox=True (code sent to active backup inbox adminbak2@gmail.com)
    store["account_recovery"][0]["last_code_sent_at"] = (
        datetime.now(timezone.utc) - timedelta(seconds=35)
    ).isoformat()
    sent_before = len(sent_emails)
    rm_req = app_client.post(
        "/api/recovery/remove/request",
        headers={"X-CSRF-Token": csrf_adm},
        json={"password": "AdminPass123", "useBackupInbox": True},
    )
    assert rm_req.status_code == 200
    time.sleep(0.1)
    rm_mail = [m for m in sent_emails[sent_before:] if m["to"] == "adminbak2@gmail.com"][-1]
    rm_code = _extract_code(rm_mail["html"])
    assert (
        app_client.post(
            "/api/recovery/remove/verify",
            headers={"X-CSRF-Token": csrf_adm},
            json={"password": "AdminPass123", "code": rm_code},
        ).status_code
        == 200
    )

    # 6. Daily limit 5/day enforced cleanly
    store["account_recovery"][0]["changes_count_day"] = 5
    store["account_recovery"][0]["changes_day_started_at"] = datetime.now(timezone.utc).isoformat()
    lim_res = app_client.post(
        "/api/recovery/request",
        headers={"X-CSRF-Token": csrf_adm},
        json={"backupEmail": "adminbak3@gmail.com", "password": "AdminPass123"},
    )
    assert lim_res.status_code == 429 and lim_res.get_json()["code"] == "BACKUP_DAILY_LIMIT"

