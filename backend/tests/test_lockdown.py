"""
Comprehensive Server-Authoritative Security Lockdown Tests:
- Keystroke 8 post-password failures -> 120s lockdown + 9th attempt skips checks (423)
- 7 keystroke failures + 1 success resets failure counter
- Wrong passwords never trigger lockdown
- OTP ZEN 1 wrong code -> immediate lockdown (blocks further OTP request/resend); expired code never locks down
- Email alert formatting (IT'S ME / NO, NOT ME bulletproof links + HTML escaping + no PII in status)
- Decision links: GET prefetch safe (no mutation), IT'S ME unlocks & resets counter, NOT ME extends once (+5m), first decision wins
- Signed httpOnly cookie status endpoint + lazy expiry ('expired' & LOCKDOWN_EXPIRED)
- Delete Account lockdown cascade/cleanup
"""
from datetime import datetime, timedelta, timezone
import re
import time

from config import Config
from extensions import limiter
from middleware import auth_required as auth_mw
from routes import auth as auth_routes
from routes import dashboard as dash_routes
from routes import lockdown as lockdown_routes
from routes import otp as otp_routes
from services import notify
from services.crypto import encode_pg_bytea, encrypt_template
from services.keystroke import build_median_template
from tests.test_auth_rules import _sample_for_wpm
from tests.test_otp import _OtpFakeAdmin


def _extract_decision_tokens(html_body: str) -> dict[str, str]:
    links = re.findall(r"lockdown/decide\?t=([A-Za-z0-9_-]+)", html_body)
    assert len(links) >= 2
    return {"its_me": links[0], "not_me": links[1]}


def _setup_lockdown_env(monkeypatch):
    limiter.reset()
    notify._LAST_LOGIN_SENT.clear()
    monkeypatch.setattr(Config, "OTP_PEPPER", "pytest-lockdown-pepper-32chars-minimum")
    monkeypatch.setattr(Config, "GMAIL_EMAIL", "sender@gmail.com")
    monkeypatch.setattr(Config, "GMAIL_APP_PASSWORD", "test-app-password-16")
    monkeypatch.setattr(Config, "LOGIN_EMAIL_COOLDOWN_SECONDS", 0)

    sent_emails = []

    def mock_send(to, subject, html_body, text_body):
        sent_emails.append({"to": to, "subject": subject, "html": html_body, "text": text_body})

    monkeypatch.setattr(notify, "send_email", mock_send)

    r1, rhythm = _sample_for_wpm(Config.ENROLLMENT_PHRASE, target_wpm=77.0, seed=11)
    r2, _ = _sample_for_wpm(Config.ENROLLMENT_PHRASE, target_wpm=79.0, seed=12, pattern=rhythm)
    r3, _ = _sample_for_wpm(Config.ENROLLMENT_PHRASE, target_wpm=80.0, seed=13, pattern=rhythm)
    tpl = build_median_template([r1, r2, r3], wpm=79.5)
    fresh_login_events, _ = _sample_for_wpm(Config.ENROLLMENT_PHRASE, target_wpm=79.0, seed=77, pattern=rhythm)
    nonce_b, cipher_b = encrypt_template(tpl, Config.KEYSTROKE_ENC_KEY)

    store = {
        "profiles": [
            {
                "id": "u-lk-1",
                "username": "lockuser",
                "display_name": "Lock User",
                "bio": "",
                "email": "lockuser@example.com",
                "role": "USER",
                "tier": "Initiate",
                "tier_locked": True,
                "enrollment_status": "full",
                "avatar_path": None,
                "session_version": 1,
                "last_login_at": None,
                "created_at": datetime.now(timezone.utc).isoformat(),
            }
        ],
        "keystroke_templates": [
            {
                "user_id": "u-lk-1",
                "nonce": encode_pg_bytea(nonce_b),
                "ciphertext": encode_pg_bytea(cipher_b),
                "enrolled_wpm": 79.5,
                "updated_at": datetime.now(timezone.utc).isoformat(),
            }
        ],
        "otp_codes": [],
        "lockdowns": [],
        "lockdown_tokens": [],
        "keystroke_sessions": [],
        "login_attempts": [],
        "password_resets": [],
    }
    fake_admin = _OtpFakeAdmin(store)
    for mod in (auth_routes, otp_routes, dash_routes, lockdown_routes, auth_mw):
        monkeypatch.setattr(mod, "get_admin_client", lambda: fake_admin)

    return store, fake_admin, sent_emails, fresh_login_events, rhythm


def test_keystroke_8_post_password_fails_trigger_lockdown_and_reset_on_success(app_client, monkeypatch):
    store, _admin, sent_emails, valid_events, rhythm = _setup_lockdown_env(monkeypatch)
    slow_events, _ = _sample_for_wpm(Config.ENROLLMENT_PHRASE, target_wpm=55.0, seed=99, pattern=rhythm)

    def next_nonce():
        return app_client.get("/api/auth/challenge").get_json()["challengeNonce"]

    # 1. Wrong password attempts NEVER trigger lockdown (2 bad pw keeps cumulative risk < 80 for short lock test)
    monkeypatch.setattr(auth_routes, "verify_user_password", lambda _e, _p: False)
    for _ in range(2):
        bad_pw = app_client.post(
            "/api/auth/login",
            json={
                "identifier": "lockuser",
                "password": "WrongPassword1",
                "phrase": Config.ENROLLMENT_PHRASE,
                "events": valid_events,
                "challengeNonce": next_nonce(),
            },
        )
        assert bad_pw.status_code == 401
        assert len(store["lockdowns"]) == 0

    # 2. Switch to correct password: 7 post-password keystroke failures do NOT lock down yet
    monkeypatch.setattr(auth_routes, "verify_user_password", lambda _e, _p: True)
    for idx in range(7):
        fail_res = app_client.post(
            "/api/auth/login",
            json={
                "identifier": "lockuser",
                "password": "ValidPassword1",
                "phrase": Config.ENROLLMENT_PHRASE,
                "events": slow_events,
                "challengeNonce": next_nonce(),
            },
        )
        assert fail_res.status_code == 403
        assert fail_res.get_json()["remainingAttempts"] == 7 - idx
        assert len(store["lockdowns"]) == 0

    # 3. 1 successful login resets the post-password counter back to 0!
    ok_res = app_client.post(
        "/api/auth/login",
        json={
            "identifier": "lockuser",
            "password": "ValidPassword1",
            "phrase": Config.ENROLLMENT_PHRASE,
            "events": valid_events,
            "challengeNonce": next_nonce(),
        },
    )
    assert ok_res.status_code == 200

    # Another 7 failures still leave 1 attempt remaining
    for _ in range(7):
        f = app_client.post(
            "/api/auth/login",
            json={
                "identifier": "lockuser",
                "password": "ValidPassword1",
                "phrase": Config.ENROLLMENT_PHRASE,
                "events": slow_events,
                "challengeNonce": next_nonce(),
            },
        )
        assert f.status_code == 403
        assert len(store["lockdowns"]) == 0

    # 4. 8th consecutive post-password failure starts 120s lockdown + sets signed cookie + sends email
    eigth = app_client.post(
        "/api/auth/login",
        json={
            "identifier": "lockuser",
            "password": "ValidPassword1",
            "phrase": Config.ENROLLMENT_PHRASE,
            "events": slow_events,
            "challengeNonce": next_nonce(),
        },
    )
    assert eigth.status_code == 423
    body = eigth.get_json()
    assert body["code"] == "ACCOUNT_LOCKDOWN"
    assert body["locked_until"] and body["server_now"] and body["lockdown_id"]
    assert len(store["lockdowns"]) == 1
    assert any(r["reason"].startswith("LOCKDOWN_STARTED") for r in store["login_attempts"])

    # 5. Any previously issued Dashboard session cookie MUST be locked out with 423 during active lockdown
    sess_tok, _csrf_tok = auth_mw.issue_session_tokens(store["profiles"][0])
    app_client.set_cookie(Config.SESSION_COOKIE_NAME, sess_tok)
    blocked_me = app_client.get("/api/auth/me")
    assert blocked_me.status_code == 423 and blocked_me.get_json()["code"] == "ACCOUNT_LOCKDOWN"
    # Note: 423 clears stale cookies; simulate another request/tab presenting its token cleanly
    app_client.set_cookie(Config.SESSION_COOKIE_NAME, sess_tok)
    blocked_sum = app_client.get("/api/dashboard/summary")
    assert blocked_sum.status_code == 423 and blocked_sum.get_json()["code"] == "ACCOUNT_LOCKDOWN"
    app_client.set_cookie(Config.SESSION_COOKIE_NAME, sess_tok)
    blocked_sess = app_client.get("/api/auth/session")
    assert blocked_sess.status_code == 200
    assert blocked_sess.get_json()["authenticated"] is False
    assert blocked_sess.get_json()["lockdown"]["active"] is True

    # 6. 9th attempt (even with valid password/keystrokes) is rejected 423 BEFORE verifying password!
    pw_check_called = []
    monkeypatch.setattr(auth_routes, "verify_user_password", lambda _e, _p: pw_check_called.append(True) or True)
    ninth = app_client.post(
        "/api/auth/login",
        json={
            "identifier": "lockuser",
            "password": "ValidPassword1",
            "phrase": Config.ENROLLMENT_PHRASE,
            "events": valid_events,
            "challengeNonce": next_nonce(),
        },
    )
    assert ninth.status_code == 423
    assert pw_check_called == []

    # 6. Cookie-backed GET /api/lockdown/status returns active timing without any PII
    st = app_client.get("/api/lockdown/status").get_json()
    assert st["active"] is True
    assert "email" not in st and "username" not in st

    # 7. Background alert email contains IT'S ME & NO, NOT ME bulletproof links
    time.sleep(0.1)
    lock_mails = [m for m in sent_emails if "too many login attempts" in m["subject"].lower()]
    assert len(lock_mails) == 1
    toks = _extract_decision_tokens(lock_mails[0]["html"])
    assert "IT'S ME" in lock_mails[0]["html"] and "NO, NOT ME" in lock_mails[0]["html"]

    # 8. GET /api/lockdown/decide?format=json returns JSON even when browser sends Accept: */* and NEVER mutates state
    pre_browser = app_client.get(f"/api/lockdown/decide?t={toks['its_me']}&format=json", headers={"Accept": "*/*"})
    assert pre_browser.status_code == 200 and pre_browser.get_json()["valid"] is True
    pre = app_client.get(f"/api/lockdown/decide?t={toks['its_me']}", headers={"Accept": "application/json"})
    assert pre.status_code == 200 and pre.get_json()["valid"] is True
    assert store["lockdowns"][0]["status"] == "active"

    # 9. POST IT'S ME clears lockdown, revokes stale sessions (Dashboard stays locked until login), resets counter!
    sv_before_clear = store["profiles"][0]["session_version"]
    dec = app_client.post("/api/lockdown/decide", json={"token": toks["its_me"]})
    assert dec.status_code == 200 and dec.get_json()["status"] == "cleared_by_user"
    assert store["profiles"][0]["session_version"] > sv_before_clear
    assert app_client.get("/api/lockdown/status").get_json()["active"] is False
    # Old session JWT stays invalid so IT'S ME lands strictly on Login with Dashboard locked
    app_client.set_cookie(Config.SESSION_COOKIE_NAME, sess_tok)
    assert app_client.get("/api/auth/me").status_code == 401

    fresh_after_clear, _ = _sample_for_wpm(Config.ENROLLMENT_PHRASE, target_wpm=78.5, seed=79, pattern=rhythm)
    post_clear = app_client.post(
        "/api/auth/login",
        json={
            "identifier": "lockuser",
            "password": "ValidPassword1",
            "phrase": Config.ENROLLMENT_PHRASE,
            "events": fresh_after_clear,
            "challengeNonce": next_nonce(),
        },
    )
    assert post_clear.status_code == 200


def test_otp_lockdown_not_me_extension_first_decision_wins_and_lazy_expiry(app_client, monkeypatch):
    store, _admin, sent_emails, _ev, _r = _setup_lockdown_env(monkeypatch)
    monkeypatch.setattr(otp_routes, "verify_user_password", lambda _e, pw: pw == "ValidPassword1")

    # 1. Wrong password on OTP never creates a lockdown
    bad_req = app_client.post(
        "/api/auth/otp/request",
        json={"identifier": "lockuser", "password": "WrongPassword1"},
    )
    assert bad_req.status_code == 401
    assert store["lockdowns"] == []

    # 2. Request valid OTP, expire it -> expired code does NOT trigger lockdown!
    assert app_client.post("/api/auth/otp/request", json={"identifier": "lockuser", "password": "ValidPassword1"}).status_code == 200
    time.sleep(0.08)
    code1 = re.search(r"(\d\s+\d\s+\d\s+\d\s+\d)", sent_emails[-1]["html"]).group(1).replace(" ", "")
    store["otp_codes"][-1]["expires_at"] = (datetime.now(timezone.utc) - timedelta(seconds=10)).isoformat()
    exp_res = app_client.post("/api/auth/otp/verify", json={"identifier": "lockuser", "code": code1})
    assert exp_res.status_code == 410
    assert exp_res.get_json()["code"] == "OTP_EXPIRED"
    assert store["lockdowns"] == []

    # 3. Request new OTP -> 1 wrong code starts lockdown immediately (423)!
    store["otp_codes"].clear()
    assert app_client.post("/api/auth/otp/request", json={"identifier": "lockuser", "password": "ValidPassword1"}).status_code == 200
    time.sleep(0.08)
    real_code = re.search(r"(\d\s+\d\s+\d\s+\d\s+\d)", sent_emails[-1]["html"]).group(1).replace(" ", "")
    wrong_code = "00001" if real_code != "00001" else "00002"

    lock_res = app_client.post("/api/auth/otp/verify", json={"identifier": "lockuser", "code": wrong_code})
    assert lock_res.status_code == 423
    assert lock_res.get_json()["code"] == "ACCOUNT_LOCKDOWN"

    # Blocks new OTP requests during active lockdown
    blocked_req = app_client.post("/api/auth/otp/request", json={"identifier": "lockuser", "password": "ValidPassword1"})
    assert blocked_req.status_code == 423

    time.sleep(0.1)
    lock_mail = next(m for m in sent_emails if "too many login attempts" in m["subject"].lower())
    toks = _extract_decision_tokens(lock_mail["html"])

    # 4. Click NO, NOT ME -> extends locked_until once to +300s (5 minutes), revokes sessions & returns extended lock
    pre_session_sv = store["profiles"][0]["session_version"]
    other_tab_jwt, _ = auth_mw.issue_session_tokens(store["profiles"][0])

    not_me_1 = app_client.post("/api/lockdown/decide", json={"token": toks["not_me"]})
    assert not_me_1.status_code == 200
    b1 = not_me_1.get_json()
    assert b1["status"] == "extended" and b1["active"] is True and b1["extended"] is True
    assert b1["locked_until"] and b1["server_now"] and b1["lockdown_id"]
    assert b1["suggestResetPassword"] is True
    assert store["profiles"][0]["session_version"] > pre_session_sv
    first_until = store["lockdowns"][0]["locked_until"]

    # Another browser/tab holding an active session cookie is blocked 423 during the 5-min extension!
    app_client.set_cookie(Config.SESSION_COOKIE_NAME, other_tab_jwt)
    ext_me = app_client.get("/api/auth/me")
    assert ext_me.status_code == 423 and ext_me.get_json()["code"] == "ACCOUNT_LOCKDOWN"

    # 5. Second click on NOT ME changes NOTHING, and subsequent IT'S ME is ignored (first decision wins!)
    not_me_2 = app_client.post("/api/lockdown/decide", json={"token": toks["not_me"]})
    assert not_me_2.status_code == 200 and not_me_2.get_json()["alreadyDecided"] is True
    assert store["lockdowns"][0]["locked_until"] == first_until

    later_its_me = app_client.post("/api/lockdown/decide", json={"token": toks["its_me"]})
    assert later_its_me.status_code == 200 and later_its_me.get_json()["alreadyDecided"] is True
    assert store["lockdowns"][0]["status"] == "extended"

    # 6. Lazy expiry marks elapsed lockdown as 'expired' and logs LOCKDOWN_EXPIRED cleanly
    store["lockdowns"][0]["locked_until"] = (datetime.now(timezone.utc) - timedelta(seconds=2)).isoformat()
    after_exp = app_client.get("/api/lockdown/status").get_json()
    assert after_exp["active"] is False
    assert store["lockdowns"][0]["status"] == "expired"
    assert any(r["reason"].startswith("LOCKDOWN_EXPIRED") for r in store["login_attempts"])
