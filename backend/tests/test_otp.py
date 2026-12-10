"""Unit & route tests for OTP ZEN gateway, email template, anti-reuse, cooldowns, lockouts, and delete cleanup."""
from datetime import datetime, timedelta, timezone
import re
import time

from config import Config
from extensions import limiter
from middleware import auth_required as auth_mw
from routes import auth as auth_routes
from routes import dashboard as dash_routes
from routes import otp as otp_routes
from services import email_templates, notify
from services.otp import (
    OTP_PURPOSE_LOGIN,
    generate_otp_code,
    hash_otp_code,
    verify_otp_hash,
)


class _OtpFakeQuery:
    _seq = 0

    def __init__(self, table_name, store):
        self.table_name = table_name
        self.store = store
        self._eq_filters = {}
        self._is_null = []
        self._gte_filters = []
        self._lt_filters = []
        self._order_col = None
        self._order_desc = False
        self._limit = None
        self._mode = "select"
        self._patch = None

    def select(self, *_args):
        self._mode = "select"
        return self

    def eq(self, col, val):
        self._eq_filters[col] = val
        return self

    def is_(self, col, val):
        if str(val).lower() == "null":
            self._is_null.append(col)
        return self

    def gte(self, col, val):
        self._gte_filters.append((col, val))
        return self

    def lt(self, col, val):
        self._lt_filters.append((col, val))
        return self

    def order(self, col, desc=False):
        self._order_col = col
        self._order_desc = bool(desc)
        return self

    def limit(self, n):
        self._limit = int(n)
        return self

    def insert(self, row):
        _OtpFakeQuery._seq += 1
        record = dict(row)
        record.setdefault("id", f"{self.table_name}-{_OtpFakeQuery._seq}")
        record.setdefault("created_at", datetime.now(timezone.utc).isoformat())
        record["_insert_seq"] = _OtpFakeQuery._seq
        self.store.setdefault(self.table_name, []).append(record)
        self._inserted = [record]
        self._mode = "insert"
        return self

    def upsert(self, row, **_kwargs):
        rows = self.store.setdefault(self.table_name, [])
        uid = row.get("user_id")
        for existing in rows:
            if existing.get("user_id") == uid:
                existing.update(row)
                self._inserted = [dict(existing)]
                self._mode = "insert"
                return self
        return self.insert(row)

    def update(self, patch):
        self._mode = "update"
        self._patch = dict(patch)
        return self

    def delete(self):
        self._mode = "delete"
        return self

    def _matches(self, row):
        for k, v in self._eq_filters.items():
            if row.get(k) != v:
                return False
        for col in self._is_null:
            if row.get(col) is not None:
                return False
        for col, val in self._gte_filters:
            if str(row.get(col) or "") < str(val):
                return False
        for col, val in self._lt_filters:
            if str(row.get(col) or "") >= str(val):
                return False
        return True

    def execute(self):
        rows = self.store.setdefault(self.table_name, [])
        if self._mode == "insert":
            return type("Res", (), {"data": self._inserted})()

        if self._mode == "update":
            updated = []
            for r in rows:
                if self._matches(r):
                    r.update(self._patch)
                    updated.append(dict(r))
            return type("Res", (), {"data": updated})()

        if self._mode == "delete":
            removed = [dict(r) for r in rows if self._matches(r)]
            self.store[self.table_name] = [r for r in rows if not self._matches(r)]
            return type("Res", (), {"data": removed})()

        matched = [dict(r) for r in rows if self._matches(r)]
        if self._order_col:
            matched.sort(
                key=lambda r: (str(r.get(self._order_col) or ""), int(r.get("_insert_seq") or 0)),
                reverse=self._order_desc,
            )
        if self._limit is not None:
            matched = matched[: self._limit]
        return type("Res", (), {"data": matched})()


class _OtpFakeAdmin:
    def __init__(self, store):
        self.store = store
        self.auth = self
        self.admin = self
        self.deleted_auth_ids = []

    def table(self, name):
        return _OtpFakeQuery(name, self.store)

    def create_user(self, _payload):
        return type("Created", (), {"user": type("User", (), {"id": "u-mobile-new-1"})()})()

    def delete_user(self, uid):
        self.deleted_auth_ids.append(uid)


def _setup_mail_and_store(monkeypatch):
    limiter.reset()
    notify._LAST_LOGIN_SENT.clear()
    monkeypatch.setattr(Config, "OTP_PEPPER", "pytest-otp-pepper-super-secret-32chars")
    monkeypatch.setattr(Config, "GMAIL_EMAIL", "sender@gmail.com")
    monkeypatch.setattr(Config, "GMAIL_APP_PASSWORD", "test-app-password-16")
    monkeypatch.setattr(Config, "LOGIN_EMAIL_COOLDOWN_SECONDS", 0)

    sent_emails = []

    def mock_send_email(to, subject, html_body, text_body):
        sent_emails.append({"to": to, "subject": subject, "html": html_body, "text": text_body})

    monkeypatch.setattr(notify, "send_email", mock_send_email)

    store = {
        "profiles": [
            {
                "id": "u-otp-1",
                "username": "zenuser",
                "email": "zenuser@example.com",
                "role": "USER",
                "tier": "Initiate",
                "tier_locked": True,
                "session_version": 1,
                "last_login_at": None,
                "created_at": datetime.now(timezone.utc).isoformat(),
            }
        ],
        "keystroke_templates": [
            {
                "user_id": "u-otp-1",
                "enrolled_wpm": 77.5,
                "updated_at": datetime.now(timezone.utc).isoformat(),
            }
        ],
        "otp_codes": [],
        "lockdowns": [],
        "lockdown_tokens": [],
        "login_attempts": [],
        "password_resets": [],
    }
    fake_admin = _OtpFakeAdmin(store)
    monkeypatch.setattr(otp_routes, "get_admin_client", lambda: fake_admin)
    monkeypatch.setattr(auth_routes, "get_admin_client", lambda: fake_admin)
    monkeypatch.setattr(dash_routes, "get_admin_client", lambda: fake_admin)
    monkeypatch.setattr(auth_mw, "get_admin_client", lambda: fake_admin)

    monkeypatch.setattr(
        otp_routes,
        "verify_user_password",
        lambda email, pw: email == "zenuser@example.com" and pw == "ValidPass123",
    )
    monkeypatch.setattr(
        dash_routes,
        "verify_user_password",
        lambda email, pw: email == "zenuser@example.com" and pw == "ValidPass123",
    )
    return store, fake_admin, sent_emails


def _extract_code_from_email(mail_item):
    match = re.search(r"(\d\s+\d\s+\d\s+\d\s+\d)", mail_item["text"])
    assert match, "Expected spaced 5-digit code inside OTP email"
    return re.sub(r"\s+", "", match.group(1))


def test_otp_pure_functions_generate_hash_and_verify():
    for _ in range(100):
        c = generate_otp_code(5)
        assert len(c) == 5 and c.isdigit()

    h1 = hash_otp_code("04219", "user-1", "pepper-a", purpose=OTP_PURPOSE_LOGIN)
    h2 = hash_otp_code("04219", "user-2", "pepper-a", purpose=OTP_PURPOSE_LOGIN)
    assert h1 != h2
    assert "04219" not in h1
    assert verify_otp_hash("04219", h1, "user-1", "pepper-a") is True
    assert verify_otp_hash("99999", h1, "user-1", "pepper-a") is False
    assert verify_otp_hash("04219", h1, "user-2", "pepper-a") is False


def test_otp_email_template_escapes_html_and_has_no_neon():
    subj, html_body, text_body = email_templates.build_otp_email(
        {"username": "<img onerror=1>"},
        "05729",
        {"ip": "203.0.113.9", "user_agent": "Mozilla/5.0 Chrome/130 Windows NT"},
    )
    assert subj == "Your MFBAS verification code"
    assert "0 5 7 2 9" in html_body
    assert "#07050D" in html_body
    assert "#1A1230" in html_body
    assert "#B9A7E8" in html_body
    assert "5 minutes" in text_body
    assert "IST" in html_body
    assert "<img onerror" not in html_body


def test_otp_happy_path_sets_auth_method_and_hides_plaintext(app_client, monkeypatch):
    store, _admin, sent_emails = _setup_mail_and_store(monkeypatch)

    # Wrong password -> 401 and no email
    bad_req = app_client.post(
        "/api/auth/otp/request",
        json={"identifier": "zenuser@example.com", "password": "WrongPassword1"},
    )
    assert bad_req.status_code == 401
    assert bad_req.get_json()["code"] == "INVALID_CREDENTIALS"
    assert store["otp_codes"] == []
    assert len(sent_emails) == 0

    # Valid password -> issues hashed code & sends OTP email
    ok_req = app_client.post(
        "/api/auth/otp/request",
        json={"identifier": "zenuser@example.com", "password": "ValidPass123"},
    )
    assert ok_req.status_code == 200
    assert "code" not in ok_req.get_json()

    time.sleep(0.08)
    assert len(sent_emails) == 1
    plain_code = _extract_code_from_email(sent_emails[0])
    assert store["otp_codes"][0]["code_hash"] != plain_code

    # Verify with correct code -> opens session with authMethod = otp_zen
    ver = app_client.post(
        "/api/auth/otp/verify",
        json={"identifier": "zenuser@example.com", "code": plain_code},
    )
    assert ver.status_code == 200
    vjson = ver.get_json()
    assert vjson["user"]["authMethod"] == "otp_zen"

    me_res = app_client.get("/api/auth/me")
    assert me_res.status_code == 200
    assert me_res.get_json()["user"]["authMethod"] == "otp_zen"

    sum_res = app_client.get("/api/dashboard/summary")
    assert sum_res.status_code == 200
    assert sum_res.get_json()["securityStatus"]["authMethod"] == "otp_zen"

    time.sleep(0.08)
    assert len(sent_emails) == 2
    assert "OTP ZEN" in sent_emails[1]["html"]

    # Reusing the same already-consumed code must fail
    reuse = app_client.post(
        "/api/auth/otp/verify",
        json={"identifier": "zenuser@example.com", "code": plain_code},
    )
    assert reuse.status_code == 422
    assert reuse.get_json()["code"] == "OTP_INVALID"


def test_otp_five_wrong_attempts_kills_code_and_blocks_reuse(app_client, monkeypatch):
    # OTP_MAX_ATTEMPTS = 1: first wrong OTP immediately triggers 423 ACCOUNT_LOCKDOWN and kills code reuse
    store, _admin, sent_emails = _setup_mail_and_store(monkeypatch)
    r = app_client.post(
        "/api/auth/otp/request",
        json={"identifier": "zenuser", "password": "ValidPass123"},
    )
    assert r.status_code == 200
    time.sleep(0.08)
    real_code = _extract_code_from_email(sent_emails[0])
    wrong_code = "00001" if real_code != "00001" else "00002"

    res = app_client.post(
        "/api/auth/otp/verify",
        json={"identifier": "zenuser", "code": wrong_code},
    )
    assert res.status_code == 423
    assert res.get_json()["code"] == "ACCOUNT_LOCKDOWN"
    assert store["otp_codes"][0]["used_at"] is not None
    assert len(store["lockdowns"]) == 1

    # Subsequent real code is blocked by active 423 ACCOUNT_LOCKDOWN
    after_dead = app_client.post(
        "/api/auth/otp/verify",
        json={"identifier": "zenuser", "code": real_code},
    )
    assert after_dead.status_code == 423
    assert after_dead.get_json()["code"] == "ACCOUNT_LOCKDOWN"


def test_otp_expiry_resend_limits_new_code_invalidation_and_mail_fail(app_client, monkeypatch):
    store, _admin, sent_emails = _setup_mail_and_store(monkeypatch)

    # Issue code #1
    assert (
        app_client.post(
            "/api/auth/otp/request",
            json={"identifier": "zenuser@example.com", "password": "ValidPass123"},
        ).status_code
        == 200
    )
    time.sleep(0.08)
    code1 = _extract_code_from_email(sent_emails[0])

    # Cooldown blocks immediate resend within 30s
    fast_resend = app_client.post(
        "/api/auth/otp/resend",
        json={"identifier": "zenuser@example.com"},
    )
    assert fast_resend.status_code == 429
    assert fast_resend.get_json()["code"] == "OTP_RATE_LIMITED"

    # Backdate created_at by 40s to simulate waiting past 30s cooldown, test 3 resends max
    for resend_num in range(3):
        store["otp_codes"][-1]["created_at"] = (
            datetime.now(timezone.utc) - timedelta(seconds=40)
        ).isoformat()
        rs = app_client.post(
            "/api/auth/otp/resend",
            json={"identifier": "zenuser@example.com"},
        )
        assert rs.status_code == 200, f"Resend {resend_num + 1} expected 200"

    time.sleep(0.1)
    # Code #1 must immediately be marked invalidated in storage when a newer resend code is issued
    assert store["otp_codes"][0]["used_at"] is not None

    # 4th resend inside 15 minutes hits MAX_RESENDS_PER_15M = 3 limit
    store["otp_codes"][-1]["created_at"] = (
        datetime.now(timezone.utc) - timedelta(seconds=40)
    ).isoformat()
    fourth = app_client.post(
        "/api/auth/otp/resend",
        json={"identifier": "zenuser@example.com"},
    )
    assert fourth.status_code == 429
    assert fourth.get_json()["code"] == "OTP_RATE_LIMITED"

    # Expiry check on active code
    store["otp_codes"][-1]["expires_at"] = (
        datetime.now(timezone.utc) - timedelta(seconds=5)
    ).isoformat()
    latest_code = _extract_code_from_email(sent_emails[-1])
    exp_res = app_client.post(
        "/api/auth/otp/verify",
        json={"identifier": "zenuser@example.com", "code": latest_code},
    )
    assert exp_res.status_code == 410
    assert exp_res.get_json()["code"] == "OTP_EXPIRED"

    # Unconfigured mail invalidates stored code cleanly and returns 503
    store["otp_codes"].clear()
    monkeypatch.setattr(Config, "GMAIL_EMAIL", "")
    monkeypatch.setattr(Config, "GMAIL_APP_PASSWORD", "")
    mail_fail = app_client.post(
        "/api/auth/otp/request",
        json={"identifier": "zenuser@example.com", "password": "ValidPass123"},
    )
    assert mail_fail.status_code == 503
    assert mail_fail.get_json()["code"] == "MAIL_SEND_FAILED"
    assert store["otp_codes"][0]["used_at"] is not None

    # Submitting superseded code #1 against a newly issued code never logs in (triggers 423 lockdown under OTP_MAX_ATTEMPTS=1)
    monkeypatch.setattr(Config, "GMAIL_EMAIL", "sender@gmail.com")
    monkeypatch.setattr(Config, "GMAIL_APP_PASSWORD", "test-app-password-16")
    limiter.reset()
    assert (
        app_client.post(
            "/api/auth/otp/request",
            json={"identifier": "zenuser@example.com", "password": "ValidPass123"},
        ).status_code
        == 200
    )
    old_try = app_client.post(
        "/api/auth/otp/verify",
        json={"identifier": "zenuser@example.com", "code": code1},
    )
    assert old_try.status_code == 423
    assert old_try.get_json()["code"] == "ACCOUNT_LOCKDOWN"


def test_otp_lockout_after_repeated_failures_and_delete_account_cleanup(app_client, monkeypatch):
    store, fake_admin, sent_emails = _setup_mail_and_store(monkeypatch)
    r = app_client.post(
        "/api/auth/otp/request",
        json={"identifier": "zenuser@example.com", "password": "ValidPass123"},
    )
    assert r.status_code == 200
    time.sleep(0.08)
    code1 = _extract_code_from_email(sent_emails[0])

    # Sign in cleanly first so we get CSRF for delete check later, or test delete with active session
    v_ok = app_client.post(
        "/api/auth/otp/verify",
        json={"identifier": "zenuser@example.com", "code": code1},
    )
    assert v_ok.status_code == 200
    csrf_tok = v_ok.get_json()["csrfToken"]

    # Insert active lockdown row to verify 423 ACCOUNT_LOCKDOWN blocks new OTP requests cleanly
    now = datetime.now(timezone.utc)
    store["lockdowns"].append(
        {
            "id": "lk-otp-1",
            "user_id": "u-otp-1",
            "gateway": "otp_zen",
            "started_at": now.isoformat(),
            "locked_until": (now + timedelta(seconds=120)).isoformat(),
            "status": "active",
            "decided_by": None,
            "ip": "127.0.0.1",
            "device_class": "desktop",
        }
    )
    locked_req = app_client.post(
        "/api/auth/otp/request",
        json={"identifier": "zenuser@example.com", "password": "ValidPass123"},
    )
    assert locked_req.status_code == 423
    assert locked_req.get_json()["code"] == "ACCOUNT_LOCKDOWN"

    # Active lockdown blocks Dashboard API mutations with 423 until cleared/expired
    blocked_del = app_client.delete(
        "/api/dashboard/account",
        headers={"X-CSRF-Token": csrf_tok},
        json={"username": "zenuser", "password": "ValidPass123"},
    )
    assert blocked_del.status_code == 423

    # After lockdown expires/clears and user re-authenticates, delete clears otp_codes & lockdowns too
    store["lockdowns"][0]["status"] = "cleared_by_user"
    fresh_jwt, csrf_tok = auth_mw.issue_session_tokens(store["profiles"][0], auth_method="otp_zen")
    app_client.set_cookie(Config.SESSION_COOKIE_NAME, fresh_jwt)

    del_res = app_client.delete(
        "/api/dashboard/account",
        headers={"X-CSRF-Token": csrf_tok},
        json={"username": "zenuser", "password": "ValidPass123"},
    )
    assert del_res.status_code == 200
    assert store["otp_codes"] == []
    assert store["lockdowns"] == []
    assert store["keystroke_templates"] == []
    assert store["login_attempts"] == []
    assert store["profiles"] == []
    assert fake_admin.deleted_auth_ids == ["u-otp-1"]


def test_async_otp_delivery_failure_marks_status_and_invalidates_code(app_client, monkeypatch):
    store, _admin, _sent = _setup_mail_and_store(monkeypatch)
    notify._OTP_STATUS.clear()

    def failing_send(_to, _sub, _html, _txt):
        raise RuntimeError("Transient SMTP disconnect")

    monkeypatch.setattr(notify, "send_email", failing_send)

    res = app_client.post(
        "/api/auth/otp/request",
        json={"identifier": "zenuser@example.com", "password": "ValidPass123"},
    )
    assert res.status_code == 200
    assert res.get_json()["deliveryStatus"] == "queued"

    # Wait briefly for fast 2-retry worker backoff (0.35s + 0.75s = ~1.15s) to finish failing
    time.sleep(1.35)

    status_res = app_client.get("/api/auth/otp/status?identifier=zenuser@example.com")
    assert status_res.status_code == 200
    s_json = status_res.get_json()
    assert s_json["deliveryStatus"] == "failed"
    assert "Tap Resend" in s_json["message"]
    assert store["otp_codes"][0]["used_at"] is not None


def test_login_email_tidy_and_bulletproof_links():
    subj, html_body, text_body = email_templates.build_login_email(
        {
            "username": "zenuser",
            "tier": "Guardian",
            "enrollment_status": "full",
        },
        {
            "ip": "198.51.100.7",
            "user_agent": "Mozilla/5.0 (iPad; CPU OS 17_2 like Mac OS X) AppleWebKit/605.1.15 Safari/604.1",
            "device_class": "tablet",
            "band_start": 85,
            "band_end": 90,
            "auth_method": "otp_zen",
        },
    )
    assert "Welcome back, zenuser" in subj
    assert html_body.count("Locked Band") == 1
    assert "Verified Band" not in html_body
    assert "Verified by" in html_body
    assert "Email OTP" in html_body
    assert "Tablet - Apple Safari on iPadOS" in html_body
    assert "/auth/login?forgot=1" in html_body
    assert "/auth/dashboard" in html_body
    assert "min-height:44px" in html_body
    assert "Verified by: Email OTP" in text_body


def test_device_enforcement_and_mobile_otp_only_registration_then_desktop_upgrade(app_client, monkeypatch):
    from tests.test_auth_rules import _sample_for_wpm

    store, _admin, sent_emails = _setup_mail_and_store(monkeypatch)
    monkeypatch.setattr(Config, "ALLOW_MOBILE_REGISTER", True)
    monkeypatch.setattr(
        auth_routes,
        "verify_user_password",
        lambda email, pw: email == "mob@example.com" and pw == "StrongPass9",
    )
    monkeypatch.setattr(
        otp_routes,
        "verify_user_password",
        lambda email, pw: email == "mob@example.com" and pw == "StrongPass9",
    )
    monkeypatch.setattr(
        dash_routes,
        "verify_user_password",
        lambda email, pw: email == "mob@example.com" and pw == "StrongPass9",
    )

    mobile_ua = "Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148 Safari/604.1"
    desktop_ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0.0.0 Safari/537.36"

    # 1. Keystroke login blocked on mobile UA and iPadOS tablet X-Device-Class header
    r_mob_ks = app_client.post(
        "/api/auth/login",
        headers={"User-Agent": mobile_ua},
        json={},
    )
    assert r_mob_ks.status_code == 403
    assert r_mob_ks.get_json()["code"] == "KEYSTROKE_DESKTOP_ONLY"

    r_tab_ks = app_client.post(
        "/api/auth/login",
        headers={"User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)", "X-Device-Class": "tablet"},
        json={},
    )
    assert r_tab_ks.status_code == 403
    assert r_tab_ks.get_json()["code"] == "KEYSTROKE_DESKTOP_ONLY"

    # 2. Mobile registration succeeds as otp_only without keystroke template
    r_mob_reg = app_client.post(
        "/api/auth/register",
        headers={"User-Agent": mobile_ua, "X-Device-Class": "mobile"},
        json={
            "role": "USER",
            "username": "mobuser",
            "email": "mob@example.com",
            "password": "StrongPass9",
            "otpOnly": True,
        },
    )
    assert r_mob_reg.status_code == 201
    assert r_mob_reg.get_json()["enrollmentStatus"] == "otp_only"
    assert store["profiles"][-1]["enrollment_status"] == "otp_only"
    assert len(store["keystroke_templates"]) == 1  # No new template created

    time.sleep(0.08)
    assert "Add your Keystroke profile later from a desktop or laptop" in sent_emails[-1]["html"]

    # 3. Attempting Keystroke login on desktop for an otp_only user returns KEYSTROKE_DESKTOP_ONLY
    sample_events, rhythm = _sample_for_wpm(Config.ENROLLMENT_PHRASE, target_wpm=80.0, seed=41)
    ch_nonce = app_client.get("/api/auth/challenge").get_json()["challengeNonce"]
    r_otp_only_ks = app_client.post(
        "/api/auth/login",
        headers={"User-Agent": desktop_ua, "X-Device-Class": "desktop"},
        json={
            "identifier": "mobuser",
            "password": "StrongPass9",
            "phrase": Config.ENROLLMENT_PHRASE,
            "events": sample_events,
            "challengeNonce": ch_nonce,
        },
    )
    assert r_otp_only_ks.status_code == 403
    assert r_otp_only_ks.get_json()["code"] == "KEYSTROKE_DESKTOP_ONLY"
    assert "OTP ZEN, or add your Keystroke profile from a desktop" in r_otp_only_ks.get_json()["message"]

    # 4. Mobile OTP ZEN login succeeds & logs device suffix + opens Dashboard
    req_otp = app_client.post(
        "/api/auth/otp/request",
        headers={"User-Agent": mobile_ua, "X-Device-Class": "mobile"},
        json={"identifier": "mobuser", "password": "StrongPass9"},
    )
    assert req_otp.status_code == 200
    time.sleep(0.08)
    code = _extract_code_from_email(sent_emails[-1])

    ver_otp = app_client.post(
        "/api/auth/otp/verify",
        headers={"User-Agent": mobile_ua, "X-Device-Class": "mobile"},
        json={"identifier": "mobuser", "code": code},
    )
    assert ver_otp.status_code == 200
    csrf_tok = ver_otp.get_json()["csrfToken"]
    assert any(a["reason"] == "VERIFIED_OTP_ZEN__MOBILE" for a in store["login_attempts"])

    # 5. Mobile Dashboard cannot reset/enroll keystrokes; Desktop CAN enroll & upgrade to 'full'
    r1, _ = _sample_for_wpm(Config.ENROLLMENT_PHRASE, target_wpm=81.0, seed=51, pattern=rhythm)
    r2, _ = _sample_for_wpm(Config.ENROLLMENT_PHRASE, target_wpm=83.0, seed=52, pattern=rhythm)
    r3, _ = _sample_for_wpm(Config.ENROLLMENT_PHRASE, target_wpm=84.0, seed=53, pattern=rhythm)
    ch1 = app_client.get("/api/auth/challenge").get_json()["challengeNonce"]
    mob_reset = app_client.post(
        "/api/dashboard/reset-keystroke",
        headers={"User-Agent": mobile_ua, "X-Device-Class": "mobile", "X-CSRF-Token": csrf_tok},
        json={
            "password": "StrongPass9",
            "samples": [
                {"phrase": Config.ENROLLMENT_PHRASE, "events": r1},
                {"phrase": Config.ENROLLMENT_PHRASE, "events": r2},
                {"phrase": Config.ENROLLMENT_PHRASE, "events": r3},
            ],
            "challengeNonce": ch1,
        },
    )
    assert mob_reset.status_code == 403
    assert mob_reset.get_json()["code"] == "KEYSTROKE_DESKTOP_ONLY"

    ch2 = app_client.get("/api/auth/challenge").get_json()["challengeNonce"]
    desk_reset = app_client.post(
        "/api/dashboard/reset-keystroke",
        headers={"User-Agent": desktop_ua, "X-Device-Class": "desktop", "X-CSRF-Token": csrf_tok},
        json={
            "password": "StrongPass9",
            "samples": [
                {"phrase": Config.ENROLLMENT_PHRASE, "events": r1},
                {"phrase": Config.ENROLLMENT_PHRASE, "events": r2},
                {"phrase": Config.ENROLLMENT_PHRASE, "events": r3},
            ],
            "challengeNonce": ch2,
        },
    )
    assert desk_reset.status_code == 200
    assert desk_reset.get_json()["enrollmentStatus"] == "full"
    assert store["profiles"][-1]["enrollment_status"] == "full"

    # Keystroke login now succeeds on desktop cleanly!
    sample_pass, _ = _sample_for_wpm(Config.ENROLLMENT_PHRASE, target_wpm=82.0, seed=54, pattern=rhythm)
    ch3 = app_client.get("/api/auth/challenge").get_json()["challengeNonce"]
    ks_pass = app_client.post(
        "/api/auth/login",
        headers={"User-Agent": desktop_ua, "X-Device-Class": "desktop"},
        json={
            "identifier": "mobuser",
            "password": "StrongPass9",
            "phrase": Config.ENROLLMENT_PHRASE,
            "events": sample_pass,
            "challengeNonce": ch3,
        },
    )
    assert ks_pass.status_code == 200
    assert ks_pass.get_json()["user"]["authMethod"] == "keystroke"
    assert any(a["reason"] == "KEYSTROKE_DESKTOP_ONLY__MOBILE" for a in store["login_attempts"])


def test_quiet_session_probe_avoids_anonymous_401(app_client, monkeypatch):
    _setup_mail_and_store(monkeypatch)
    anon_session = app_client.get("/api/auth/session")
    assert anon_session.status_code == 200
    assert anon_session.get_json() == {"authenticated": False, "csrfToken": "", "user": None}

    anon_me = app_client.get("/api/auth/me")
    assert anon_me.status_code == 401


def test_delete_login_attempts_clears_only_current_users_rows(app_client, monkeypatch):
    store, _admin, sent_emails = _setup_mail_and_store(monkeypatch)
    # Add another user's row to verify isolation
    store["login_attempts"].append(
        {
            "id": "other-att-1",
            "user_id": "other-user-999",
            "ip": "203.0.113.2",
            "success": True,
            "reason": "VERIFIED__DESKTOP",
            "created_at": datetime.now(timezone.utc).isoformat(),
        }
    )

    # Unauthenticated request must fail
    assert app_client.delete("/api/dashboard/login-attempts").status_code == 401

    app_client.post(
        "/api/auth/otp/request",
        json={"identifier": "zenuser@example.com", "password": "ValidPass123"},
    )
    time.sleep(0.08)
    code = _extract_code_from_email(sent_emails[0])
    v_res = app_client.post(
        "/api/auth/otp/verify",
        json={"identifier": "zenuser@example.com", "code": code},
    )
    csrf_tok = v_res.get_json()["csrfToken"]
    assert any(a["user_id"] == "u-otp-1" for a in store["login_attempts"])

    del_att = app_client.delete(
        "/api/dashboard/login-attempts",
        headers={"X-CSRF-Token": csrf_tok},
    )
    assert del_att.status_code == 200
    assert "deleted permanently" in del_att.get_json()["message"]
    assert all(a["user_id"] != "u-otp-1" for a in store["login_attempts"])
    assert any(a["user_id"] == "other-user-999" for a in store["login_attempts"])
