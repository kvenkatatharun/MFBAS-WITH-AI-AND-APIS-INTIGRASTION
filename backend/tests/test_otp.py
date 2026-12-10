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
        record = dict(row)
        record.setdefault("id", f"{self.table_name}-{len(self.store.setdefault(self.table_name, [])) + 1}")
        self.store.setdefault(self.table_name, []).append(record)
        self._inserted = [record]
        self._mode = "insert"
        return self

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
            matched.sort(key=lambda r: str(r.get(self._order_col) or ""), reverse=self._order_desc)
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
    store, _admin, sent_emails = _setup_mail_and_store(monkeypatch)
    r = app_client.post(
        "/api/auth/otp/request",
        json={"identifier": "zenuser", "password": "ValidPass123"},
    )
    assert r.status_code == 200
    time.sleep(0.08)
    real_code = _extract_code_from_email(sent_emails[0])
    wrong_code = "00001" if real_code != "00001" else "00002"

    for attempt_idx in range(1, 6):
        res = app_client.post(
            "/api/auth/otp/verify",
            json={"identifier": "zenuser", "code": wrong_code},
        )
        assert res.status_code == 422
        assert res.get_json()["code"] == "OTP_INVALID"
        assert res.get_json()["remainingAttempts"] == 5 - attempt_idx

    # Even the real code cannot pass after 5 wrong tries killed it
    after_dead = app_client.post(
        "/api/auth/otp/verify",
        json={"identifier": "zenuser", "code": real_code},
    )
    assert after_dead.status_code == 422
    assert store["otp_codes"][0]["used_at"] is not None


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
    # Code #1 must now be invalidated by newer resend codes
    old_try = app_client.post(
        "/api/auth/otp/verify",
        json={"identifier": "zenuser@example.com", "code": code1},
    )
    assert old_try.status_code == 422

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

    # Insert 10 OTP_INVALID failure rows to verify 423 OTP_LOCKED enforcement
    now_iso = datetime.now(timezone.utc).isoformat()
    for _ in range(10):
        store["login_attempts"].append(
            {
                "id": f"fail-{len(store['login_attempts'])}",
                "user_id": "u-otp-1",
                "ip": "127.0.0.1",
                "success": False,
                "reason": "OTP_INVALID",
                "created_at": now_iso,
            }
        )
    locked_req = app_client.post(
        "/api/auth/otp/request",
        json={"identifier": "zenuser@example.com", "password": "ValidPass123"},
    )
    assert locked_req.status_code == 423
    assert locked_req.get_json()["code"] == "OTP_LOCKED"

    # Account delete clears otp_codes alongside keystroke_templates, login_attempts, profiles, auth_user
    del_res = app_client.delete(
        "/api/dashboard/account",
        headers={"X-CSRF-Token": csrf_tok},
        json={"username": "zenuser", "password": "ValidPass123"},
    )
    assert del_res.status_code == 200
    assert store["otp_codes"] == []
    assert store["keystroke_templates"] == []
    assert store["login_attempts"] == []
    assert store["profiles"] == []
    assert fake_admin.deleted_auth_ids == ["u-otp-1"]
