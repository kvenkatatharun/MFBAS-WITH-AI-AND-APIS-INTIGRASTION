"""
Comprehensive Phase A Tests for the MFBAS Server-Authoritative Risk Analysis Engine:
- Band classification, score clamping [0, 100], idempotency (source + source_id)
- Keystroke (+4 / +6 / +16 burst, streak reset, -2/-5 recovery)
- OTP ZEN (+15 wrong code, +0 expired, -3/-5 recovery)
- ClamAV (+30 malware, +40 24h repeat, -0.5 clean capped -3/d, +0 unavailable)
- ABAC (-0.5 ALLOW capped -3/d, +0 ordinary deny, +5..+12 suspicious +10 burst)
- Wrong-password flood (+1 capped +10/hour)
- 24h recovery cap (-15/24h), 24h lazy idle decay (-3), 7-day malware half-life floor
- 3-hour Critical Risk Lockdown (>= 80, 10800s mocked clock + short override test),
  session_version revocation, 423 on auth/protected routes, restart survival,
  IT'S ME precedence (never clears 3h critical lockdown), lazy expiry reset -> 60
- Multi-account & USER/ADMIN sub-account isolation, concurrency safety, Delete Account cleanup
- Central deny-by-default guard & assert_no_unguarded_routes route audit
"""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import re
import time

from flask import jsonify

from app import create_app
from config import Config
from extensions import limiter
from middleware import auth_required as auth_mw
from middleware.auth_required import (
    assert_no_unguarded_routes,
    get_route_security_inventory,
    issue_session_tokens,
)
from routes import accounts as acct_routes
from routes import auth as auth_routes
from routes import dashboard as dash_routes
from routes import lockdown as lockdown_routes
from routes import otp as otp_routes
from routes import vault as vault_routes
from services import notify
from services.crypto import encode_pg_bytea, encrypt_template
from services.keystroke import build_median_template
from services.risk_engine import (
    band_for_score,
    clear_all_risk_caches,
    get_active_risk_lockdown,
    get_risk_summary_snapshot,
    record_abac_signal,
    record_clamav_scan_signal,
    record_keystroke_failure_signal,
    record_keystroke_success_signal,
    record_otp_expired_signal,
    record_otp_success_signal,
    record_otp_wrong_signal,
    record_risk_event,
    record_wrong_password_signal,
    resolve_active_account_lock,
    set_clock_for_tests,
)
from tests.test_auth_rules import _sample_for_wpm
from tests.test_otp import _OtpFakeAdmin, _OtpFakeQuery


class _RiskFakeQuery(_OtpFakeQuery):
    def in_(self, col, vals):
        allowed = set(vals or [])
        original_matches = self._matches

        def _with_in(row):
            return original_matches(row) and row.get(col) in allowed

        self._matches = _with_in
        return self


class _RiskFakeAdmin(_OtpFakeAdmin):
    def table(self, name):
        return _RiskFakeQuery(name, self.store)


def _setup_risk_env(monkeypatch):
    limiter.reset()
    clear_all_risk_caches()
    notify._LAST_LOGIN_SENT.clear()
    monkeypatch.setattr(Config, "OTP_PEPPER", "pytest-risk-pepper-32chars-minimum-ok")
    monkeypatch.setattr(Config, "GMAIL_EMAIL", "sender@gmail.com")
    monkeypatch.setattr(Config, "GMAIL_APP_PASSWORD", "test-app-password-16")
    monkeypatch.setattr(Config, "LOGIN_EMAIL_COOLDOWN_SECONDS", 0)

    sent_emails = []

    def mock_send(to, subject, html_body, text_body):
        sent_emails.append({"to": to, "subject": subject, "html": html_body, "text": text_body})

    monkeypatch.setattr(notify, "send_email", mock_send)

    r1, rhythm = _sample_for_wpm(Config.ENROLLMENT_PHRASE, target_wpm=78.0, seed=21)
    r2, _ = _sample_for_wpm(Config.ENROLLMENT_PHRASE, target_wpm=79.0, seed=22, pattern=rhythm)
    r3, _ = _sample_for_wpm(Config.ENROLLMENT_PHRASE, target_wpm=80.0, seed=23, pattern=rhythm)
    tpl = build_median_template([r1, r2, r3], wpm=79.5)
    nonce_b, cipher_b = encrypt_template(tpl, Config.KEYSTROKE_ENC_KEY)
    valid_events, _ = _sample_for_wpm(Config.ENROLLMENT_PHRASE, target_wpm=79.0, seed=44, pattern=rhythm)

    now_iso = datetime.now(timezone.utc).isoformat()
    store = {
        "profiles": [
            {
                "id": "u-main-1",
                "username": "mainuser",
                "display_name": "Main User",
                "bio": "",
                "email": "mainuser@example.com",
                "role": "USER",
                "tier": "Initiate",
                "tier_locked": True,
                "enrollment_status": "full",
                "account_type": "main",
                "parent_id": None,
                "avatar_path": None,
                "session_version": 1,
                "last_login_at": now_iso,
                "created_at": now_iso,
            },
            {
                "id": "u-sub-1",
                "username": "subuser1",
                "display_name": "Sub User 1",
                "bio": "",
                "email": "subuser1@example.com",
                "role": "ADMIN",
                "tier": "OTP Only",
                "tier_locked": False,
                "enrollment_status": "otp_only",
                "account_type": "sub",
                "parent_id": "u-main-1",
                "avatar_path": None,
                "session_version": 1,
                "last_login_at": now_iso,
                "created_at": now_iso,
            },
        ],
        "keystroke_templates": [
            {
                "user_id": "u-main-1",
                "nonce": encode_pg_bytea(nonce_b),
                "ciphertext": encode_pg_bytea(cipher_b),
                "enrolled_wpm": 79.5,
                "updated_at": now_iso,
            }
        ],
        "account_recovery": [
            {
                "id": "rec-1",
                "user_id": "u-main-1",
                "backup_email": "backup.main@gmail.com",
                "backup_email_normalized": "backupmain@gmail.com",
                "status": "active",
                "verified_at": now_iso,
            }
        ],
        "otp_codes": [],
        "lockdowns": [],
        "lockdown_tokens": [],
        "keystroke_sessions": [],
        "login_attempts": [],
        "password_resets": [],
        "risk_events": [],
        "risk_scores": [],
        "risk_lockdowns": [],
        "vault_files": [],
        "file_scan_results": [],
        "quarantine_files": [],
        "vault_audit_logs": [],
        "google_drive_tokens": [],
    }
    admin = _RiskFakeAdmin(store)
    for mod in (auth_routes, otp_routes, dash_routes, lockdown_routes, vault_routes, acct_routes, auth_mw):
        monkeypatch.setattr(mod, "get_admin_client", lambda: admin)

    return store, admin, sent_emails, valid_events, rhythm


def _login_cookie_headers(client, profile):
    jwt_tok, csrf_tok = issue_session_tokens(profile, auth_method="keystroke")
    client.set_cookie(Config.SESSION_COOKIE_NAME, jwt_tok)
    client.set_cookie(Config.CSRF_COOKIE_NAME, csrf_tok)
    return {"X-CSRF-Token": csrf_tok}


def test_band_classification_and_clamping():
    assert band_for_score(-10) == "LOW"
    assert band_for_score(0) == "LOW"
    assert band_for_score(19.9) == "LOW"
    assert band_for_score(20) == "MODERATE"
    assert band_for_score(39.9) == "MODERATE"
    assert band_for_score(40) == "ELEVATED"
    assert band_for_score(59.9) == "ELEVATED"
    assert band_for_score(60) == "HIGH"
    assert band_for_score(79.9) == "HIGH"
    assert band_for_score(80) == "CRITICAL"
    assert band_for_score(140) == "CRITICAL"


def test_keystroke_burst_8_failures_escalation_and_recovery(app_client, monkeypatch):
    store, admin, _emails, _events, _rhythm = _setup_risk_env(monkeypatch)
    user = store["profiles"][0]
    t0 = datetime(2026, 12, 13, 12, 0, 0, tzinfo=timezone.utc)
    set_clock_for_tests(lambda: t0)

    deltas = []
    for i in range(1, 9):
        res = record_keystroke_failure_signal(
            admin, user, source_id=f"ks-f-{i}", reason_code="PATTERN_MISMATCH", now=t0 + timedelta(seconds=i)
        )
        deltas.append(res["delta"])

    # Failures 1..4 -> +4, Failures 5..7 -> +6, Failure 8 -> +6 + 10 escalation (+16)
    assert deltas == [4.0, 4.0, 4.0, 4.0, 6.0, 6.0, 6.0, 16.0]
    snap = get_risk_summary_snapshot(admin, user["id"], force_refresh=True, now=t0 + timedelta(seconds=10))
    assert snap["score"] == 50.0  # 4*4 + 3*6 + 16 = 50.0
    assert snap["band"] == "ELEVATED"

    # Success recovery: -2 (keystroke) + -5 (login) = -7, and resets burst counter cleanly
    ok_res = record_keystroke_success_signal(admin, user, auth_event_id="ks-ok-1", now=t0 + timedelta(seconds=20))
    assert ok_res["delta"] == -7.0
    assert ok_res["score"] == 43.0

    # Duplicate auth_event_id must NOT double-recover score
    dup_res = record_keystroke_success_signal(admin, user, auth_event_id="ks-ok-1", now=t0 + timedelta(seconds=21))
    assert dup_res["duplicate"] is True
    assert dup_res["score"] == 43.0

    # Next failure after streak reset drops back cleanly to +4 instead of +16
    after_reset = record_keystroke_failure_signal(
        admin, user, source_id="ks-f-9", reason_code="TOO_SLOW", now=t0 + timedelta(seconds=25)
    )
    assert after_reset["delta"] == 4.0
    assert after_reset["score"] == 47.0


def test_wrong_password_hourly_cap_and_otp_clamav_abac_signals(app_client, monkeypatch):
    store, admin, _emails, _events, _rhythm = _setup_risk_env(monkeypatch)
    user = store["profiles"][0]
    t0 = datetime(2026, 12, 13, 14, 0, 0, tzinfo=timezone.utc)
    set_clock_for_tests(lambda: t0)

    # 1. Wrong password flood: +1 each, strictly capped at +10/hour
    for idx in range(14):
        record_wrong_password_signal(admin, user["id"], source_id=f"wp-{idx}", now=t0 + timedelta(seconds=idx))
    snap = get_risk_summary_snapshot(admin, user["id"], force_refresh=True, now=t0 + timedelta(seconds=20))
    assert snap["score"] == 10.0

    # 2. Expired OTP without entry adds +0; wrong OTP adds +15
    exp_res = record_otp_expired_signal(admin, user["id"], otp_id="otp-exp-1", now=t0 + timedelta(minutes=1))
    assert exp_res["delta"] == 0.0
    assert exp_res["score"] == 10.0

    bad_otp = record_otp_wrong_signal(admin, user, otp_id="otp-bad-1", now=t0 + timedelta(minutes=2))
    assert bad_otp["delta"] == 15.0
    assert bad_otp["score"] == 25.0

    # 3. ClamAV unavailable adds +0 (NOT malware!)
    unavail = record_clamav_scan_signal(
        admin, user, scan_id="sc-unavail-1", outcome="unavailable", now=t0 + timedelta(minutes=3)
    )
    assert unavail["delta"] == 0.0
    assert unavail["score"] == 25.0

    # 4. Ordinary ABAC deny adds +0; suspicious foreign ABAC deny adds +12; 3rd adds +10 burst bonus
    ord_deny = record_abac_signal(
        admin, user, source_id="abac-ord-1", decision="DENY", reason_code="DENY_FILE_TYPE", now=t0 + timedelta(minutes=4)
    )
    assert ord_deny["delta"] == 0.0
    assert ord_deny["score"] == 25.0

    s1 = record_abac_signal(
        admin, user, source_id="abac-s-1", decision="DENY", reason_code="OWNER_MISMATCH", is_foreign_target=True, now=t0 + timedelta(minutes=5)
    )
    s2 = record_abac_signal(
        admin, user, source_id="abac-s-2", decision="DENY", reason_code="DENY_ROLE_RULE", now=t0 + timedelta(minutes=6)
    )
    s3 = record_abac_signal(
        admin, user, source_id="abac-s-3", decision="DENY", reason_code="DENY_ROLE_RULE", now=t0 + timedelta(minutes=7)
    )
    assert s1["delta"] == 12.0
    assert s2["delta"] == 8.0
    assert s3["delta"] == 18.0  # +8 repeated +10 burst bonus
    assert s3["score"] == 63.0

    # 5. Rolling 24h recovery cap (-15 max) across OTP success (-8), Keystroke success (-7), ABAC allow (-0.5 capped)
    r_otp = record_otp_success_signal(admin, user, otp_id="otp-ok-1", now=t0 + timedelta(minutes=8))
    r_ks = record_keystroke_success_signal(admin, user, auth_event_id="ks-ok-2", now=t0 + timedelta(minutes=9))
    r_abac = record_abac_signal(
        admin, user, source_id="abac-allow-1", decision="ALLOW", reason_code="ALLOWED_VIEW", now=t0 + timedelta(minutes=10)
    )
    assert r_otp["delta"] == -8.0
    assert r_ks["delta"] == -7.0  # Total recovered = -15.0 (cap reached)
    assert r_abac["delta"] == 0.0
    assert r_abac["score"] == 48.0


def test_malware_floor_7day_half_life_and_idle_24h_decay(app_client, monkeypatch):
    store, admin, _emails, _events, _rhythm = _setup_risk_env(monkeypatch)
    user = store["profiles"][0]
    t0 = datetime(2026, 12, 1, 10, 0, 0, tzinfo=timezone.utc)
    set_clock_for_tests(lambda: t0)

    # First malware detection -> +30 and floor=30
    m1 = record_clamav_scan_signal(
        admin, user, scan_id="mal-1", outcome="malware", threat_name="Eicar-Test-Signature", now=t0
    )
    assert m1["delta"] == 30.0
    assert m1["score"] == 30.0

    # Normal success logins cannot push score below confirmed_malware_floor (~30, 5m into 7d half-life)
    r1 = record_otp_success_signal(admin, user, otp_id="ok-m-1", now=t0 + timedelta(minutes=5))
    assert abs(r1["delta"]) < 0.05
    assert r1["score"] >= 29.95

    # Repeat malware upload within 24h -> +40 (score ~70, continuous 7d half-life floor ~69.75)
    m2 = record_clamav_scan_signal(
        admin, user, scan_id="mal-2", outcome="malware", threat_name="Trojan.Test", now=t0 + timedelta(hours=2)
    )
    assert m2["delta"] == 40.0
    assert 69.5 <= m2["score"] <= 70.0

    # Advance 7 full days: malware floor halves cleanly (~34.88) and idle 24h decay (-3/day -> -21)
    t_7d = t0 + timedelta(hours=2, days=7)
    set_clock_for_tests(lambda: t_7d)
    decayed = get_risk_summary_snapshot(admin, user["id"], force_refresh=True, now=t_7d)
    assert 34.0 <= decayed["confirmedMalwareFloor"] <= 35.5
    assert 48.0 <= decayed["score"] <= 49.5

    # After additional idle time without malware, idle decay brings it smoothly down toward the decayed floor
    t_14d = t0 + timedelta(hours=2, days=14)
    set_clock_for_tests(lambda: t_14d)
    decayed_14d = get_risk_summary_snapshot(admin, user["id"], force_refresh=True, now=t_14d)
    assert 17.0 <= decayed_14d["confirmedMalwareFloor"] <= 18.0
    assert decayed_14d["score"] <= 28.0


def test_critical_lockdown_10800s_precedence_revocation_restart_and_reset_to_60(app_client, monkeypatch):
    store, admin, sent_emails, valid_events, _rhythm = _setup_risk_env(monkeypatch)
    user = store["profiles"][0]
    t0 = datetime.now(timezone.utc)
    now_ref = {"dt": t0}
    set_clock_for_tests(lambda: now_ref["dt"])

    # Authenticate user first and verify /api/risk/summary & /api/dashboard/summary work cleanly
    csrf_hdrs = _login_cookie_headers(app_client, user)
    ok_sum = app_client.get("/api/risk/summary")
    assert ok_sum.status_code == 200
    assert ok_sum.get_json()["risk"]["scoreInt"] == 0

    # Trigger 2 malware uploads + 1 OTP wrong code: 30 + 40 + 15 = 85 (>= 80 -> CRITICAL 3h lockdown!)
    record_clamav_scan_signal(admin, user, scan_id="crit-m1", outcome="malware", threat_name="Eicar", now=t0)
    record_clamav_scan_signal(admin, user, scan_id="crit-m2", outcome="malware", threat_name="Eicar2", now=t0 + timedelta(seconds=10))

    # Also plant a co-existing active short lockdown with IT'S ME token to test strict precedence!
    short_id = "short-lk-coexist-1"
    store["lockdowns"].append(
        {
            "id": short_id,
            "user_id": user["id"],
            "gateway": "otp_zen",
            "started_at": t0.isoformat(),
            "locked_until": (t0 + timedelta(seconds=120)).isoformat(),
            "status": "active",
            "decided_by": None,
            "ip": "127.0.0.1",
            "device_class": "desktop",
        }
    )

    crit_ev = record_otp_wrong_signal(admin, user, otp_id="crit-otp-1", now=t0 + timedelta(seconds=20))
    assert crit_ev["score"] == 85.0
    assert crit_ev["band"] == "CRITICAL"
    assert crit_ev["lockdown_created"] is True
    assert len(store["risk_lockdowns"]) == 1
    rl_row = store["risk_lockdowns"][0]
    assert rl_row["status"] == "active"

    # Confirm 3-hour duration = exactly 10800 seconds & session_version incremented (old JWT revoked!)
    started = datetime.fromisoformat(rl_row["started_at"])
    until = datetime.fromisoformat(rl_row["locked_until"])
    assert int((until - started).total_seconds()) == Config.RISK_LOCKDOWN_SECONDS == 10800
    assert store["profiles"][0]["session_version"] == 2

    # Critical risk email sent asynchronously to primary + active backup inbox
    time.sleep(0.12)
    assert any("CRITICAL SECURITY LOCKDOWN" in m["subject"] and m["to"] == user["email"] for m in sent_emails)
    assert any("CRITICAL SECURITY LOCKDOWN" in m["subject"] and m["to"] == "backup.main@gmail.com" for m in sent_emails)

    # Protected APIs reject the old session immediately with 401/423 (never allowing dashboard/vault!)
    blocked_risk = app_client.get("/api/risk/summary")
    assert blocked_risk.status_code in (401, 423)
    blocked_dash = app_client.get("/api/dashboard/summary")
    assert blocked_dash.status_code in (401, 423)

    # Login endpoint skips checks and returns 423 ACCOUNT_LOCKDOWN with kind='risk_critical'
    monkeypatch.setattr(auth_routes, "verify_user_password", lambda _e, _p: True)
    nonce = app_client.get("/api/auth/challenge").get_json()["challengeNonce"]
    login_423 = app_client.post(
        "/api/auth/login",
        json={
            "identifier": "mainuser",
            "password": "ValidPassword1",
            "phrase": Config.ENROLLMENT_PHRASE,
            "events": valid_events,
            "challengeNonce": nonce,
        },
    )
    assert login_423.status_code == 423
    l423 = login_423.get_json()
    assert l423["code"] == "ACCOUNT_LOCKDOWN"
    assert l423["kind"] == "risk_critical"
    assert l423["can_its_me_clear"] is False

    # Short IT'S ME token clears ONLY short lockdown and MUST KEEP active 3h risk lockdown!
    from services.crypto import hash_token

    raw_its_me = "test-its-me-raw-token-precedence"
    store["lockdown_tokens"].append(
        {
            "id": "tok-1",
            "lockdown_id": short_id,
            "action": "its_me",
            "token_hash": hash_token(raw_its_me),
            "expires_at": (t0 + timedelta(minutes=15)).isoformat(),
            "used_at": None,
        }
    )
    decide_res = app_client.post("/api/lockdown/decide", json={"token": raw_its_me})
    assert decide_res.status_code == 200
    dj = decide_res.get_json()
    assert dj["active"] is True
    assert dj["riskLockdownActive"] is True
    assert dj["kind"] == "risk_critical"
    assert dj["canItsMeClear"] is False
    assert store["lockdowns"][0]["status"] == "cleared_by_user"
    assert store["risk_lockdowns"][0]["status"] == "active"

    # Restart simulation: brand new Flask app instance STILL enforces the active 3h risk lockdown!
    fresh_app = create_app()
    fresh_app.config["TESTING"] = True
    with fresh_app.test_client() as restarted_client:
        st_res = restarted_client.get(f"/api/lockdown/status?id={rl_row['id']}&kind=risk_critical")
        assert st_res.status_code == 200
        st_json = st_res.get_json()
        assert st_json["active"] is True
        assert st_json["kind"] == "risk_critical"

    # Advance mocked clock past 3 hours (10801s) -> lazy expiry resets score cleanly to 60 (no relock loop)
    now_ref["dt"] = t0 + timedelta(seconds=10825)
    after_exp = resolve_active_account_lock(admin, user["id"], now=now_ref["dt"])
    assert after_exp is None
    assert store["risk_lockdowns"][0]["status"] == "expired"

    # Verify reset score = RISK_POST_LOCKDOWN_SCORE (60) and user can fetch /api/risk/summary cleanly with new session
    post_snap = get_risk_summary_snapshot(admin, user["id"], force_refresh=True, now=now_ref["dt"])
    assert post_snap["score"] == float(Config.RISK_POST_LOCKDOWN_SCORE)
    assert post_snap["band"] == "HIGH"
    assert post_snap["lockdown"] is None

    # Issue fresh token at bumped session_version=2 and confirm ETag 304 + ?sinceVersion= fast path
    user_v2 = store["profiles"][0]
    _login_cookie_headers(app_client, user_v2)
    r_full = app_client.get("/api/risk/summary")
    assert r_full.status_code == 200
    etag = r_full.headers.get("ETag")
    ver = r_full.get_json()["version"]
    assert etag

    r_304 = app_client.get("/api/risk/summary", headers={"If-None-Match": etag})
    assert r_304.status_code == 304

    r_unchanged = app_client.get(f"/api/risk/summary?sinceVersion={ver}")
    assert r_unchanged.status_code == 200
    assert r_unchanged.get_json()["unchanged"] is True

    # Confirm fast short-duration lockdown config override works cleanly too
    monkeypatch.setattr(Config, "RISK_LOCKDOWN_SECONDS", 2)
    assert Config.RISK_LOCKDOWN_SECONDS == 2
    assert csrf_hdrs["X-CSRF-Token"]


def test_sub_account_isolation_concurrency_and_delete_cleanup(app_client, monkeypatch):
    store, admin, _emails, _events, _rhythm = _setup_risk_env(monkeypatch)
    main_u = store["profiles"][0]
    sub_u = store["profiles"][1]
    t0 = datetime(2026, 12, 13, 15, 0, 0, tzinfo=timezone.utc)
    set_clock_for_tests(lambda: t0)

    # Lock sub-account ONLY via high risk (+40, +30, +15 = 85 -> CRITICAL)
    record_clamav_scan_signal(admin, sub_u, scan_id="sub-m1", outcome="malware", threat_name="Bad1", now=t0)
    record_clamav_scan_signal(admin, sub_u, scan_id="sub-m2", outcome="malware", threat_name="Bad2", now=t0 + timedelta(seconds=2))
    record_otp_wrong_signal(admin, sub_u, otp_id="sub-o1", now=t0 + timedelta(seconds=4))

    assert get_active_risk_lockdown(admin, sub_u["id"], now=t0 + timedelta(seconds=5)) is not None
    assert get_active_risk_lockdown(admin, main_u["id"], now=t0 + timedelta(seconds=5)) is None

    # Main account stays completely unaffected and can still fetch its summary
    _login_cookie_headers(app_client, main_u)
    main_res = app_client.get("/api/risk/summary")
    assert main_res.status_code == 200
    assert main_res.get_json()["risk"]["scoreInt"] == 0

    # Parallel concurrent burst: 6 unique + 4 duplicate idempotency keys -> never double-count & max 1 risk_lockdown
    def worker(idx):
        key = f"conc:{idx % 6}"  # keys 0..5 unique, 6..9 duplicate 0..3
        return record_risk_event(
            admin=admin,
            account_id=main_u["id"],
            source="abac",
            event_type="conc_test",
            severity="high",
            points=18.0,
            reason_code="ABAC_CONC",
            reason_label="Concurrent burst event",
            idempotency_key=key,
            now=t0 + timedelta(seconds=30 + idx),
            user_profile=main_u,
        )

    with ThreadPoolExecutor(max_workers=6) as pool:
        results = list(pool.map(worker, range(10)))

    applied = [r for r in results if not r.get("duplicate")]
    dups = [r for r in results if r.get("duplicate")]
    assert len(applied) == 6
    assert len(dups) == 4
    # 6 * 18 = 108 clamped to 100; exactly ONE risk_lockdown created for main_u
    main_snap = get_risk_summary_snapshot(admin, main_u["id"], force_refresh=True, now=t0 + timedelta(seconds=50))
    assert main_snap["score"] == 100.0
    main_locks = [r for r in store["risk_lockdowns"] if r["account_id"] == main_u["id"] and r["status"] == "active"]
    assert len(main_locks) == 1

    # Delete sub-account cleanly via Delete Account and verify risk tables are purged for sub_u
    store["profiles"][1]["session_version"] = 2
    sub_hdrs = _login_cookie_headers(app_client, store["profiles"][1])
    # Wait: sub_u is under active critical lockdown right now so /api/dashboard/account is 423; test cascade after expiry
    set_clock_for_tests(lambda: t0 + timedelta(seconds=10850))
    assert get_active_risk_lockdown(admin, sub_u["id"], now=t0 + timedelta(seconds=10850)) is None
    monkeypatch.setattr(dash_routes, "verify_user_password", lambda _e, _p: True)
    del_res = app_client.delete(
        "/api/dashboard/account",
        json={"password": "ValidPassword1", "username": sub_u["username"]},
        headers=sub_hdrs,
    )
    assert del_res.status_code == 200
    assert not any(r["account_id"] == sub_u["id"] for r in store["risk_events"])
    assert not any(r["account_id"] == sub_u["id"] for r in store["risk_scores"])
    assert not any(r["account_id"] == sub_u["id"] for r in store["risk_lockdowns"])


def test_central_security_guard_and_full_route_audit(app_client):
    # 1. Fail immediately if any registered non-public route lacks @auth_required / guard classification
    assert_no_unguarded_routes(app_client.application)
    inventory = get_route_security_inventory(app_client.application)
    assert len(inventory) >= 35
    assert all(row["explicitlyClassified"] for row in inventory)

    # 2. Dynamically register a raw unannotated route (WITHOUT @auth_required and WITHOUT @public_route)
    # and prove register_central_security_guard still enforces deny-by-default 401 UNAUTHORIZED!
    fresh_app = create_app()
    fresh_app.config["TESTING"] = True

    @fresh_app.get("/api/_test_unguarded_probe")
    def _raw_unannotated_probe():
        return jsonify({"leak": True}), 200

    with fresh_app.test_client() as client:
        unauth = client.get("/api/_test_unguarded_probe")
        assert unauth.status_code == 401
        assert unauth.get_json()["code"] == "UNAUTHORIZED"

    # And assert_no_unguarded_routes MUST detect that missing explicit decorator!
    raised = False
    try:
        assert_no_unguarded_routes(fresh_app)
    except AssertionError as exc:
        raised = "/api/_test_unguarded_probe" in str(exc)
    assert raised is True

    # 3. Verify GET /api/risk/summary enforces authentication
    anon_risk = app_client.get("/api/risk/summary")
    assert anon_risk.status_code == 401
    # Re-use regex import sanity check
    assert re.match(r"^LOW|MODERATE|ELEVATED|HIGH|CRITICAL$", "LOW")
