"""
Comprehensive Phase B & C Verification Tests:
- Phase C: Device baseline & IPinfo caching (private IPs skip external HTTP)
- Phase C: Solo unknown device (+0), solo unusual location (+0), large verified file (+0)
- Phase C: Combined unknown device + unusual location (+8), trusted device recovery (-1)
- Phase C: Correlations (8 keystroke fails -> OTP fail +15; malware -> repeat upload +15; repeated ABAC -> suspicious access +10)
- Phase B: Gemini AI Risk Explainer PII redaction, version cache, deterministic fallback
- Phase B: Filtered/paginated ledger, Security Triangle 3-axis pressures, /api/risk/context,
  strict ADMIN-only /api/risk/admin/overview (USER -> 403), Delete Account cleanup, Route Audit
"""
from datetime import datetime, timedelta, timezone

from config import Config
from extensions import limiter
from middleware import auth_required as auth_mw
from middleware.auth_required import assert_no_unguarded_routes, issue_session_tokens
from routes import accounts as acct_routes
from routes import auth as auth_routes
from routes import dashboard as dash_routes
from routes import lockdown as lockdown_routes
from routes import otp as otp_routes
from routes import vault as vault_routes
from services import notify
from services.risk_ai import (
    clear_explain_cache,
    set_gemini_caller_for_tests,
)
from services.risk_context import (
    clear_ipinfo_cache,
    evaluate_auth_context_and_correlations,
    evaluate_vault_context_and_correlations,
    lookup_ipinfo,
    set_ipinfo_fetcher_for_tests,
)
from services.risk_engine import (
    clear_all_risk_caches,
    get_risk_summary_snapshot,
    record_abac_signal,
    record_clamav_scan_signal,
    record_keystroke_failure_signal,
    record_otp_wrong_signal,
    set_clock_for_tests,
)
from tests.test_risk_engine import _RiskFakeAdmin


def _setup_bc_env(monkeypatch):
    limiter.reset()
    clear_all_risk_caches()
    clear_ipinfo_cache()
    clear_explain_cache()
    set_ipinfo_fetcher_for_tests(None)
    set_gemini_caller_for_tests(None)
    notify._LAST_LOGIN_SENT.clear()
    monkeypatch.setattr(Config, "OTP_PEPPER", "pytest-phasebc-pepper-32chars-minimum")

    now_iso = datetime.now(timezone.utc).isoformat()
    store = {
        "profiles": [
            {
                "id": "u-bc-user",
                "username": "alice_sec",
                "display_name": "Alice Sec",
                "bio": "",
                "email": "alice.private@example.com",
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
                "id": "u-bc-admin",
                "username": "root_admin",
                "display_name": "Root Admin",
                "bio": "",
                "email": "admin.private@example.com",
                "role": "ADMIN",
                "tier": "Sentinel",
                "tier_locked": True,
                "enrollment_status": "full",
                "account_type": "main",
                "parent_id": None,
                "avatar_path": None,
                "session_version": 1,
                "last_login_at": now_iso,
                "created_at": now_iso,
            },
        ],
        "risk_events": [],
        "risk_scores": [],
        "risk_lockdowns": [],
        "risk_context_profiles": [],
        "lockdowns": [],
        "lockdown_tokens": [],
        "keystroke_templates": [],
        "keystroke_sessions": [],
        "otp_codes": [],
        "login_attempts": [],
        "password_resets": [],
        "account_recovery": [],
        "vault_files": [],
        "file_scan_results": [],
        "quarantine_files": [],
        "vault_audit_logs": [],
        "google_drive_tokens": [],
    }
    admin = _RiskFakeAdmin(store)
    for mod in (auth_routes, otp_routes, dash_routes, lockdown_routes, vault_routes, acct_routes, auth_mw):
        monkeypatch.setattr(mod, "get_admin_client", lambda: admin)
    return store, admin


def _cookie_headers(client, profile):
    jwt_tok, csrf_tok = issue_session_tokens(profile, auth_method="keystroke")
    client.set_cookie(Config.SESSION_COOKIE_NAME, jwt_tok)
    client.set_cookie(Config.CSRF_COOKIE_NAME, csrf_tok)
    return {"X-CSRF-Token": csrf_tok}


def test_ipinfo_local_skip_zero_penalty_solo_context_and_combined_plus8(app_client, monkeypatch):
    store, admin = _setup_bc_env(monkeypatch)
    user = store["profiles"][0]
    t0 = datetime(2026, 12, 13, 10, 0, 0, tzinfo=timezone.utc)
    set_clock_for_tests(lambda: t0)

    fetch_calls = []

    def mock_ipinfo(ip_addr):
        fetch_calls.append(ip_addr)
        if ip_addr.startswith("81.2."):
            return {"country": "DE", "region": "Berlin", "city": "Berlin", "org": "AS3320 Deutsche Telekom"}
        return {"country": "US", "region": "California", "city": "San Jose", "org": "AS15169 Google LLC"}

    set_ipinfo_fetcher_for_tests(mock_ipinfo)

    # 1. Private/loopback IP skips external HTTP cleanly
    local_info = lookup_ipinfo("127.0.0.1")
    assert local_info["isLocal"] is True
    assert len(fetch_calls) == 0

    # 2. First clean login anchors Chrome/Windows in US -> 0 penalty, trusted created
    ua_win = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/130.0.0.0"
    evaluate_auth_context_and_correlations(
        admin,
        user,
        ip="8.8.8.8",
        user_agent=ua_win,
        device_class="desktop",
        auth_event_id="ev-base-1",
        method="keystroke",
        outcome="success",
        now=t0,
    )
    assert len(fetch_calls) == 1
    assert len(store["risk_context_profiles"]) == 1
    assert store["risk_context_profiles"][0]["trusted"] is True
    assert get_risk_summary_snapshot(admin, user["id"], force_refresh=True, now=t0)["score"] == 0.0

    # 3. Unknown device ALONE (Safari/macOS from SAME country US) -> +0 points strictly
    ua_mac = "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0) Safari/605.1.15"
    res_dev_only = evaluate_auth_context_and_correlations(
        admin,
        user,
        ip="8.8.8.8",
        user_agent=ua_mac,
        device_class="desktop",
        auth_event_id="ev-dev-only",
        method="otp_zen",
        outcome="fail",
        now=t0 + timedelta(minutes=2),
    )
    assert res_dev_only["deviceKnown"] is False
    assert res_dev_only["unusualLocation"] is False
    assert res_dev_only["events"][0]["delta"] == 0.0
    assert get_risk_summary_snapshot(admin, user["id"], force_refresh=True, now=t0 + timedelta(minutes=2))["score"] == 0.0

    # 4. Unusual location ALONE (KNOWN Chrome/Windows from DE) -> +0 points strictly
    res_loc_only = evaluate_auth_context_and_correlations(
        admin,
        user,
        ip="81.2.69.142",
        user_agent=ua_win,
        device_class="desktop",
        auth_event_id="ev-loc-only",
        method="keystroke",
        outcome="fail",
        now=t0 + timedelta(minutes=4),
    )
    assert res_loc_only["deviceKnown"] is True
    assert res_loc_only["unusualLocation"] is True
    assert res_loc_only["events"][0]["delta"] == 0.0
    assert get_risk_summary_snapshot(admin, user["id"], force_refresh=True, now=t0 + timedelta(minutes=4))["score"] == 0.0

    # 5. Unknown device + unusual location TOGETHER -> +8 correlation (idempotent per day!)
    ua_linux_unknown = "Mozilla/5.0 (X11; Linux x86_64) Firefox/129.0"
    res_combo = evaluate_auth_context_and_correlations(
        admin,
        user,
        ip="81.2.69.199",
        user_agent=ua_linux_unknown,
        device_class="desktop",
        auth_event_id="ev-combo-1",
        method="keystroke",
        outcome="fail",
        now=t0 + timedelta(minutes=6),
    )
    assert res_combo["deviceKnown"] is False
    assert res_combo["unusualLocation"] is True
    assert res_combo["events"][0]["delta"] == 8.0
    assert get_risk_summary_snapshot(admin, user["id"], force_refresh=True, now=t0 + timedelta(minutes=6))["score"] == 8.0

    # 6. Clean login from trusted baseline Chrome/Windows awards -1.0 recovery (score 8 -> 7)
    res_trusted = evaluate_auth_context_and_correlations(
        admin,
        user,
        ip="8.8.8.8",
        user_agent=ua_win,
        device_class="desktop",
        auth_event_id="ev-trust-ok-1",
        method="keystroke",
        outcome="success",
        now=t0 + timedelta(minutes=8),
    )
    assert any(ev["delta"] == -1.0 for ev in res_trusted["events"])
    assert get_risk_summary_snapshot(admin, user["id"], force_refresh=True, now=t0 + timedelta(minutes=8))["score"] == 7.0

    # 7. Large verified file size alone (>25 MB ALLOW) adds +0 cleanly
    f_ev = evaluate_vault_context_and_correlations(
        admin,
        user,
        scan_id="big-clean-1",
        outcome="ALLOW",
        file_size=40 * 1024 * 1024,
        category="video",
        now=t0 + timedelta(minutes=10),
    )
    assert f_ev[0]["delta"] == 0.0
    assert get_risk_summary_snapshot(admin, user["id"], force_refresh=True, now=t0 + timedelta(minutes=10))["score"] == 7.0


def test_correlations_ks8_otp_malware_upload_and_abac_burst(app_client, monkeypatch):
    store, admin = _setup_bc_env(monkeypatch)
    user = store["profiles"][0]
    t0 = datetime(2026, 12, 13, 11, 0, 0, tzinfo=timezone.utc)
    set_clock_for_tests(lambda: t0)

    # 1. 8 keystroke failures (+4*4 + 3*6 + 16 = 50), followed by wrong OTP (+15) + CORR_KS8_THEN_OTP_FAIL (+15) -> 80!
    for idx in range(1, 9):
        record_keystroke_failure_signal(
            admin, user, source_id=f"c-ks-{idx}", reason_code="PATTERN_MISMATCH", now=t0 + timedelta(seconds=idx)
        )
    record_otp_wrong_signal(admin, user, otp_id="c-otp-1", now=t0 + timedelta(seconds=20))
    res_corr_1 = evaluate_auth_context_and_correlations(
        admin,
        user,
        ip="127.0.0.1",
        user_agent="TestUA",
        device_class="desktop",
        auth_event_id="c-otp-1",
        method="otp_zen",
        outcome="fail",
        now=t0 + timedelta(seconds=21),
    )
    corr1_deltas = [e["delta"] for e in res_corr_1["events"] if e.get("delta", 0) > 0]
    assert corr1_deltas == [15.0]
    snap1 = get_risk_summary_snapshot(admin, user["id"], force_refresh=True, now=t0 + timedelta(seconds=22))
    assert snap1["score"] == 80.0
    assert snap1["band"] == "CRITICAL"

    # Second OTP fail referencing same burst MUST NOT double-count CORR_KS8_THEN_OTP_FAIL (+15 once per incident)
    res_corr_1_dup = evaluate_auth_context_and_correlations(
        admin,
        user,
        ip="127.0.0.1",
        user_agent="TestUA",
        device_class="desktop",
        auth_event_id="c-otp-2",
        method="otp_zen",
        outcome="fail",
        now=t0 + timedelta(seconds=25),
    )
    assert all(e.get("duplicate") or e.get("delta", 0) == 0 for e in res_corr_1_dup["events"])

    # 2. Sub/Admin isolated test for Malware -> repeat upload (+15) and Repeated ABAC -> suspicious (+10)
    u2 = store["profiles"][1]
    record_clamav_scan_signal(admin, u2, scan_id="m-u2-1", outcome="malware", threat_name="Eicar", now=t0)
    record_clamav_scan_signal(admin, u2, scan_id="m-u2-2", outcome="malware", threat_name="Eicar", now=t0 + timedelta(seconds=10))
    corr_mal = evaluate_vault_context_and_correlations(
        admin, u2, scan_id="m-u2-2", outcome="QUARANTINE", now=t0 + timedelta(seconds=11)
    )
    assert any(e["delta"] == 15.0 for e in corr_mal)

    # Suspicious ABAC burst correlation (+10 once) tested on clean score account
    u3 = {"id": "u-bc-abac", "username": "abac_probe", "email": "abac@example.com", "role": "USER"}
    record_abac_signal(admin, u3, source_id="ab-1", decision="DENY", reason_code="OWNER_MISMATCH", is_foreign_target=True, now=t0 + timedelta(minutes=2))
    record_abac_signal(admin, u3, source_id="ab-2", decision="DENY", reason_code="OWNER_MISMATCH", is_foreign_target=True, now=t0 + timedelta(minutes=3))
    corr_abac = evaluate_vault_context_and_correlations(
        admin, u3, scan_id="ab-2", outcome="DENY", is_suspicious_abac=True, now=t0 + timedelta(minutes=4)
    )
    assert any(e["delta"] == 10.0 for e in corr_abac)


def test_gemini_pii_redaction_fallback_filters_admin_overview_and_route_audit(app_client, monkeypatch):
    store, admin = _setup_bc_env(monkeypatch)
    user = store["profiles"][0]
    adm_user = store["profiles"][1]
    t0 = datetime(2026, 12, 13, 12, 0, 0, tzinfo=timezone.utc)
    set_clock_for_tests(lambda: t0)

    # Seed diverse signals for Alice so axes & filters have concrete data
    record_keystroke_failure_signal(admin, user, source_id="f1", reason_code="TOO_SLOW", now=t0)
    record_abac_signal(admin, user, source_id="a1", decision="DENY", reason_code="OWNER_MISMATCH", is_foreign_target=True, now=t0 + timedelta(seconds=5))
    evaluate_auth_context_and_correlations(
        admin, user, ip="203.0.113.5", user_agent="Mozilla/5.0 Chrome/130", device_class="desktop",
        auth_event_id="c-init", method="keystroke", outcome="success", now=t0 + timedelta(seconds=10),
    )

    user_hdrs = _cookie_headers(app_client, user)

    # 1. User CANNOT access ADMIN-only /api/risk/admin/overview -> 403 FORBIDDEN
    deny_admin_view = app_client.get("/api/risk/admin/overview")
    assert deny_admin_view.status_code == 403

    # 2. Gemini Explain with custom caller verifies strict PII redaction & version caching
    captured_prompts = []

    def mock_gemini(sanitized):
        captured_prompts.append(sanitized)
        return {
            "headline": "Moderate Risk With Keystroke & ABAC Signals",
            "summary": "Recent failed cadence and cross-user denial increased risk briefly.",
            "topDrivers": ["+12 pts · Foreign file access denied"],
            "recommendations": ["Type naturally inside your 75–80 WPM band."],
        }

    set_gemini_caller_for_tests(mock_gemini)
    exp1 = app_client.post("/api/risk/explain", headers=user_hdrs, json={})
    assert exp1.status_code == 200
    j1 = exp1.get_json()["explanation"]
    assert j1["provider"] == "gemini"
    assert j1["cached"] is False
    # Verify NO email/username/raw IP ever leaked into prompt JSON!
    dumped = str(captured_prompts[0])
    assert "alice" not in dumped.lower()
    assert "203.0.113.5" not in dumped

    # Second explain hits cache cleanly
    exp2 = app_client.post("/api/risk/explain", headers=user_hdrs, json={})
    assert exp2.status_code == 200 and exp2.get_json()["explanation"]["cached"] is True

    # Deterministic fallback when Gemini caller raises error
    set_gemini_caller_for_tests(lambda _s: (_ for _ in ()).throw(RuntimeError("timeout")))
    exp_fb = app_client.post("/api/risk/explain", headers=user_hdrs, json={"refresh": True})
    assert exp_fb.status_code == 200
    assert exp_fb.get_json()["explanation"]["provider"] == "deterministic_fallback"

    # 3. Context endpoint returns masked IP prefix & axes exist in /api/risk/summary + filters work
    ctx_res = app_client.get("/api/risk/context")
    assert ctx_res.status_code == 200
    devs = ctx_res.get_json()["context"]["devices"]
    assert len(devs) == 1
    assert devs[0]["ipPrefix"].endswith(".x") or devs[0]["ipPrefix"] == "local"

    filt_res = app_client.get("/api/risk/summary?source=abac&filtered=1")
    assert filt_res.status_code == 200
    fj = filt_res.get_json()
    assert all(e["source"] == "abac" for e in fj["filteredLedger"]["events"])
    assert "identity" in fj["risk"]["axes"] and "vault" in fj["risk"]["axes"]

    # 4. ADMIN user accesses /api/risk/admin/overview cleanly (200, zero PII/emails)
    adm_hdrs = _cookie_headers(app_client, adm_user)
    adm_res = app_client.get("/api/risk/admin/overview")
    assert adm_res.status_code == 200
    adm_str = str(adm_res.get_json()).lower()
    assert "alice" not in adm_str and "example.com" not in adm_str
    assert adm_res.get_json()["overview"]["totalProfiles"] == 2

    # 5. Delete Account cleans risk_context_profiles cleanly
    monkeypatch.setattr(dash_routes, "verify_user_password", lambda _e, _p: True)
    fresh_hdrs = _cookie_headers(app_client, user)
    del_res = app_client.delete(
        "/api/dashboard/account",
        json={"password": "ValidPassword1", "username": user["username"]},
        headers=fresh_hdrs,
    )
    assert del_res.status_code == 200
    assert not any(r["account_id"] == user["id"] for r in store["risk_context_profiles"])

    # 6. Full Flask route security classification passes on all 60+ routes
    assert_no_unguarded_routes(app_client.application)
    assert adm_hdrs["X-CSRF-Token"]


def test_risk_increase_signal_email_trigger_and_mail_test_endpoint(app_client, monkeypatch):
    import time
    from services.risk_engine import record_wrong_password_signal

    store, admin = _setup_bc_env(monkeypatch)
    user = store["profiles"][0]
    t0 = datetime(2026, 12, 13, 14, 0, 0, tzinfo=timezone.utc)
    set_clock_for_tests(lambda: t0)

    monkeypatch.setattr(Config, "GMAIL_EMAIL", "sender@mfbas.test")
    monkeypatch.setattr(Config, "GMAIL_APP_PASSWORD", "abcd" * 4)
    monkeypatch.setattr(Config, "MAIL_TRANSPORT", "smtp")
    monkeypatch.setattr(Config, "NOTIFY_ON_RISK_INCREASE", True)
    monkeypatch.setattr(Config, "RISK_ALERT_MIN_DELTA", 4.0)

    sent_calls = []
    monkeypatch.setattr(
        notify,
        "send_email",
        lambda to, subject, html_body, text_body: sent_calls.append((to, subject)),
    )

    class _FakeSmtp:
        def noop(self):
            return (250, b"2.0.0 OK")

        def quit(self):
            return (221, b"bye")

    monkeypatch.setattr(notify, "_open_smtp_connection", lambda: _FakeSmtp())

    # 1. Wrong password (+1 < RISK_ALERT_MIN_DELTA) must NOT send risk email
    record_wrong_password_signal(admin, user["id"], source_id="wp-mail-1", now=t0)
    time.sleep(0.15)
    assert len(sent_calls) == 0

    # 2. Keystroke failure (+4 >= RISK_ALERT_MIN_DELTA) automatically queues friendly Risk Report
    record_keystroke_failure_signal(admin, user, source_id="ks-mail-1", reason_code="TOO_SLOW", now=t0 + timedelta(seconds=5))
    time.sleep(0.25)
    assert len(sent_calls) == 1
    assert sent_calls[0][0] == user["email"]
    assert "MFBAS Risk Report: Score increased to 5/100 (LOW)" == sent_calls[0][1]

    # 3. Unauthenticated POST /api/risk/mail-test -> 401
    unauth = app_client.post("/api/risk/mail-test", json={"sendTest": False})
    assert unauth.status_code == 401

    # 4. Authenticated POST /api/risk/mail-test with sendTest=True -> 200 + sends diagnostic mail
    hdrs = _cookie_headers(app_client, user)
    ok_res = app_client.post("/api/risk/mail-test", headers=hdrs, json={"sendTest": True})
    assert ok_res.status_code == 200
    payload = ok_res.get_json()["mail"]
    assert payload["configured"] is True
    assert payload["smtpAuthOk"] is True
    assert payload["testDelivered"] is True
    assert payload["senderMasked"] == "se***@mfbas.test"
    assert payload["recipientMasked"].startswith("al***@")
    assert any("MFBAS Gmail Service Verified" in subj for _to, subj in sent_calls)

    # 5. Live SMTP connection failure returns 502 with error diagnostic
    monkeypatch.setattr(notify, "_open_smtp_connection", lambda: (_ for _ in ()).throw(RuntimeError("smtp auth failed")))
    fail_res = app_client.post("/api/risk/mail-test", headers=hdrs, json={"sendTest": False})
    assert fail_res.status_code == 502
    fail_mail = fail_res.get_json()["mail"]
    assert fail_mail["smtpAuthOk"] is False
    assert "smtp auth failed" in fail_mail["error"]
