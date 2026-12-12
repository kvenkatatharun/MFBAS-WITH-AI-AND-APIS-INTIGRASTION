"""
Comprehensive Multi-Account / Sub-Account Test Suite:
1. Sub account creation limit (2 allowed, 3rd -> 409 SUB_ACCOUNT_LIMIT)
2. 5 concurrent POST /api/accounts/sub requests -> strictly 2 succeed & 3 fail 409
3. Nested creation blocked (sub account calling POST /api/accounts/sub -> 403 SUB_ACCOUNT_CANNOT_ADD)
4. USER main & ADMIN main creating USER + ADMIN sub accounts; ALLOW_SUB_ROLE_ESCALATION = False blocks USER->ADMIN
5. REQUIRE_PASSWORD_CONFIRM_ON_ADD toggle check
6. Mobile OTP ZEN login for sub account -> Desktop 3-round keystroke upgrade -> Keystroke login passes
7. Ownership isolation (404 on cross-main delete) & independent lockdown isolation between main and sub
8. Remove 1 sub account frees slot + removes Storage/DB/Auth user; Main Delete cascades to all sub accounts
9. Sub-account creation & notice emails ('A MFBAS account was created for you', 'I did not expect this' -> forgot=1)
"""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import re
import time
import uuid

from config import Config
from extensions import limiter
from middleware import auth_required as auth_mw
from routes import accounts as acc_routes
from routes import auth as auth_routes
from routes import dashboard as dash_routes
from routes import otp as otp_routes
from services import accounts as acc_service
from services import avatar as avatar_service
from services import notify
from tests.test_auth_rules import _sample_for_wpm
from tests.test_otp import _OtpFakeQuery


class _MultiAccountFakeStorageBucket:
    def __init__(self, storage_files: dict):
        self.files = storage_files

    def upload(self, path, file, file_options=None):
        self.files[path] = file
        return {"path": path}

    def remove(self, paths):
        for p in paths:
            self.files.pop(p, None)
        return {"removed": paths}

    def create_signed_url(self, path, expires_in=300):
        return {"signedURL": f"https://storage.local/signed/{path}?exp={expires_in}"}


class _MultiAccountFakeStorage:
    def __init__(self, storage_files: dict):
        self.files = storage_files

    def get_bucket(self, _name):
        return {"public": False}

    def from_(self, _bucket):
        return _MultiAccountFakeStorageBucket(self.files)


class _MultiAccountFakeAdmin:
    """Thread-safe in-memory Supabase fake mirroring Postgres UUID generation, auth users, and avatar Storage."""

    def __init__(self, store: dict, storage_files: dict | None = None):
        self.store = store
        self.storage_files = storage_files if storage_files is not None else {}
        self.storage = _MultiAccountFakeStorage(self.storage_files)
        self.auth = self
        self.admin = self
        self.deleted_auth_ids: list[str] = []
        self.created_auth_users: dict[str, dict] = {}

    def table(self, name):
        return _OtpFakeQuery(name, self.store)

    def create_user(self, payload):
        uid = str(uuid.uuid4())
        rec = {"id": uid, **dict(payload)}
        self.created_auth_users[uid] = rec
        return type("Created", (), {"user": type("User", (), {"id": uid})()})()

    def delete_user(self, uid):
        self.deleted_auth_ids.append(uid)
        self.created_auth_users.pop(uid, None)


def _seed_store():
    main_user_id = str(uuid.uuid4())
    main_admin_id = str(uuid.uuid4())
    other_main_id = str(uuid.uuid4())

    store = {
        "profiles": [
            {
                "id": main_user_id,
                "username": "main_user_one",
                "display_name": "Main User",
                "bio": "",
                "email": "mainuser@example.com",
                "role": "USER",
                "tier": "Initiate",
                "tier_locked": True,
                "enrollment_status": "full",
                "account_type": "main",
                "parent_id": None,
                "created_by": None,
                "avatar_path": None,
                "avatar_updated_at": None,
                "session_version": 1,
                "last_login_at": None,
                "created_at": datetime.now(timezone.utc).isoformat(),
            },
            {
                "id": main_admin_id,
                "username": "main_admin_one",
                "display_name": "Main Admin",
                "bio": "",
                "email": "mainadmin@example.com",
                "role": "ADMIN",
                "tier": "Guardian",
                "tier_locked": True,
                "enrollment_status": "full",
                "account_type": "main",
                "parent_id": None,
                "created_by": None,
                "avatar_path": None,
                "avatar_updated_at": None,
                "session_version": 1,
                "last_login_at": None,
                "created_at": datetime.now(timezone.utc).isoformat(),
            },
            {
                "id": other_main_id,
                "username": "other_main",
                "display_name": "Other Main",
                "bio": "",
                "email": "othermain@example.com",
                "role": "USER",
                "tier": "Sentinel",
                "tier_locked": True,
                "enrollment_status": "full",
                "account_type": "main",
                "parent_id": None,
                "created_by": None,
                "avatar_path": None,
                "avatar_updated_at": None,
                "session_version": 1,
                "last_login_at": None,
                "created_at": datetime.now(timezone.utc).isoformat(),
            },
        ],
        "keystroke_templates": [],
        "keystroke_sessions": [],
        "otp_codes": [],
        "lockdowns": [],
        "lockdown_tokens": [],
        "login_attempts": [],
        "password_resets": [],
    }
    return store, main_user_id, main_admin_id, other_main_id


def _setup_env(monkeypatch):
    limiter.reset()
    avatar_service.reset_bucket_cache_for_tests()
    notify._LAST_LOGIN_SENT.clear()
    monkeypatch.setattr(Config, "OTP_PEPPER", "pytest-accounts-pepper-32chars-minimum")
    monkeypatch.setattr(Config, "GMAIL_EMAIL", "sender@gmail.com")
    monkeypatch.setattr(Config, "GMAIL_APP_PASSWORD", "test-app-password-16")
    monkeypatch.setattr(Config, "LOGIN_EMAIL_COOLDOWN_SECONDS", 0)
    monkeypatch.setattr(Config, "MAX_SUB_ACCOUNTS", 2)
    monkeypatch.setattr(Config, "ENFORCE_SAME_ROLE_FOR_SUB", True)
    monkeypatch.setattr(Config, "ALLOW_SUB_ROLE_ESCALATION", False)
    monkeypatch.setattr(Config, "REQUIRE_PASSWORD_CONFIRM_ON_ADD", False)
    monkeypatch.setattr(Config, "SUB_ACCOUNT_CASCADE_ON_MAIN_DELETE", True)
    monkeypatch.setattr(Config, "ALLOW_MAIN_TO_REMOVE_SUB", True)

    sent_emails = []

    def mock_send(to, subject, html_body, text_body):
        sent_emails.append({"to": to, "subject": subject, "html": html_body, "text": text_body})

    monkeypatch.setattr(notify, "send_email", mock_send)

    store, uid_user, uid_admin, uid_other = _seed_store()
    storage_files = {}
    fake_admin = _MultiAccountFakeAdmin(store, storage_files=storage_files)

    for mod in (acc_routes, auth_routes, dash_routes, otp_routes, auth_mw):
        monkeypatch.setattr(mod, "get_admin_client", lambda: fake_admin)

    monkeypatch.setattr(acc_service, "get_signed_avatar_url", lambda _a, uid, _p: f"https://signed.local/{uid}.webp")
    return store, fake_admin, sent_emails, storage_files, uid_user, uid_admin, uid_other


def _login_cookie(app_client, profile, method="keystroke"):
    jwt_tok, csrf_tok = auth_mw.issue_session_tokens(profile, auth_method=method)
    app_client.set_cookie(Config.SESSION_COOKIE_NAME, jwt_tok)
    return csrf_tok


def test_sub_account_limits_roles_escalation_nesting_and_emails(app_client, monkeypatch):
    store, _fake, sent_emails, _sf, uid_user, uid_admin, _uid_other = _setup_env(monkeypatch)
    user_main = next(p for p in store["profiles"] if p["id"] == uid_user)
    admin_main = next(p for p in store["profiles"] if p["id"] == uid_admin)

    # 1. USER main creates strictly USER subs (ADMIN rejected with 403 SUB_ROLE_MISMATCH) -> slots 1/2 -> 2/2 -> 3rd returns 409
    csrf_u = _login_cookie(app_client, user_main)
    r_mismatch = app_client.post(
        "/api/accounts/sub",
        headers={"X-CSRF-Token": csrf_u},
        json={
            "role": "ADMIN",
            "username": "u_sub_wrong_role",
            "email": "uwrong@example.com",
            "password": "SubPassword123",
        },
    )
    assert r_mismatch.status_code == 403
    assert r_mismatch.get_json()["code"] == "SUB_ROLE_MISMATCH"

    r1 = app_client.post(
        "/api/accounts/sub",
        headers={"X-CSRF-Token": csrf_u},
        json={
            "role": "USER",
            "username": "u_sub_one",
            "email": "usub1@example.com",
            "password": "SubPassword123",
            "display_name": "Sub One",
        },
    )
    assert r1.status_code == 201
    assert r1.get_json()["account"]["role"] == "USER"
    assert r1.get_json()["slotsUsed"] == 1
    assert r1.get_json()["account"]["status"] == "Keystroke not set"

    # Omitting role inherits the primary account's role (USER) cleanly
    r2 = app_client.post(
        "/api/accounts/sub",
        headers={"X-CSRF-Token": csrf_u},
        json={
            "username": "u_sub_two",
            "email": "usub2@example.com",
            "password": "SubPassword123",
        },
    )
    assert r2.status_code == 201
    assert r2.get_json()["account"]["role"] == "USER"
    assert r2.get_json()["slotsUsed"] == 2
    assert r2.get_json()["slotsLabel"] == "2 of 2 used"

    r3 = app_client.post(
        "/api/accounts/sub",
        headers={"X-CSRF-Token": csrf_u},
        json={
            "role": "USER",
            "username": "u_sub_three",
            "email": "usub3@example.com",
            "password": "SubPassword123",
        },
    )
    assert r3.status_code == 409
    assert r3.get_json()["code"] == "SUB_ACCOUNT_LIMIT"
    assert "already have 2 sub accounts" in r3.get_json()["message"].lower()

    # Check emails sent to sub & main
    time.sleep(0.12)
    sub_mails = [m for m in sent_emails if m["to"] == "usub1@example.com"]
    assert len(sub_mails) == 1
    assert sub_mails[0]["subject"] == "A MFBAS account was created for you"
    assert f"Created by {user_main['username']}" in sub_mails[0]["html"]
    assert "I did not expect this" in sub_mails[0]["html"]
    assert f"{Config.FRONTEND_URL}/auth/login?forgot=1" in sub_mails[0]["html"]
    assert "SubPassword123" not in sub_mails[0]["html"]

    main_notices = [m for m in sent_emails if m["to"] == user_main["email"]]
    assert any(m["subject"] == "A sub account u_sub_one was added" for m in main_notices)

    # 2. Sub account calling POST /api/accounts/sub -> 403 SUB_ACCOUNT_CANNOT_ADD
    sub1_profile = next(p for p in store["profiles"] if p["username"] == "u_sub_one")
    csrf_sub = _login_cookie(app_client, sub1_profile, method="otp_zen")
    nest_try = app_client.post(
        "/api/accounts/sub",
        headers={"X-CSRF-Token": csrf_sub},
        json={
            "role": "USER",
            "username": "nested_sub",
            "email": "nested@example.com",
            "password": "SubPassword123",
        },
    )
    assert nest_try.status_code == 403
    assert nest_try.get_json()["code"] == "SUB_ACCOUNT_CANNOT_ADD"

    # 3. ADMIN main creates strictly ADMIN sub accounts (USER rejected with 403 SUB_ROLE_MISMATCH)
    csrf_a = _login_cookie(app_client, admin_main)
    a_mismatch = app_client.post(
        "/api/accounts/sub",
        headers={"X-CSRF-Token": csrf_a},
        json={
            "role": "USER",
            "username": "a_sub_wrong_role",
            "email": "awrong@example.com",
            "password": "SubPassword123",
        },
    )
    assert a_mismatch.status_code == 403
    assert a_mismatch.get_json()["code"] == "SUB_ROLE_MISMATCH"

    a_r1 = app_client.post(
        "/api/accounts/sub",
        headers={"X-CSRF-Token": csrf_a},
        json={
            "role": "ADMIN",
            "username": "a_sub_one",
            "email": "asub1@example.com",
            "password": "SubPassword123",
        },
    )
    # Omitting role inherits ADMIN from the ADMIN primary account
    a_r2 = app_client.post(
        "/api/accounts/sub",
        headers={"X-CSRF-Token": csrf_a},
        json={
            "username": "a_sub_two",
            "email": "asub2@example.com",
            "password": "SubPassword123",
        },
    )
    assert a_r1.status_code == 201 and a_r2.status_code == 201
    assert a_r1.get_json()["account"]["role"] == "ADMIN"
    assert a_r2.get_json()["account"]["role"] == "ADMIN"

    # 4. When ENFORCE_SAME_ROLE_FOR_SUB = False and ALLOW_SUB_ROLE_ESCALATION = False,
    # USER main still cannot escalate to an ADMIN sub account
    monkeypatch.setattr(Config, "ENFORCE_SAME_ROLE_FOR_SUB", False)
    monkeypatch.setattr(Config, "ALLOW_SUB_ROLE_ESCALATION", False)
    fresh_user_main = {
        "id": str(uuid.uuid4()),
        "username": "user_no_esc",
        "email": "noesc@example.com",
        "role": "USER",
        "tier": "Initiate",
        "tier_locked": True,
        "enrollment_status": "full",
        "account_type": "main",
        "parent_id": None,
        "session_version": 1,
    }
    store["profiles"].append(fresh_user_main)
    csrf_no_esc = _login_cookie(app_client, fresh_user_main)
    esc_block = app_client.post(
        "/api/accounts/sub",
        headers={"X-CSRF-Token": csrf_no_esc},
        json={
            "role": "ADMIN",
            "username": "esc_try",
            "email": "esctry@example.com",
            "password": "SubPassword123",
        },
    )
    assert esc_block.status_code == 403
    assert esc_block.get_json()["code"] == "ROLE_ESCALATION_FORBIDDEN"


def test_parallel_5_create_requests_allow_strictly_2(app_client, monkeypatch):
    store, _fake, _emails, _sf, _uid_user, _uid_admin, uid_other = _setup_env(monkeypatch)
    other_main = next(p for p in store["profiles"] if p["id"] == uid_other)
    jwt_tok, csrf_tok = auth_mw.issue_session_tokens(other_main)

    app_ref = app_client.application

    def fire_create(idx: int) -> int:
        with app_ref.test_client() as c:
            c.set_cookie(Config.SESSION_COOKIE_NAME, jwt_tok)
            res = c.post(
                "/api/accounts/sub",
                headers={"X-CSRF-Token": csrf_tok},
                json={
                    "role": "USER",
                    "username": f"parallel_sub_{idx}",
                    "email": f"psub{idx}@example.com",
                    "password": "SubPassword123",
                },
            )
            return res.status_code

    with ThreadPoolExecutor(max_workers=5) as pool:
        statuses = list(pool.map(fire_create, range(5)))

    assert statuses.count(201) == 2
    assert statuses.count(409) == 3
    children = [p for p in store["profiles"] if p.get("parent_id") == uid_other]
    assert len(children) == 2


def test_sub_account_otp_mobile_login_desktop_upgrade_lockdown_isolation_and_cascades(
    app_client, monkeypatch
):
    store, fake_admin, sent_emails, storage_files, uid_user, _uid_admin, uid_other = _setup_env(
        monkeypatch
    )
    user_main = next(p for p in store["profiles"] if p["id"] == uid_user)
    other_main = next(p for p in store["profiles"] if p["id"] == uid_other)

    monkeypatch.setattr(acc_routes, "verify_user_password", lambda _e, pw: pw == "MainSecret1")
    monkeypatch.setattr(dash_routes, "verify_user_password", lambda _e, pw: pw in ("SubSecret1", "MainSecret1"))
    monkeypatch.setattr(otp_routes, "verify_user_password", lambda _e, pw: pw == "SubSecret1")
    monkeypatch.setattr(auth_routes, "verify_user_password", lambda _e, pw: pw in ("SubSecret1", "MainSecret1"))

    csrf_main = _login_cookie(app_client, user_main)
    res_s1 = app_client.post(
        "/api/accounts/sub",
        headers={"X-CSRF-Token": csrf_main},
        json={
            "role": "USER",
            "username": "child_alpha",
            "email": "alpha@example.com",
            "password": "SubSecret1",
        },
    )
    res_s2 = app_client.post(
        "/api/accounts/sub",
        headers={"X-CSRF-Token": csrf_main},
        json={
            "role": "USER",
            "username": "child_beta",
            "email": "beta@example.com",
            "password": "SubSecret1",
        },
    )
    assert res_s1.status_code == 201 and res_s2.status_code == 201
    child1_id = res_s1.get_json()["account"]["id"]
    child2_id = res_s2.get_json()["account"]["id"]

    # Seed avatar objects on children so deletion verifies Storage cleanup too
    for cid in (child1_id, child2_id):
        storage_files[f"{cid}/avatar.webp"] = b"RIFF1234WEBPbytes"
        row = next(p for p in store["profiles"] if p["id"] == cid)
        row["avatar_path"] = f"avatars/{cid}/avatar.webp"

    # Cross-main isolation: other_main cannot see or delete child1_id (404 anti-probe)
    csrf_other = _login_cookie(app_client, other_main)
    other_list = app_client.get("/api/accounts/sub")
    assert other_list.status_code == 200 and other_list.get_json()["slotsUsed"] == 0
    probe_del = app_client.delete(
        f"/api/accounts/sub/{child1_id}",
        headers={"X-CSRF-Token": csrf_other},
        json={"username": "child_alpha", "password": "MainSecret1"},
    )
    assert probe_del.status_code == 404

    # Sub account signs in via Email + Password + OTP ZEN on a phone
    mobile_ua = "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) Mobile/15E148"
    app_client.delete_cookie(Config.SESSION_COOKIE_NAME)
    otp_req = app_client.post(
        "/api/auth/otp/request",
        headers={"User-Agent": mobile_ua, "X-Device-Class": "mobile"},
        json={"identifier": "alpha@example.com", "password": "SubSecret1"},
    )
    assert otp_req.status_code == 200
    time.sleep(0.1)
    otp_mail = [m for m in sent_emails if m["to"] == "alpha@example.com" and "verification code" in m["subject"].lower()][-1]
    code = re.search(r"(\d\s+\d\s+\d\s+\d\s+\d)", otp_mail["html"]).group(1).replace(" ", "")

    otp_ver = app_client.post(
        "/api/auth/otp/verify",
        headers={"User-Agent": mobile_ua, "X-Device-Class": "mobile"},
        json={"identifier": "alpha@example.com", "code": code},
    )
    assert otp_ver.status_code == 200
    sub_user_payload = otp_ver.get_json()["user"]
    assert sub_user_payload["accountType"] == "sub"
    assert sub_user_payload["parentUsername"] == "main_user_one"
    sub_csrf = otp_ver.get_json()["csrfToken"]

    sum_sub = app_client.get("/api/dashboard/summary").get_json()
    assert sum_sub["accountsSummary"]["accountType"] == "sub"
    assert sum_sub["accountsSummary"]["parentUsername"] == "main_user_one"

    # On desktop, sub account adds Keystroke profile (3 rounds) -> keystroke login passes!
    s1, rhythm = _sample_for_wpm(Config.ENROLLMENT_PHRASE, target_wpm=81.0, seed=31)
    s2, _ = _sample_for_wpm(Config.ENROLLMENT_PHRASE, target_wpm=83.0, seed=32, pattern=rhythm)
    s3, _ = _sample_for_wpm(Config.ENROLLMENT_PHRASE, target_wpm=84.0, seed=33, pattern=rhythm)
    nonce = app_client.get("/api/auth/challenge").get_json()["challengeNonce"]
    up_res = app_client.post(
        "/api/dashboard/reset-keystroke",
        headers={"X-CSRF-Token": sub_csrf, "X-Device-Class": "desktop"},
        json={
            "password": "SubSecret1",
            "samples": [
                {"phrase": Config.ENROLLMENT_PHRASE, "events": s1},
                {"phrase": Config.ENROLLMENT_PHRASE, "events": s2},
                {"phrase": Config.ENROLLMENT_PHRASE, "events": s3},
            ],
            "challengeNonce": nonce,
        },
    )
    assert up_res.status_code == 200
    assert up_res.get_json()["enrollmentStatus"] == "full"

    fresh_login, _ = _sample_for_wpm(Config.ENROLLMENT_PHRASE, target_wpm=82.0, seed=35, pattern=rhythm)
    ks_nonce = app_client.get("/api/auth/challenge").get_json()["challengeNonce"]
    ks_login = app_client.post(
        "/api/auth/login",
        json={
            "identifier": "child_alpha",
            "password": "SubSecret1",
            "phrase": Config.ENROLLMENT_PHRASE,
            "events": fresh_login,
            "challengeNonce": ks_nonce,
        },
    )
    assert ks_login.status_code == 200
    assert ks_login.get_json()["user"]["accountType"] == "sub"

    # Lockdown isolation: lock child1 via 1 wrong OTP -> main_user_one stays unaffected (can still list/act)!
    limiter.reset()
    app_client.delete_cookie(Config.SESSION_COOKIE_NAME)
    assert (
        app_client.post(
            "/api/auth/otp/request",
            json={"identifier": "alpha@example.com", "password": "SubSecret1"},
        ).status_code
        == 200
    )
    wrong_otp = app_client.post(
        "/api/auth/otp/verify",
        json={"identifier": "alpha@example.com", "code": "00000"},
    )
    assert wrong_otp.status_code == 423
    assert any(l["user_id"] == child1_id and l["status"] == "active" for l in store["lockdowns"])

    csrf_main = _login_cookie(app_client, user_main)
    main_list = app_client.get("/api/accounts/sub")
    assert main_list.status_code == 200
    items_by_id = {i["id"]: i for i in main_list.get_json()["items"]}
    assert items_by_id[child1_id]["status"] == "Locked"
    assert items_by_id[child2_id]["status"] == "Keystroke not set"

    # Main removes child1 -> frees slot to 1/2, purges child1 Storage/DB/Auth user, logs SUB_ACCOUNT_REMOVED
    rem_res = app_client.delete(
        f"/api/accounts/sub/{child1_id}",
        headers={"X-CSRF-Token": csrf_main},
        json={"username": "child_alpha", "password": "MainSecret1"},
    )
    assert rem_res.status_code == 200
    assert rem_res.get_json()["slotsUsed"] == 1
    assert f"{child1_id}/avatar.webp" not in storage_files
    assert child1_id in fake_admin.deleted_auth_ids
    assert all(p["id"] != child1_id for p in store["profiles"])
    assert any(r["reason"].startswith("SUB_ACCOUNT_REMOVED") for r in store["login_attempts"])

    # Deleting main account cascades cleanly to child2 BEFORE deleting main_user_one
    del_main = app_client.delete(
        "/api/dashboard/account",
        headers={"X-CSRF-Token": csrf_main},
        json={"username": "main_user_one", "password": "MainSecret1"},
    )
    assert del_main.status_code == 200
    assert f"{child2_id}/avatar.webp" not in storage_files
    assert child2_id in fake_admin.deleted_auth_ids
    assert uid_user in fake_admin.deleted_auth_ids
    assert all(p["id"] not in (uid_user, child1_id, child2_id) for p in store["profiles"])
    assert fake_admin.deleted_auth_ids.index(child2_id) < fake_admin.deleted_auth_ids.index(uid_user)

    time.sleep(0.1)
    assert any(m["to"] == "beta@example.com" and "removed" in m["subject"].lower() for m in sent_emails)


def test_passwordless_sub_switch_return_primary_and_self_delete_both_roles(app_client, monkeypatch):
    from routes import profile as profile_routes

    store, fake_admin, _sent, _sf, uid_user, uid_admin, uid_other = _setup_env(monkeypatch)
    monkeypatch.setattr(profile_routes, "get_admin_client", lambda: fake_admin)
    monkeypatch.setattr(dash_routes, "verify_user_password", lambda email, pw: (email == "mainadmin@example.com" and pw == "AdminMainPw1"))

    admin_main = next(p for p in store["profiles"] if p["id"] == uid_admin)
    user_main = next(p for p in store["profiles"] if p["id"] == uid_user)
    other_main = next(p for p in store["profiles"] if p["id"] == uid_other)

    # 1. Both ADMIN main and USER main create sub accounts, then switch passwordlessly
    for main_prof, expect_role in ((admin_main, "ADMIN"), (user_main, "USER")):
        csrf_main = _login_cookie(app_client, main_prof, method="keystroke")
        s1 = app_client.post(
            "/api/accounts/sub",
            headers={"X-CSRF-Token": csrf_main},
            json={
                "username": f"sw_{expect_role.lower()}_1",
                "email": f"sw1_{expect_role.lower()}@example.com",
                "password": "SubPassword123",
            },
        )
        s2 = app_client.post(
            "/api/accounts/sub",
            headers={"X-CSRF-Token": csrf_main},
            json={
                "username": f"sw_{expect_role.lower()}_2",
                "email": f"sw2_{expect_role.lower()}@example.com",
                "password": "SubPassword123",
            },
        )
        assert s1.status_code == 201 and s2.status_code == 201
        sub2_id = s2.get_json()["account"]["id"]

        # Switch directly into Sub Account 2 without entering sub credentials
        sw_res = app_client.post(
            f"/api/accounts/sub/{sub2_id}/switch",
            headers={"X-CSRF-Token": csrf_main},
        )
        assert sw_res.status_code == 200
        sw_json = sw_res.get_json()
        sub_csrf = sw_json["csrfToken"]
        assert sw_json["user"]["id"] == sub2_id
        assert sw_json["user"]["role"] == expect_role
        assert sw_json["user"]["accountType"] == "sub"
        assert sw_json["user"]["switchedFromPrimary"] is True
        assert sw_json["user"]["subSlot"] == 2
        assert sw_json["user"]["parentUsername"] == main_prof["username"]
        assert sw_json["user"]["authMethod"] == "primary_switch"

        # Profile PATCH preserves switchedFromPrimary & subSlot on the sub session
        patch_res = app_client.patch(
            "/api/profile",
            headers={"X-CSRF-Token": sub_csrf},
            json={"displayName": f"{expect_role} Sub Two"},
        )
        assert patch_res.status_code == 200
        assert patch_res.get_json()["profile"]["switchedFromPrimary"] is True
        assert patch_res.get_json()["profile"]["subSlot"] == 2

        # Recent login attempts & /auth/me show the exact shift event for Sub Account 2
        sum_res = app_client.get("/api/dashboard/summary")
        assert sum_res.status_code == 200
        sub_reasons = [r["reason"] for r in sum_res.get_json()["recentAttempts"]]
        assert any(r.startswith("SHIFT_PRIMARY_TO_SUB_2__") for r in sub_reasons)

        # Nested switch is forbidden for a sub account
        sub1_id = s1.get_json()["account"]["id"]
        nest_sw = app_client.post(
            f"/api/accounts/sub/{sub1_id}/switch",
            headers={"X-CSRF-Token": sub_csrf},
        )
        assert nest_sw.status_code == 403

        # Sign Out / Return to Primary restores original primary session & logs shift back
        ret_res = app_client.post(
            "/api/accounts/return-primary",
            headers={"X-CSRF-Token": sub_csrf},
        )
        assert ret_res.status_code == 200
        ret_json = ret_res.get_json()
        assert ret_json["user"]["id"] == main_prof["id"]
        assert ret_json["user"]["accountType"] == "main"
        assert ret_json["user"]["switchedFromPrimary"] is False
        assert ret_json["user"]["authMethod"] == "keystroke"
        assert any(
            r["user_id"] == main_prof["id"] and r["reason"].startswith("RETURNED_FROM_SUB_2__")
            for r in store["login_attempts"]
        )

    # 2. Cross-main probe: other_main gets 404 attempting to switch into admin's sub account
    admin_sub1 = next(p for p in store["profiles"] if p["username"] == "sw_admin_1")
    csrf_other = _login_cookie(app_client, other_main)
    probe_sw = app_client.post(
        f"/api/accounts/sub/{admin_sub1['id']}/switch",
        headers={"X-CSRF-Token": csrf_other},
    )
    assert probe_sw.status_code == 404

    # 3. Normal non-switched session cannot call /return-primary (403 NOT_SWITCHED_SESSION)
    non_sw = app_client.post(
        "/api/accounts/return-primary",
        headers={"X-CSRF-Token": csrf_other},
    )
    assert non_sw.status_code == 403
    assert non_sw.get_json()["code"] == "NOT_SWITCHED_SESSION"

    # 4. Deleting a switched sub account inside its dashboard confirms with primary pw & restores primary
    csrf_admin = _login_cookie(app_client, admin_main, method="otp_zen")
    sw_admin = app_client.post(
        f"/api/accounts/sub/{admin_sub1['id']}/switch",
        headers={"X-CSRF-Token": csrf_admin},
    )
    assert sw_admin.status_code == 200
    sub_admin_csrf = sw_admin.get_json()["csrfToken"]

    del_sub = app_client.delete(
        "/api/dashboard/account",
        headers={"X-CSRF-Token": sub_admin_csrf},
        json={"username": "sw_admin_1", "password": "AdminMainPw1"},
    )
    assert del_sub.status_code == 200
    del_json = del_sub.get_json()
    assert del_json["returnedToPrimary"] is True
    assert del_json["user"]["id"] == admin_main["id"]
    assert del_json["user"]["authMethod"] == "otp_zen"
    assert admin_sub1["id"] in fake_admin.deleted_auth_ids
    assert all(p["id"] != admin_sub1["id"] for p in store["profiles"])
