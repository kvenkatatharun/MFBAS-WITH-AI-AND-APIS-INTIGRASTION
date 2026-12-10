"""Unit & integration tests for vectorized analytics, avatar magic-bytes/EXIF-strip upload, and encrypted keystroke_sessions."""
import io
import math
import time

import numpy as np
from PIL import Image

from config import Config
from extensions import limiter
from middleware import auth_required as auth_mw
from routes import analytics as analytics_routes
from routes import auth as auth_routes
from routes import dashboard as dash_routes
from routes import profile as profile_routes
from services import analytics as analytics_svc
from services import avatar as avatar_svc
from services.crypto import decode_pg_bytea, decrypt_session_payload


def _make_image_bytes(fmt: str, size=(64, 64), color=(107, 79, 187)) -> bytes:
    buf = io.BytesIO()
    img = Image.new("RGB", size, color=color)
    # Inject dummy EXIF block on JPEG to verify Pillow re-encode strips metadata completely
    exif = img.getexif()
    exif[0x010E] = "SecretCameraModel-GPS"
    if fmt == "JPEG":
        img.save(buf, format="JPEG", exif=exif.tobytes())
    else:
        img.save(buf, format=fmt)
    return buf.getvalue()


class _BucketFake:
    def __init__(self, bucket_store):
        self.bucket_store = bucket_store

    def upload(self, path, file, file_options=None):
        self.bucket_store[path] = {"bytes": file, "options": file_options}
        return {"path": path}

    def create_signed_url(self, path, expires_in, options=None):
        if path not in self.bucket_store:
            return {"signedURL": None}
        return {"signedURL": f"https://storage.local/signed/{path}?exp={expires_in}"}

    def remove(self, paths):
        removed = []
        for p in paths:
            if p in self.bucket_store:
                del self.bucket_store[p]
                removed.append({"name": p})
        return removed


class _FakeStorage:
    def __init__(self, buckets, bucket_meta=None, raise_on_upload=False):
        self.buckets = buckets
        self.bucket_meta = bucket_meta if bucket_meta is not None else {"avatars": {"public": False}}
        self.raise_on_upload = raise_on_upload

    def get_bucket(self, bucket_id):
        if bucket_id not in self.bucket_meta:
            raise RuntimeError("Bucket not found (404)")
        return self.bucket_meta[bucket_id]

    def create_bucket(self, bucket_id, name=None, options=None):
        self.bucket_meta[bucket_id] = dict(options or {"public": False})
        self.buckets.setdefault(bucket_id, {})
        return {"name": name or bucket_id}

    def from_(self, bucket_id):
        if self.raise_on_upload:
            class _FailingBucket:
                def upload(self, *_a, **_kw):
                    raise RuntimeError("Storage upstream unavailable")
                def create_signed_url(self, *_a, **_kw):
                    return {"signedURL": None}
                def remove(self, *_a, **_kw):
                    return []
            return _FailingBucket()
        return _BucketFake(self.buckets.setdefault(bucket_id, {}))


class _AnalyticsFakeQuery:
    def __init__(self, table_name, store):
        self.table_name = table_name
        self.store = store
        self._eq = {}
        self._in = {}
        self._order_col = None
        self._order_desc = False
        self._limit = None
        self._mode = "select"
        self._patch = None
        self._inserted = []

    def select(self, *_args):
        self._mode = "select"
        return self

    def eq(self, col, val):
        self._eq[col] = val
        return self

    def in_(self, col, vals):
        self._in[col] = set(vals)
        return self

    def gte(self, *_args):
        return self

    def order(self, col, desc=False):
        self._order_col = col
        self._order_desc = bool(desc)
        return self

    def limit(self, n):
        self._limit = int(n)
        return self

    def insert(self, row):
        rec = dict(row)
        rec.setdefault("id", f"{self.table_name}-{len(self.store.setdefault(self.table_name, [])) + 1}")
        self.store.setdefault(self.table_name, []).append(rec)
        self._inserted = [rec]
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
        for k, v in self._eq.items():
            if row.get(k) != v:
                return False
        for k, s in self._in.items():
            if row.get(k) not in s:
                return False
        return True

    def execute(self):
        rows = self.store.setdefault(self.table_name, [])
        if self._mode == "insert":
            return type("Res", (), {"data": self._inserted})()
        if self._mode == "update":
            upd = []
            for r in rows:
                if self._matches(r):
                    r.update(self._patch)
                    upd.append(dict(r))
            return type("Res", (), {"data": upd})()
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


class _AnalyticsFakeAdmin:
    def __init__(self, store, buckets=None, bucket_meta=None, raise_on_upload=False):
        self.store = store
        self.storage = _FakeStorage(
            buckets if buckets is not None else {},
            bucket_meta=bucket_meta,
            raise_on_upload=raise_on_upload,
        )
        self.auth = self
        self.admin = self
        self.deleted_auth_ids = []
        self.updated_auth_users = []

    def table(self, name):
        return _AnalyticsFakeQuery(name, self.store)

    def delete_user(self, uid):
        self.deleted_auth_ids.append(uid)

    def update_user_by_id(self, uid, attrs):
        self.updated_auth_users.append((uid, attrs))


def test_analytics_pure_functions_fixed_arrays_and_boundaries():
    # Known accuracy
    assert analytics_svc.accuracy(45, 45) == 100.0
    assert analytics_svc.accuracy(45, 50) == 90.0
    assert analytics_svc.accuracy(0, 0) == 0.0

    # Known consistency on trimmed middle 80% of 10 values (drops min=10 and max=500)
    fixed_intervals = [10.0, 100.0, 100.0, 100.0, 100.0, 100.0, 100.0, 100.0, 100.0, 500.0]
    assert analytics_svc.trimmed_mean(fixed_intervals) == 100.0
    assert analytics_svc.consistency(fixed_intervals) == 100.0

    spread_intervals = [5.0, 80.0, 100.0, 120.0, 80.0, 100.0, 120.0, 80.0, 120.0, 900.0]
    mid = np.asarray([80.0, 100.0, 120.0, 80.0, 100.0, 120.0, 80.0, 120.0])
    expected_cv = float(np.std(mid, ddof=0) / np.mean(mid))
    expected_cons = round(100.0 * math.exp(-expected_cv), 1)
    assert analytics_svc.consistency(spread_intervals) == expected_cons

    # Exact quality band boundary test: 49 (<50), 50 & 99 (<100), 100 & 199 (<200), 200 (>=200)
    qb = analytics_svc.quality_bands([49, 50, 99, 100, 199, 200])
    assert qb["total"] == 6
    assert qb["counts"] == {"excellent": 1, "good": 2, "average": 2, "poor": 1}
    assert qb["percentages"] == {"excellent": 16.7, "good": 33.3, "average": 33.3, "poor": 16.7}

    # Intervals hold / press / release helper
    events = [
        {"dwell": 70.0, "flight": 0.0},
        {"dwell": 85.0, "flight": 35.0},
        {"dwell": 60.0, "flight": 50.0},
    ]
    h, p, r = analytics_svc.intervals(events)
    assert list(h) == [70.0, 85.0, 60.0]
    assert list(p) == [0.0, 35.0, 50.0]
    assert list(r) == [0.0, 120.0, 110.0]


def test_avatar_upload_magic_bytes_strip_exif_and_delete_cleanup(app_client, monkeypatch):
    limiter.reset()
    buckets = {}
    store = {
        "profiles": [
            {
                "id": "u-av-1",
                "username": "photouser",
                "email": "photouser@example.com",
                "role": "USER",
                "tier": "Sentinel",
                "tier_locked": True,
                "enrollment_status": "full",
                "avatar_path": None,
                "session_version": 1,
                "last_login_at": None,
                "created_at": "2026-12-10T00:00:00Z",
            }
        ],
        "keystroke_templates": [],
        "keystroke_sessions": [],
        "otp_codes": [],
        "login_attempts": [],
        "password_resets": [],
    }
    fake_admin = _AnalyticsFakeAdmin(store, buckets)
    for mod in (profile_routes, auth_mw, dash_routes, analytics_routes):
        monkeypatch.setattr(mod, "get_admin_client", lambda: fake_admin)
    monkeypatch.setattr(dash_routes, "verify_user_password", lambda e, pw: pw == "ValidPass1")

    token, csrf_tok = auth_mw.issue_session_tokens(store["profiles"][0])
    app_client.set_cookie(Config.SESSION_COOKIE_NAME, token)

    # 1. Valid PNG, JPEG, WebP uploads succeed & store clean WebP inside private 'avatars' bucket
    for ext, fmt in [("png", "PNG"), ("jpg", "JPEG"), ("webp", "WEBP")]:
        raw = _make_image_bytes(fmt)
        up = app_client.post(
            "/api/profile/avatar",
            headers={"X-CSRF-Token": csrf_tok},
            data={"file": (io.BytesIO(raw), f"avatar.{ext}")},
            content_type="multipart/form-data",
        )
        assert up.status_code == 200
        body = up.get_json()
        assert body["avatarPath"] == "avatars/u-av-1/avatar.webp"
        assert "signed/u-av-1/avatar.webp?exp=300" in body["signedUrl"]
        stored_bytes = buckets["avatars"]["u-av-1/avatar.webp"]["bytes"]
        assert stored_bytes[:4] == b"RIFF" and stored_bytes[8:12] == b"WEBP"
        assert b"SecretCameraModel-GPS" not in stored_bytes

    # 2. Renamed .exe disguised as .png rejected strictly by magic bytes (400 BAD_FILE)
    exe_fake = b"MZ\x90\x00\x03\x00\x00\x00This program cannot be run in DOS mode"
    bad_exe = app_client.post(
        "/api/profile/avatar",
        headers={"X-CSRF-Token": csrf_tok},
        data={"file": (io.BytesIO(exe_fake), "malicious.png", "image/png")},
        content_type="multipart/form-data",
    )
    assert bad_exe.status_code == 400
    assert bad_exe.get_json()["code"] == "BAD_FILE"

    # 3. Missing CSRF returns exact 403 CSRF
    no_csrf = app_client.post(
        "/api/profile/avatar",
        data={"avatar": (io.BytesIO(_make_image_bytes("PNG")), "a.png")},
        content_type="multipart/form-data",
    )
    assert no_csrf.status_code == 403
    assert no_csrf.get_json()["code"] == "CSRF"

    # 4. Oversized >5 MB file rejected cleanly with 413 TOO_LARGE
    huge_payload = b"\x89PNG\r\n\x1a\n" + (b"\x00" * (5 * 1024 * 1024 + 50))
    bad_big = app_client.post(
        "/api/profile/avatar",
        headers={"X-CSRF-Token": csrf_tok},
        data={"file": (io.BytesIO(huge_payload), "huge.png")},
        content_type="multipart/form-data",
    )
    assert bad_big.status_code == 413
    assert bad_big.get_json()["code"] == "TOO_LARGE"

    # 5. Auto-creates missing private 'avatars' bucket & updates avatar_updated_at
    avatar_svc.reset_bucket_cache_for_tests()
    fake_admin.storage.bucket_meta.clear()
    assert avatar_svc.ensure_private_avatars_bucket(fake_admin) is True
    assert fake_admin.storage.bucket_meta["avatars"]["public"] is False
    assert store["profiles"][0].get("avatar_updated_at") is not None

    # 6. Storage failure surfaces 500 STORAGE_ERROR cleanly
    fake_admin.storage.raise_on_upload = True
    err_stor = app_client.post(
        "/api/profile/avatar",
        headers={"X-CSRF-Token": csrf_tok},
        data={"avatar": (io.BytesIO(_make_image_bytes("PNG")), "a.png")},
        content_type="multipart/form-data",
    )
    assert err_stor.status_code == 500
    assert err_stor.get_json()["code"] == "STORAGE_ERROR"
    fake_admin.storage.raise_on_upload = False

    # 7. Signed URL fetch returns 5-min link cleanly
    get_av = app_client.get("/api/profile/avatar")
    assert get_av.status_code == 200
    assert get_av.get_json()["hasAvatar"] is True

    # 8. Delete Account removes avatar object from private Storage FIRST and purges DB
    store["profiles"][0]["avatar_path"] = "avatars/u-av-1/avatar.webp"
    del_acc = app_client.delete(
        "/api/dashboard/account",
        headers={"X-CSRF-Token": csrf_tok},
        json={"username": "photouser", "password": "ValidPass1"},
    )
    assert del_acc.status_code == 200
    assert "u-av-1/avatar.webp" not in buckets["avatars"]


def test_edit_profile_password_change_and_email_otp_change(app_client, monkeypatch):
    limiter.reset()
    sent_notices = []
    sent_otp = {}

    store = {
        "profiles": [
            {
                "id": "u-edit-1",
                "username": "edituser",
                "display_name": "Edit User",
                "bio": "Original bio",
                "email": "old@example.com",
                "role": "USER",
                "tier": "Sentinel",
                "tier_locked": True,
                "enrollment_status": "full",
                "avatar_path": None,
                "avatar_updated_at": None,
                "session_version": 1,
                "last_login_at": None,
                "created_at": "2026-12-10T00:00:00Z",
            },
            {
                "id": "u-edit-2",
                "username": "taken_name",
                "display_name": "",
                "bio": "",
                "email": "other@example.com",
                "role": "USER",
                "tier": "Initiate",
                "tier_locked": True,
                "enrollment_status": "full",
                "avatar_path": None,
                "avatar_updated_at": None,
                "session_version": 1,
                "last_login_at": None,
                "created_at": "2026-12-10T00:00:00Z",
            },
        ],
        "otp_codes": [],
        "keystroke_templates": [],
        "keystroke_sessions": [],
        "login_attempts": [],
        "password_resets": [],
    }
    fake_admin = _AnalyticsFakeAdmin(store)
    for mod in (profile_routes, auth_mw):
        monkeypatch.setattr(mod, "get_admin_client", lambda: fake_admin)
    monkeypatch.setattr(profile_routes, "verify_user_password", lambda e, pw: pw == "Current123")
    monkeypatch.setattr(profile_routes, "send_profile_updated_email", lambda u, f, _c: sent_notices.append(("profile", f)) or True)
    monkeypatch.setattr(profile_routes, "send_password_changed_email", lambda u, _c: sent_notices.append(("pw", u["email"])) or True)

    def _fake_otp_mail(_u, code, new_email, _ctx=None, **_kw):
        sent_otp["code"] = code
        sent_otp["email"] = new_email
        return True

    monkeypatch.setattr(profile_routes, "send_email_change_otp_email", _fake_otp_mail)
    monkeypatch.setattr(profile_routes, "send_email_change_notice_email", lambda u, old_e, new_e, ctx=None: sent_notices.append(("email_notice", old_e, new_e)) or True)

    token, csrf_tok = auth_mw.issue_session_tokens(store["profiles"][0])
    app_client.set_cookie(Config.SESSION_COOKIE_NAME, token)

    # 1. Locked fields (role, tier, enrolledWpm) cannot be edited
    locked_res = app_client.patch(
        "/api/profile",
        headers={"X-CSRF-Token": csrf_tok},
        json={"role": "ADMIN"},
    )
    assert locked_res.status_code == 403
    assert locked_res.get_json()["code"] == "LOCKED_FIELD"

    # 2. Duplicate username rejected cleanly with 409
    dup_res = app_client.patch(
        "/api/profile",
        headers={"X-CSRF-Token": csrf_tok},
        json={"username": "taken_name"},
    )
    assert dup_res.status_code == 409
    assert dup_res.get_json()["code"] == "USERNAME_TAKEN"

    # 3. Valid update commits username + displayName + bio & rotates session token cleanly
    ok_patch = app_client.patch(
        "/api/profile",
        headers={"X-CSRF-Token": csrf_tok},
        json={"username": "edituser_v2", "displayName": "Venkat T", "bio": "Updated biometric cadence"},
    )
    assert ok_patch.status_code == 200
    patch_body = ok_patch.get_json()
    assert patch_body["profile"]["username"] == "edituser_v2"
    assert patch_body["profile"]["displayName"] == "Venkat T"
    assert patch_body["profile"]["bio"] == "Updated biometric cadence"
    csrf_tok = patch_body.get("csrfToken") or csrf_tok
    assert ("profile", ["Username", "Display Name", "Bio"]) in sent_notices

    # 4. Change Password: wrong current password rejected -> correct increments session_version
    bad_pw = app_client.post(
        "/api/profile/password",
        headers={"X-CSRF-Token": csrf_tok},
        json={"currentPassword": "Wrong999", "newPassword": "NewPass123", "confirmPassword": "NewPass123"},
    )
    assert bad_pw.status_code == 401

    ok_pw = app_client.post(
        "/api/profile/password",
        headers={"X-CSRF-Token": csrf_tok},
        json={"currentPassword": "Current123", "newPassword": "NewPass123", "confirmPassword": "NewPass123"},
    )
    assert ok_pw.status_code == 200
    assert store["profiles"][0]["session_version"] == 2
    csrf_tok = ok_pw.get_json()["csrfToken"]
    assert any(n[0] == "pw" for n in sent_notices)

    # 5. Change Email: request OTP sent strictly to new address -> confirm updates Auth + profiles & notifies old email
    req_email = app_client.post(
        "/api/profile/email/request-otp",
        headers={"X-CSRF-Token": csrf_tok},
        json={"newEmail": "fresh@example.com"},
    )
    assert req_email.status_code == 200
    assert sent_otp["email"] == "fresh@example.com" and len(sent_otp["code"]) == 5

    bad_code = app_client.post(
        "/api/profile/email/confirm",
        headers={"X-CSRF-Token": csrf_tok},
        json={"newEmail": "fresh@example.com", "code": "00000" if sent_otp["code"] != "00000" else "99999"},
    )
    assert bad_code.status_code == 422

    ok_email = app_client.post(
        "/api/profile/email/confirm",
        headers={"X-CSRF-Token": csrf_tok},
        json={"newEmail": "fresh@example.com", "code": sent_otp["code"]},
    )
    assert ok_email.status_code == 200
    assert store["profiles"][0]["email"] == "fresh@example.com"
    assert ("email_notice", "old@example.com", "fresh@example.com") in sent_notices
    assert ("u-edit-1", {"email": "fresh@example.com", "email_confirm": True}) in fake_admin.updated_auth_users


def test_encrypted_keystroke_sessions_retention_analytics_and_reset_cleanup(app_client, monkeypatch):
    from tests.test_auth_rules import _sample_for_wpm

    limiter.reset()
    store = {
        "profiles": [
            {
                "id": "u-ana-1",
                "username": "rhythmpro",
                "email": "rhythmpro@example.com",
                "role": "USER",
                "tier": "Sentinel",
                "tier_locked": True,
                "enrollment_status": "full",
                "avatar_path": None,
                "session_version": 1,
                "last_login_at": None,
                "created_at": "2026-12-10T00:00:00Z",
            }
        ],
        "keystroke_templates": [{"user_id": "u-ana-1", "enrolled_wpm": 82.0}],
        "keystroke_sessions": [],
        "otp_codes": [],
        "login_attempts": [
            {
                "id": "att-otp-1",
                "user_id": "u-ana-1",
                "ip": "127.0.0.1",
                "success": True,
                "reason": "VERIFIED_OTP_ZEN__DESKTOP",
                "created_at": "2026-12-10T03:00:00Z",
            }
        ],
        "password_resets": [],
    }
    fake_admin = _AnalyticsFakeAdmin(store)
    for mod in (analytics_routes, auth_mw, auth_routes, dash_routes):
        monkeypatch.setattr(mod, "get_admin_client", lambda: fake_admin)

    token, _csrf = auth_mw.issue_session_tokens(store["profiles"][0])
    app_client.set_cookie(Config.SESSION_COOKIE_NAME, token)

    # Empty state check before sessions exist
    analytics_svc.invalidate_analytics_cache("u-ana-1")
    empty_perf = app_client.get("/api/analytics/performance")
    assert empty_perf.status_code == 200
    assert empty_perf.get_json()["has_data"] is False

    # Save 3 enroll + 32 login sessions -> retention caps strictly at 30 newest
    ev_base, rhythm = _sample_for_wpm(Config.ENROLLMENT_PHRASE, target_wpm=82.0, seed=10)
    for i in range(3):
        analytics_svc.save_keystroke_session(
            fake_admin, user_id="u-ana-1", kind="enroll", passed=True,
            events=ev_base, total_key_presses=45, wpm=82.0,
        )
    for i in range(32):
        ev, _ = _sample_for_wpm(Config.ENROLLMENT_PHRASE, target_wpm=80.0 + (i % 5), seed=20 + i, pattern=rhythm)
        analytics_svc.save_keystroke_session(
            fake_admin, user_id="u-ana-1", kind="login", passed=(i % 4 != 0),
            events=ev, total_key_presses=45 + (i % 3), wpm=80.0 + (i % 5),
        )

    assert len(store["keystroke_sessions"]) == 30
    # Raw encrypted bytea payload must NOT leak plaintext JSON directly
    sample_payload_bytes = decode_pg_bytea(store["keystroke_sessions"][-1]["payload"])
    assert b'"hold"' not in sample_payload_bytes
    dec = decrypt_session_payload(sample_payload_bytes, Config.KEYSTROKE_ENC_KEY)
    assert len(dec["hold"]) == 45 and len(dec["press"]) == 45 and len(dec["release"]) == 45

    perf = app_client.get("/api/analytics/performance").get_json()
    assert perf["has_data"] is True
    assert 0 < perf["accuracyAvg"] <= 100
    assert 0 < perf["consistencyAvg"] <= 100
    assert len(perf["heartbeatWave"]) == 45

    ks_id = app_client.get("/api/analytics/keystroke-id").get_json()
    assert ks_id["has_data"] is True
    assert len(ks_id["sessions"]) == 30
    assert len(ks_id["enrollmentProfile"]["holdMean"]) == 45

    trend = app_client.get("/api/analytics/trend").get_json()
    assert trend["has_data"] is True
    assert trend["tier"] == "Sentinel"
    assert len(trend["points"]) == 20
    assert any(p["method"] == "otp_zen" for p in trend["points"])

    # Reset cleanup clears kind='enroll' while preserving kind='login'
    analytics_svc.clear_enroll_sessions(fake_admin, "u-ana-1")
    assert all(r["kind"] == "login" for r in store["keystroke_sessions"])
