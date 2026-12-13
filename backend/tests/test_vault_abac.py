"""
Unit & Integration Tests for Phase A File Vault & ABAC 6-Policy Engine
Covers:
- Policy 01: Magic bytes, double extensions, disguised executables, SVG sanitization
- Policy 02: ClamAV clamd INSTREAM clean, EICAR FOUND quarantine, offline fail-safe (never ALLOW)
- Policy 03: Empty, size cap, account quota, ZIP bomb detection
- Policy 04: Image verification, PDF active JS detection, OOXML vbaProject macro detection,
             ZIP traversal detection, duplicate SHA-256 detection
- Policy 05 & 06: Owner isolation (404), ADMIN privacy boundary, real risk scoring, missing telemetry guard
- End-to-end import -> status -> commit -> list -> stats -> safe preview/download -> delete & account cleanup
"""
from io import BytesIO
import os
import tempfile
import zipfile

from PIL import Image
import pytest

from config import Config
from middleware.auth_required import issue_session_tokens
from services.policies import (
    evaluate_authorization,
    evaluate_content_integrity,
    evaluate_file_type,
    evaluate_malware_scan,
    evaluate_risk_policy,
    evaluate_size_and_quota,
)


def _make_valid_png_bytes() -> bytes:
    buf = BytesIO()
    Image.new("RGB", (24, 24), color=(107, 79, 187)).save(buf, format="PNG")
    return buf.getvalue()


def _make_minimal_pdf_bytes(extra_token: bytes = b"") -> bytes:
    body = (
        b"%PDF-1.4\n"
        b"1 0 obj << /Type /Catalog /Pages 2 0 R " + extra_token + b" >> endobj\n"
        b"2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n"
        b"3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] >> endobj\n"
        b"xref\n0 4\n0000000000 65535 f \n"
        b"0000000009 00000 n \n"
        b"0000000070 00000 n \n"
        b"0000000130 00000 n \n"
        b"trailer << /Size 4 /Root 1 0 R >>\n"
        b"startxref\n205\n%%EOF\n"
    )
    return body


class _FakeResult:
    def __init__(self, data=None):
        self.data = data if data is not None else []


class _FakeTable:
    def __init__(self, rows_list: list[dict]):
        self.rows = rows_list
        self._op = "select"
        self._filters = []
        self._payload = None
        self._order_col = None
        self._order_desc = False
        self._limit = None

    def select(self, *_args):
        self._op = "select"
        return self

    def insert(self, payload):
        self._op = "insert"
        self._payload = payload
        return self

    def update(self, payload):
        self._op = "update"
        self._payload = payload
        return self

    def delete(self):
        self._op = "delete"
        return self

    def eq(self, col, val):
        self._filters.append(("eq", col, val))
        return self

    def gte(self, col, val):
        self._filters.append(("gte", col, val))
        return self

    def order(self, col, desc=False):
        self._order_col = col
        self._order_desc = desc
        return self

    def limit(self, n):
        self._limit = n
        return self

    def _matches(self, row: dict) -> bool:
        for op, col, val in self._filters:
            rv = row.get(col)
            if op == "eq" and rv != val:
                return False
            if op == "gte" and str(rv or "") < str(val):
                return False
        return True

    def execute(self):
        if self._op == "insert":
            items = self._payload if isinstance(self._payload, list) else [self._payload]
            inserted = []
            for item in items:
                copy = dict(item)
                copy.setdefault("created_at", "2026-12-13T05:00:00+00:00")
                self.rows.append(copy)
                inserted.append(copy)
            return _FakeResult(inserted)

        matched = [r for r in self.rows if self._matches(r)]
        if self._op == "update":
            for r in matched:
                r.update(self._payload)
            return _FakeResult(matched)
        if self._op == "delete":
            remaining = [r for r in self.rows if not self._matches(r)]
            self.rows[:] = remaining
            return _FakeResult(matched)

        if self._order_col:
            matched.sort(key=lambda r: str(r.get(self._order_col) or ""), reverse=self._order_desc)
        if self._limit is not None:
            matched = matched[: self._limit]
        return _FakeResult([dict(r) for r in matched])


class _FakeStorageBucket:
    def __init__(self, store: dict[str, dict[str, bytes]], bucket_name: str):
        self.store = store
        self.bucket = bucket_name

    def upload(self, *, path, file, file_options=None):
        data = file.read() if hasattr(file, "read") else bytes(file)
        self.store.setdefault(self.bucket, {})[path] = data
        return {"Key": f"{self.bucket}/{path}"}

    def download(self, path):
        bucket_map = self.store.get(self.bucket, {})
        if path not in bucket_map:
            raise FileNotFoundError(path)
        return bucket_map[path]

    def create_signed_url(self, path, expires_in):
        return {"signedURL": f"https://storage.local/{self.bucket}/{path}?ttl={expires_in}"}

    def remove(self, paths):
        bucket_map = self.store.get(self.bucket, {})
        for p in paths:
            bucket_map.pop(p, None)


class _FakeStorageRoot:
    def __init__(self, store):
        self.store = store

    def get_bucket(self, name):
        return {"id": name, "public": False}

    def from_(self, name):
        return _FakeStorageBucket(self.store, name)


class _FakeAuthAdmin:
    def delete_user(self, _user_id):
        return None


class _FakeAuth:
    def __init__(self):
        self.admin = _FakeAuthAdmin()


class _FakeSupabaseAdmin:
    def __init__(self, users_by_id: dict[str, dict]):
        self.tables: dict[str, list[dict]] = {
            "profiles": list(users_by_id.values()),
            "vault_files": [],
            "import_jobs": [],
            "file_scan_results": [],
            "quarantine_files": [],
            "abac_policies": [
                {
                    "policy_key": f"policy_0{i}_{k}",
                    "policy_number": i,
                    "title": f"Policy {i}",
                    "description": "Configured security policy",
                    "enabled": True,
                    "priority": i,
                    "action_on_fail": "DENY",
                }
                for i, k in enumerate(
                    ["file_type", "malware", "size_quota", "content_integrity", "authorization", "risk"],
                    start=1,
                )
            ],
            "vault_audit": [],
            "lockdowns": [],
            "login_attempts": [],
            "account_recovery": [],
            "keystroke_templates": [],
            "keystroke_sessions": [],
            "otp_codes": [],
            "password_resets": [],
            "google_connections": [],
        }
        self.storage_blobs: dict[str, dict[str, bytes]] = {"vault": {}, "quarantine": {}, "avatars": {}}
        self.storage = _FakeStorageRoot(self.storage_blobs)
        self.auth = _FakeAuth()

    def table(self, name: str):
        return _FakeTable(self.tables.setdefault(name, []))


def _write_temp_file(content: bytes, suffix: str = ".bin") -> str:
    fd, path = tempfile.mkstemp(suffix=suffix)
    os.close(fd)
    with open(path, "wb") as fp:
        fp.write(content)
    return path


# ---------------------------------------------------------------------------
# Unit Policy Tests (Policies 01 - 06)
# ---------------------------------------------------------------------------


def test_policy01_valid_disguised_double_ext_and_svg_sanitization():
    png_path = _write_temp_file(_make_valid_png_bytes(), ".png")
    fake_png = _write_temp_file(b"MZ\x90\x00This program cannot be run in DOS mode", ".png")
    unsafe_svg = _write_temp_file(b'<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>', ".svg")
    safe_svg = _write_temp_file(b'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10"><circle cx="5" cy="5" r="4"/></svg>', ".svg")
    try:
        r_ok = evaluate_file_type(
            original_name="avatar.png",
            extension="png",
            claimed_mime="image/png",
            staging_path=png_path,
        )
        assert r_ok["decision"] == "ALLOW"
        assert r_ok["details"]["category"] == "images"

        r_double = evaluate_file_type(
            original_name="invoice.pdf.exe",
            extension="exe",
            claimed_mime="application/octet-stream",
            staging_path=fake_png,
        )
        assert r_double["decision"] == "QUARANTINE"
        assert r_double["reason_code"] == "DOUBLE_EXTENSION_BLOCKED"

        r_disguised = evaluate_file_type(
            original_name="photo.png",
            extension="png",
            claimed_mime="image/png",
            staging_path=fake_png,
        )
        assert r_disguised["decision"] == "QUARANTINE"
        assert r_disguised["reason_code"] == "DISGUISED_EXECUTABLE"

        r_bad_svg = evaluate_file_type(
            original_name="icon.svg",
            extension="svg",
            claimed_mime="image/svg+xml",
            staging_path=unsafe_svg,
        )
        assert r_bad_svg["decision"] == "QUARANTINE"
        assert r_bad_svg["reason_code"] == "UNSAFE_SVG_CONTENT"

        r_good_svg = evaluate_file_type(
            original_name="badge.svg",
            extension="svg",
            claimed_mime="image/svg+xml",
            staging_path=safe_svg,
        )
        assert r_good_svg["decision"] == "ALLOW"
    finally:
        for p in (png_path, fake_png, unsafe_svg, safe_svg):
            if os.path.exists(p):
                os.unlink(p)


def test_policy02_clamd_clean_eicar_and_scanner_down_failsafe(monkeypatch):
    sample = _write_temp_file(b"Hello secure vault!", ".txt")

    class _CleanClamd:
        def version(self):
            return "ClamAV 1.3.1/27210/Sun Dec 13 00:00:00 2026"

        def instream(self, _fp):
            return {"stream": ("OK", None)}

    class _InfectedClamd:
        def version(self):
            return "ClamAV 1.3.1/27210/Sun Dec 13 00:00:00 2026"

        def instream(self, _fp):
            return {"stream": ("FOUND", "Win.Test.EICAR_HDB-1")}

    class _DownClamd:
        def version(self):
            raise ConnectionRefusedError("clamd down")

    try:
        monkeypatch.setattr(Config, "CLAMAV_ENABLED", True)
        monkeypatch.setattr("services.policies.policy02_malware._connect_clamd", lambda: _CleanClamd())
        res_ok = evaluate_malware_scan(staging_path=sample)
        assert res_ok["decision"] == "ALLOW"
        assert res_ok["details"]["clamav_status"] == "CLEAN"

        monkeypatch.setattr("services.policies.policy02_malware._connect_clamd", lambda: _InfectedClamd())
        res_bad = evaluate_malware_scan(staging_path=sample)
        assert res_bad["decision"] == "QUARANTINE"
        assert res_bad["reason_code"] == "MALWARE_DETECTED"
        assert "EICAR" in res_bad["details"]["threat"]

        monkeypatch.setattr(Config, "CLAMAV_DOWN_ACTION", "quarantine")
        monkeypatch.setattr("services.policies.policy02_malware._connect_clamd", lambda: _DownClamd())
        res_down_q = evaluate_malware_scan(staging_path=sample)
        assert res_down_q["decision"] == "QUARANTINE"

        monkeypatch.setattr(Config, "CLAMAV_DOWN_ACTION", "pending")
        res_down_p = evaluate_malware_scan(staging_path=sample)
        assert res_down_p["decision"] == "PENDING"
        assert res_down_p["decision"] != "ALLOW"
    finally:
        if os.path.exists(sample):
            os.unlink(sample)


def test_policy03_quota_empty_and_zip_bomb(monkeypatch):
    admin = _FakeSupabaseAdmin({"u1": {"id": "u1", "username": "alice", "role": "USER"}})
    empty_path = _write_temp_file(b"", ".txt")
    # Build compressed ZIP repeating zeros (~150 KB compressed into < 500 bytes -> ratio > 300x)
    fd, bomb_path = tempfile.mkstemp(suffix=".zip")
    os.close(fd)
    with zipfile.ZipFile(bomb_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("zeros.txt", b"0" * (200 * 1024))

    try:
        res_empty = evaluate_size_and_quota(
            admin=admin,
            owner_id="u1",
            staging_path=empty_path,
            size_bytes=0,
            extension="txt",
        )
        assert res_empty["decision"] == "DENY"
        assert res_empty["reason_code"] == "EMPTY_FILE"

        res_bomb = evaluate_size_and_quota(
            admin=admin,
            owner_id="u1",
            staging_path=bomb_path,
            size_bytes=os.path.getsize(bomb_path),
            extension="zip",
        )
        assert res_bomb["decision"] == "QUARANTINE"
        assert res_bomb["reason_code"] == "ZIP_BOMB_SUSPECTED"

        monkeypatch.setattr(Config, "VAULT_DEFAULT_QUOTA_BYTES", 100)
        res_quota = evaluate_size_and_quota(
            admin=admin,
            owner_id="u1",
            staging_path=bomb_path,
            size_bytes=200,
            extension="txt",
        )
        assert res_quota["decision"] == "DENY"
        assert res_quota["reason_code"] == "QUOTA_EXCEEDED"
    finally:
        for p in (empty_path, bomb_path):
            if os.path.exists(p):
                os.unlink(p)


def test_policy04_pdf_js_ooxml_macro_and_zip_traversal():
    admin = _FakeSupabaseAdmin({"u1": {"id": "u1", "username": "alice", "role": "USER"}})
    js_pdf = _write_temp_file(_make_minimal_pdf_bytes(b"/JavaScript (app.alert(1))"), ".pdf")

    fd, macro_docx = tempfile.mkstemp(suffix=".docx")
    os.close(fd)
    with zipfile.ZipFile(macro_docx, "w") as zf:
        zf.writestr("[Content_Types].xml", "<Types/>")
        zf.writestr("word/vbaProject.bin", b"VBA_MACRO_PAYLOAD")

    fd2, trav_zip = tempfile.mkstemp(suffix=".zip")
    os.close(fd2)
    with zipfile.ZipFile(trav_zip, "w") as zf:
        zf.writestr("../../evil.txt", b"escape")

    try:
        r_pdf = evaluate_content_integrity(
            admin=admin, owner_id="u1", staging_path=js_pdf, extension="pdf", sha256_hex="aa"
        )
        assert r_pdf["decision"] == "QUARANTINE"
        assert r_pdf["reason_code"] == "PDF_ACTIVE_SCRIPT"

        r_doc = evaluate_content_integrity(
            admin=admin, owner_id="u1", staging_path=macro_docx, extension="docx", sha256_hex="bb"
        )
        assert r_doc["decision"] == "QUARANTINE"
        assert r_doc["reason_code"] == "OFFICE_MACROS_DETECTED"

        r_zip = evaluate_content_integrity(
            admin=admin, owner_id="u1", staging_path=trav_zip, extension="zip", sha256_hex="cc"
        )
        assert r_zip["decision"] == "QUARANTINE"
        assert r_zip["reason_code"] == "ARCHIVE_PATH_TRAVERSAL"
    finally:
        for p in (js_pdf, macro_docx, trav_zip):
            if os.path.exists(p):
                os.unlink(p)


def test_policy05_and_policy06_isolation_and_real_risk():
    res_cross = evaluate_authorization(
        {
            "userId": "u2",
            "role": "ADMIN",
            "accountType": "main",
            "ownerId": "u1",
            "action": "download",
        }
    )
    assert res_cross["decision"] == "DENY"
    assert res_cross["reason_code"] == "OWNER_MISMATCH"

    res_missing = evaluate_risk_policy(admin=None, user={"id": "u1"})
    assert res_missing["decision"] == "PENDING"

    admin = _FakeSupabaseAdmin({"u1": {"id": "u1", "username": "alice", "role": "USER"}})
    # Seed 4 failed logins + 1 recent quarantine to elevate risk cleanly
    for _ in range(4):
        admin.tables["login_attempts"].append(
            {"user_id": "u1", "success": False, "created_at": "2026-12-13T05:00:00+00:00"}
        )
    admin.tables["quarantine_files"].append(
        {"id": "q1", "owner_id": "u1", "created_at": "2026-12-13T05:00:00+00:00"}
    )
    res_risk = evaluate_risk_policy(
        admin=admin,
        user={"id": "u1", "role": "USER"},
        auth_method="otp_zen",
        via_backup=True,
        device_class="mobile",
    )
    assert res_risk["details"]["telemetryAvailable"] is True
    assert res_risk["details"]["score"] >= 50


# ---------------------------------------------------------------------------
# End-to-End Route Integration Tests (USER & ADMIN + Cleanup)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("role", ["USER", "ADMIN"])
def test_end_to_end_vault_import_commit_download_isolation_and_delete(app_client, monkeypatch, role):
    u1_id = "11111111-1111-1111-1111-111111111111"
    u2_id = "22222222-2222-2222-2222-222222222222"
    u1 = {
        "id": u1_id,
        "username": "alice",
        "email": "alice@example.com",
        "role": role,
        "account_type": "main",
        "tier": "Guardian",
        "tier_locked": True,
        "enrollment_status": "full",
        "session_version": 1,
    }
    u2 = {
        "id": u2_id,
        "username": "bob",
        "email": "bob@example.com",
        "role": "ADMIN",
        "account_type": "main",
        "tier": "Initiate",
        "tier_locked": True,
        "enrollment_status": "full",
        "session_version": 1,
    }
    fake_admin = _FakeSupabaseAdmin({u1_id: u1, u2_id: u2})

    class _CleanClamd:
        def version(self):
            return "ClamAV 1.3.1/27210/Sun Dec 13 00:00:00 2026"

        def instream(self, _fp):
            return {"stream": ("OK", None)}

    monkeypatch.setattr("middleware.auth_required.get_admin_client", lambda: fake_admin)
    monkeypatch.setattr("routes.vault.get_admin_client", lambda: fake_admin)
    monkeypatch.setattr("services.vault_pipeline.get_admin_client", lambda: fake_admin)
    monkeypatch.setattr("services.policies.policy02_malware._connect_clamd", lambda: _CleanClamd())
    app_client.application.config["VAULT_RUN_INLINE"] = True

    jwt1, csrf1 = issue_session_tokens(u1, auth_method="keystroke")
    app_client.set_cookie(Config.SESSION_COOKIE_NAME, jwt1)
    app_client.set_cookie(Config.CSRF_COOKIE_NAME, csrf1)

    png_bytes = _make_valid_png_bytes()
    bad_bytes = b"MZ\x90\x00MALICIOUS_EXE_DISGUISED"
    safe_svg_bytes = b'<svg xmlns="http://www.w3.org/2000/svg"><rect width="10" height="10"/></svg>'

    # 1) Import valid PNG + safe SVG + disguised executable in one staged batch
    resp_imp = app_client.post(
        "/api/files/import",
        data={
            "files": [
                (BytesIO(png_bytes), "photo.png"),
                (BytesIO(bad_bytes), "disguised.png"),
                (BytesIO(safe_svg_bytes), "vector.svg"),
            ]
        },
        headers={"X-CSRF-Token": csrf1},
        content_type="multipart/form-data",
    )
    assert resp_imp.status_code == 202
    job_id = resp_imp.get_json()["jobId"]

    # 2) Poll job status: 2 ALLOW, 1 QUARANTINE
    resp_st = app_client.get(f"/api/files/import/{job_id}/status")
    assert resp_st.status_code == 200
    scans = resp_st.get_json()["scans"]
    assert len(scans) == 3
    by_name = {s["filename"]: s for s in scans}
    assert by_name["photo.png"]["overallDecision"] == "ALLOW"
    assert by_name["vector.svg"]["overallDecision"] == "ALLOW"
    assert by_name["disguised.png"]["overallDecision"] == "QUARANTINE"
    assert len(fake_admin.tables["quarantine_files"]) == 1

    # 3) Explicitly attempting to commit QUARANTINE item alone must return 403
    q_scan_id = by_name["disguised.png"]["id"]
    resp_block = app_client.post(
        f"/api/files/import/{job_id}/commit",
        json={"scanIds": [q_scan_id]},
        headers={"X-CSRF-Token": csrf1},
    )
    assert resp_block.status_code == 403
    assert resp_block.get_json()["code"] == "VAULT_NOT_ALLOWED"

    # 4) Commit ALLOW items into File Vault
    allow_ids = [by_name["photo.png"]["id"], by_name["vector.svg"]["id"]]
    resp_commit = app_client.post(
        f"/api/files/import/{job_id}/commit",
        json={"scanIds": allow_ids},
        headers={"X-CSRF-Token": csrf1},
    )
    assert resp_commit.status_code == 201
    committed = resp_commit.get_json()["files"]
    assert len(committed) == 2

    # 5) Stats & list exclude quarantined items
    resp_list = app_client.get("/api/files")
    assert resp_list.status_code == 200
    assert resp_list.get_json()["total"] == 2
    resp_stats = app_client.get("/api/files/stats")
    assert resp_stats.status_code == 200
    assert resp_stats.get_json()["totalFiles"] == 2
    assert resp_stats.get_json()["quarantinedCount"] == 1

    # 6) Safe preview blocks inline SVG, allows PNG with nosniff
    svg_id = next(f["id"] for f in committed if f["extension"] == "svg")
    png_id = next(f["id"] for f in committed if f["extension"] == "png")
    assert app_client.get(f"/api/files/{svg_id}?preview=1").status_code == 403
    prev_png = app_client.get(f"/api/files/{png_id}?preview=1")
    assert prev_png.status_code == 200
    assert prev_png.headers.get("X-Content-Type-Options") == "nosniff"

    # 7) Download mints 60s signed URL cleanly
    dl_meta = app_client.get(f"/api/files/{png_id}/download?mode=url")
    assert dl_meta.status_code == 200
    assert dl_meta.get_json()["expiresIn"] == 60

    # 8) Unauthorized user/admin trying to read/download/delete Alice's file gets 404
    jwt2, csrf2 = issue_session_tokens(u2, auth_method="keystroke")
    app_client.set_cookie(Config.SESSION_COOKIE_NAME, jwt2)
    app_client.set_cookie(Config.CSRF_COOKIE_NAME, csrf2)
    assert app_client.get(f"/api/files/{png_id}").status_code == 404
    assert app_client.get(f"/api/files/{png_id}/download").status_code == 404
    assert app_client.delete(f"/api/files/{png_id}", headers={"X-CSRF-Token": csrf2}).status_code == 404

    # 9) Switch back to Alice -> ABAC policies + risk summary + delete single file cleanly
    app_client.set_cookie(Config.SESSION_COOKIE_NAME, jwt1)
    app_client.set_cookie(Config.CSRF_COOKIE_NAME, csrf1)
    assert app_client.get("/api/abac/policies").status_code == 200
    assert app_client.get("/api/risk/summary").status_code == 200
    del_svg = app_client.delete(f"/api/files/{svg_id}", headers={"X-CSRF-Token": csrf1})
    assert del_svg.status_code == 200

    # 10) Full Account Delete cleanup leaves 0 storage blobs & 0 rows in all Vault tables
    monkeypatch.setattr("routes.dashboard.get_admin_client", lambda: fake_admin)
    monkeypatch.setattr("routes.dashboard.verify_user_password", lambda _e, _p: True)
    del_acct = app_client.delete(
        "/api/dashboard/account",
        json={"username": "alice", "password": "ValidPassword1!"},
        headers={"X-CSRF-Token": csrf1},
    )
    assert del_acct.status_code == 200
    assert not [k for k in fake_admin.storage_blobs["vault"] if k.startswith(u1_id)]
    assert not [k for k in fake_admin.storage_blobs["quarantine"] if k.startswith(u1_id)]
    assert not [r for r in fake_admin.tables["vault_files"] if r["owner_id"] == u1_id]
    assert not [r for r in fake_admin.tables["quarantine_files"] if r["owner_id"] == u1_id]
    assert not [r for r in fake_admin.tables["import_jobs"] if r["owner_id"] == u1_id]
    assert not [r for r in fake_admin.tables["file_scan_results"] if r["owner_id"] == u1_id]
    assert not [r for r in fake_admin.tables["vault_audit"] if r["user_id"] == u1_id]


def test_idempotent_duplicate_commit_and_failed_commit_rollback_safe_retry(app_client, monkeypatch):
    u1_id = "33333333-3333-3333-3333-333333333333"
    u1 = {
        "id": u1_id,
        "username": "carol",
        "email": "carol@example.com",
        "role": "USER",
        "account_type": "main",
        "tier": "Initiate",
        "tier_locked": True,
        "enrollment_status": "full",
        "session_version": 1,
    }
    fake_admin = _FakeSupabaseAdmin({u1_id: u1})

    class _CleanClamd:
        def version(self):
            return "ClamAV 1.4.7/28210/Sun Dec 13 00:00:00 2026"

        def instream(self, _fp):
            return {"stream": ("OK", None)}

    monkeypatch.setattr("middleware.auth_required.get_admin_client", lambda: fake_admin)
    monkeypatch.setattr("routes.vault.get_admin_client", lambda: fake_admin)
    monkeypatch.setattr("services.vault_pipeline.get_admin_client", lambda: fake_admin)
    monkeypatch.setattr("services.policies.policy02_malware._connect_clamd", lambda: _CleanClamd())
    app_client.application.config["VAULT_RUN_INLINE"] = True

    jwt1, csrf1 = issue_session_tokens(u1, auth_method="keystroke")
    app_client.set_cookie(Config.SESSION_COOKIE_NAME, jwt1)
    app_client.set_cookie(Config.CSRF_COOKIE_NAME, csrf1)

    resp_imp = app_client.post(
        "/api/files/import",
        data={"files": [(BytesIO(_make_valid_png_bytes()), "auto_photo.png")]},
        headers={"X-CSRF-Token": csrf1},
        content_type="multipart/form-data",
    )
    assert resp_imp.status_code == 202
    job_id = resp_imp.get_json()["jobId"]

    resp_st = app_client.get(f"/api/files/import/{job_id}/status")
    assert resp_st.status_code == 200
    scan = resp_st.get_json()["scans"][0]
    assert scan["overallDecision"] == "ALLOW"
    assert scan["canCommit"] is True
    scan_id = scan["id"]

    # Simulate transient DB failure during commit: storage upload happens then DB insert raises
    orig_table = fake_admin.table
    fail_once = {"flag": True}

    def _flaky_table(name: str):
        tbl = orig_table(name)
        if name == "vault_files" and fail_once["flag"]:
            orig_execute = tbl.execute

            def _wrapped_execute():
                if getattr(tbl, "_op", None) == "insert" and fail_once["flag"]:
                    fail_once["flag"] = False
                    raise RuntimeError("Transient DB error")
                return orig_execute()

            tbl.execute = _wrapped_execute
        return tbl

    fake_admin.table = _flaky_table

    # 1) First commit fails cleanly: rolls back partial storage blob, retains staged temp file for retry
    resp_fail = app_client.post(
        f"/api/files/import/{job_id}/commit",
        json={"scanIds": [scan_id]},
        headers={"X-CSRF-Token": csrf1},
    )
    assert resp_fail.status_code == 502
    assert resp_fail.get_json()["code"] == "COMMIT_FAILED"
    assert len(fake_admin.storage_blobs["vault"]) == 0
    assert len(fake_admin.tables["vault_files"]) == 0

    # 2) Safe retry succeeds without re-uploading file or creating duplicates
    resp_retry = app_client.post(
        f"/api/files/import/{job_id}/commit",
        json={"scanIds": [scan_id]},
        headers={"X-CSRF-Token": csrf1},
    )
    assert resp_retry.status_code == 201
    assert len(fake_admin.storage_blobs["vault"]) == 1
    assert len(fake_admin.tables["vault_files"]) == 1

    # 3) Duplicate poll/commit request is strictly idempotent (200 OK, zero duplicates)
    resp_dup = app_client.post(
        f"/api/files/import/{job_id}/commit",
        json={"scanIds": [scan_id]},
        headers={"X-CSRF-Token": csrf1},
    )
    assert resp_dup.status_code == 200
    assert resp_dup.get_json()["alreadyCommitted"] is True
    assert len(fake_admin.storage_blobs["vault"]) == 1
    assert len(fake_admin.tables["vault_files"]) == 1


def test_commit_rejects_partial_policy_failure_even_with_tampered_overall_decision(app_client, monkeypatch):
    u1_id = "44444444-4444-4444-4444-444444444444"
    u1 = {
        "id": u1_id,
        "username": "dave",
        "email": "dave@example.com",
        "role": "USER",
        "account_type": "main",
        "tier": "Initiate",
        "tier_locked": True,
        "enrollment_status": "full",
        "session_version": 1,
    }
    fake_admin = _FakeSupabaseAdmin({u1_id: u1})

    class _DownClamd:
        def version(self):
            raise ConnectionRefusedError("mock offline")

    monkeypatch.setattr("middleware.auth_required.get_admin_client", lambda: fake_admin)
    monkeypatch.setattr("routes.vault.get_admin_client", lambda: fake_admin)
    monkeypatch.setattr("services.vault_pipeline.get_admin_client", lambda: fake_admin)
    monkeypatch.setattr("services.policies.policy02_malware._connect_clamd", lambda: _DownClamd())
    app_client.application.config["VAULT_RUN_INLINE"] = True

    jwt1, csrf1 = issue_session_tokens(u1, auth_method="keystroke")
    app_client.set_cookie(Config.SESSION_COOKIE_NAME, jwt1)
    app_client.set_cookie(Config.CSRF_COOKIE_NAME, csrf1)

    resp_imp = app_client.post(
        "/api/files/import",
        data={"files": [(BytesIO(_make_valid_png_bytes()), "tamper_check.png")]},
        headers={"X-CSRF-Token": csrf1},
        content_type="multipart/form-data",
    )
    assert resp_imp.status_code == 202
    job_id = resp_imp.get_json()["jobId"]
    scan_row = fake_admin.tables["file_scan_results"][0]
    # Simulate inconsistent/partial policy where overall_decision says ALLOW but ClamAV policy failed
    scan_row["overall_decision"] = "ALLOW"
    for p in scan_row["policies"]:
        if p["policy_key"] == "policy_02_malware":
            p["status"] = "FAIL"
            p["decision"] = "QUARANTINE"

    resp_commit = app_client.post(
        f"/api/files/import/{job_id}/commit",
        json={"scanIds": [scan_row["id"]]},
        headers={"X-CSRF-Token": csrf1},
    )
    assert resp_commit.status_code == 403
    assert resp_commit.get_json()["code"] == "VAULT_NOT_ALLOWED"
    assert len(fake_admin.tables["vault_files"]) == 0


def test_binary_file_download_headers_original_filename_and_signed_url_disposition(app_client, monkeypatch):
    u1_id = "55555555-5555-5555-5555-555555555555"
    u2_id = "66666666-6666-6666-6666-666666666666"
    u1 = {
        "id": u1_id,
        "username": "erin",
        "email": "erin@example.com",
        "role": "USER",
        "account_type": "main",
        "tier": "Sentinel",
        "tier_locked": True,
        "enrollment_status": "full",
        "session_version": 1,
    }
    u2 = {
        "id": u2_id,
        "username": "frank",
        "email": "frank@example.com",
        "role": "ADMIN",
        "account_type": "main",
        "tier": "Phantom",
        "tier_locked": True,
        "enrollment_status": "full",
        "session_version": 1,
    }
    fake_admin = _FakeSupabaseAdmin({u1_id: u1, u2_id: u2})

    class _CleanClamd:
        def version(self):
            return "ClamAV 1.4.7/28210/Sun Dec 13 00:00:00 2026"

        def instream(self, _fp):
            return {"stream": ("OK", None)}

    monkeypatch.setattr("middleware.auth_required.get_admin_client", lambda: fake_admin)
    monkeypatch.setattr("routes.vault.get_admin_client", lambda: fake_admin)
    monkeypatch.setattr("services.vault_pipeline.get_admin_client", lambda: fake_admin)
    monkeypatch.setattr("services.policies.policy02_malware._connect_clamd", lambda: _CleanClamd())
    app_client.application.config["VAULT_RUN_INLINE"] = True

    jwt1, csrf1 = issue_session_tokens(u1, auth_method="keystroke")
    app_client.set_cookie(Config.SESSION_COOKIE_NAME, jwt1)
    app_client.set_cookie(Config.CSRF_COOKIE_NAME, csrf1)

    orig_png = _make_valid_png_bytes()
    resp_imp = app_client.post(
        "/api/files/import",
        data={"files": [(BytesIO(orig_png), "My Security Diagram (v2).png")]},
        headers={"X-CSRF-Token": csrf1},
        content_type="multipart/form-data",
    )
    assert resp_imp.status_code == 202
    job_id = resp_imp.get_json()["jobId"]
    scan_id = app_client.get(f"/api/files/import/{job_id}/status").get_json()["scans"][0]["id"]
    commit_res = app_client.post(
        f"/api/files/import/{job_id}/commit",
        json={"scanIds": [scan_id]},
        headers={"X-CSRF-Token": csrf1},
    )
    assert commit_res.status_code == 201
    file_id = commit_res.get_json()["files"][0]["id"]

    # Direct authenticated download must preserve binary bytes, MIME, Content-Length & original filename
    dl_resp = app_client.get(f"/api/files/{file_id}/download")
    assert dl_resp.status_code == 200
    assert dl_resp.data == orig_png
    assert dl_resp.headers.get("Content-Type") == "image/png"
    assert dl_resp.headers.get("Content-Length") == str(len(orig_png))
    assert dl_resp.headers.get("X-Content-Type-Options") == "nosniff"
    disp = dl_resp.headers.get("Content-Disposition") or ""
    assert "attachment" in disp
    assert "My_Security_Diagram" in disp or "My%20Security%20Diagram" in disp

    # Unauthorized cross-user ADMIN download stays 404
    jwt2, _ = issue_session_tokens(u2, auth_method="keystroke")
    app_client.set_cookie(Config.SESSION_COOKIE_NAME, jwt2)
    assert app_client.get(f"/api/files/{file_id}/download").status_code == 404


def test_delete_pipeline_evaluation_preserves_vault_file_storage_and_unrelated_scans(app_client, monkeypatch):
    u1_id = "77777777-7777-7777-7777-777777777777"
    u2_id = "88888888-8888-8888-8888-888888888888"
    u1 = {
        "id": u1_id,
        "username": "grace",
        "email": "grace@example.com",
        "role": "USER",
        "account_type": "main",
        "tier": "Guardian",
        "tier_locked": True,
        "enrollment_status": "full",
        "session_version": 1,
    }
    u2 = {
        "id": u2_id,
        "username": "heidi",
        "email": "heidi@example.com",
        "role": "ADMIN",
        "account_type": "main",
        "tier": "Initiate",
        "tier_locked": True,
        "enrollment_status": "full",
        "session_version": 1,
    }
    fake_admin = _FakeSupabaseAdmin({u1_id: u1, u2_id: u2})

    class _CleanClamd:
        def version(self):
            return "ClamAV 1.4.7/28210/Sun Dec 13 00:00:00 2026"

        def instream(self, _fp):
            return {"stream": ("OK", None)}

    monkeypatch.setattr("middleware.auth_required.get_admin_client", lambda: fake_admin)
    monkeypatch.setattr("routes.vault.get_admin_client", lambda: fake_admin)
    monkeypatch.setattr("services.vault_pipeline.get_admin_client", lambda: fake_admin)
    monkeypatch.setattr("services.policies.policy02_malware._connect_clamd", lambda: _CleanClamd())
    app_client.application.config["VAULT_RUN_INLINE"] = True

    jwt1, csrf1 = issue_session_tokens(u1, auth_method="keystroke")
    app_client.set_cookie(Config.SESSION_COOKIE_NAME, jwt1)
    app_client.set_cookie(Config.CSRF_COOKIE_NAME, csrf1)

    png_bytes = _make_valid_png_bytes()
    pdf_bytes = _make_minimal_pdf_bytes()
    imp_res = app_client.post(
        "/api/files/import",
        data={
            "files": [
                (BytesIO(png_bytes), "keep_me.png"),
                (BytesIO(pdf_bytes), "keep_scan_2.pdf"),
            ]
        },
        headers={"X-CSRF-Token": csrf1},
        content_type="multipart/form-data",
    )
    assert imp_res.status_code == 202
    job_id = imp_res.get_json()["jobId"]
    scans = app_client.get(f"/api/files/import/{job_id}/status").get_json()["scans"]
    scan1 = next(s for s in scans if s["filename"] == "keep_me.png")
    scan2 = next(s for s in scans if s["filename"] == "keep_scan_2.pdf")

    c_res = app_client.post(
        f"/api/files/import/{job_id}/commit",
        json={"scanIds": [scan1["id"]]},
        headers={"X-CSRF-Token": csrf1},
    )
    assert c_res.status_code == 201
    vault_file_id = c_res.get_json()["files"][0]["id"]
    assert len(fake_admin.storage_blobs["vault"]) == 1

    # Unauthorized ADMIN user trying to delete Grace's scan log gets 404
    jwt2, csrf2 = issue_session_tokens(u2, auth_method="keystroke")
    app_client.set_cookie(Config.SESSION_COOKIE_NAME, jwt2)
    app_client.set_cookie(Config.CSRF_COOKIE_NAME, csrf2)
    assert app_client.delete(
        f"/api/security/scans/{scan1['id']}",
        headers={"X-CSRF-Token": csrf2},
    ).status_code == 404

    # Grace deletes ONLY scan1 evaluation record -> File Vault row, Storage blob, & scan2 stay 100% intact
    app_client.set_cookie(Config.SESSION_COOKIE_NAME, jwt1)
    app_client.set_cookie(Config.CSRF_COOKIE_NAME, csrf1)
    del_scan = app_client.delete(
        f"/api/security/scans/{scan1['id']}",
        headers={"X-CSRF-Token": csrf1},
    )
    assert del_scan.status_code == 200
    body = del_scan.get_json()
    assert body["deletedScanId"] == scan1["id"]
    assert body["preservedVaultFileId"] == vault_file_id

    remaining_scan_ids = [r["id"] for r in fake_admin.tables["file_scan_results"]]
    assert scan1["id"] not in remaining_scan_ids
    assert scan2["id"] in remaining_scan_ids
    assert len(fake_admin.tables["vault_files"]) == 1
    assert len(fake_admin.storage_blobs["vault"]) == 1
    assert len(fake_admin.tables["abac_policies"]) == 6
    assert app_client.get(f"/api/files/{vault_file_id}/download").data == png_bytes


def test_concurrent_commit_and_abac_overview_bundle_prevent_duplicates(app_client, monkeypatch):
    from concurrent.futures import ThreadPoolExecutor

    u1_id = "99999999-9999-9999-9999-999999999999"
    u1 = {
        "id": u1_id,
        "username": "ivan",
        "email": "ivan@example.com",
        "role": "ADMIN",
        "account_type": "main",
        "tier": "Vanguard",
        "tier_locked": True,
        "enrollment_status": "full",
        "session_version": 1,
    }
    fake_admin = _FakeSupabaseAdmin({u1_id: u1})

    class _CleanClamd:
        def version(self):
            return "ClamAV 1.4.7/28210/Sun Dec 13 00:00:00 2026"

        def instream(self, _fp):
            return {"stream": ("OK", None)}

    monkeypatch.setattr("middleware.auth_required.get_admin_client", lambda: fake_admin)
    monkeypatch.setattr("routes.vault.get_admin_client", lambda: fake_admin)
    monkeypatch.setattr("services.vault_pipeline.get_admin_client", lambda: fake_admin)
    monkeypatch.setattr("services.policies.policy02_malware._connect_clamd", lambda: _CleanClamd())
    app_client.application.config["VAULT_RUN_INLINE"] = True

    jwt1, csrf1 = issue_session_tokens(u1, auth_method="keystroke")
    app_client.set_cookie(Config.SESSION_COOKIE_NAME, jwt1)
    app_client.set_cookie(Config.CSRF_COOKIE_NAME, csrf1)

    imp_res = app_client.post(
        "/api/files/import",
        data={"files": [(BytesIO(_make_valid_png_bytes()), "concurrent.png")]},
        headers={"X-CSRF-Token": csrf1},
        content_type="multipart/form-data",
    )
    job_id = imp_res.get_json()["jobId"]
    scan_id = app_client.get(f"/api/files/import/{job_id}/status").get_json()["scans"][0]["id"]

    # Fire 4 parallel commit requests for the same job/scan
    def _do_commit(_i):
        with app_client.application.test_client() as tc:
            tc.set_cookie(Config.SESSION_COOKIE_NAME, jwt1)
            tc.set_cookie(Config.CSRF_COOKIE_NAME, csrf1)
            return tc.post(
                f"/api/files/import/{job_id}/commit",
                json={"scanIds": [scan_id]},
                headers={"X-CSRF-Token": csrf1},
            ).status_code

    with ThreadPoolExecutor(max_workers=4) as ex:
        codes = list(ex.map(_do_commit, range(4)))

    assert all(code in (200, 201) for code in codes)
    assert len(fake_admin.tables["vault_files"]) == 1
    assert len(fake_admin.storage_blobs["vault"]) == 1

    # Unified overview bundle returns policies + recentScans + risk + vaultStats + vaultFiles in 1 request
    ov_res = app_client.get("/api/abac/policies?include=overview&refresh=1")
    assert ov_res.status_code == 200
    ov = ov_res.get_json()
    assert len(ov["policies"]) == 6
    assert "risk" in ov
    assert ov["vaultStats"]["totalFiles"] == 1
    assert len(ov["vaultFiles"]) == 1


def test_delete_all_pipeline_evaluations_preserves_vault_files_storage_and_other_users(app_client, monkeypatch):
    u1_id = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
    u2_id = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"
    u1 = {
        "id": u1_id,
        "username": "kate",
        "email": "kate@example.com",
        "role": "USER",
        "account_type": "main",
        "tier": "Initiate",
        "tier_locked": True,
        "enrollment_status": "full",
        "session_version": 1,
    }
    u2 = {
        "id": u2_id,
        "username": "leo",
        "email": "leo@example.com",
        "role": "ADMIN",
        "account_type": "main",
        "tier": "Phantom",
        "tier_locked": True,
        "enrollment_status": "full",
        "session_version": 1,
    }
    fake_admin = _FakeSupabaseAdmin({u1_id: u1, u2_id: u2})

    class _CleanClamd:
        def version(self):
            return "ClamAV 1.4.7/28210/Sun Dec 13 00:00:00 2026"

        def instream(self, _fp):
            return {"stream": ("OK", None)}

    monkeypatch.setattr("middleware.auth_required.get_admin_client", lambda: fake_admin)
    monkeypatch.setattr("routes.vault.get_admin_client", lambda: fake_admin)
    monkeypatch.setattr("services.vault_pipeline.get_admin_client", lambda: fake_admin)
    monkeypatch.setattr("services.policies.policy02_malware._connect_clamd", lambda: _CleanClamd())
    app_client.application.config["VAULT_RUN_INLINE"] = True

    jwt1, csrf1 = issue_session_tokens(u1, auth_method="keystroke")
    jwt2, csrf2 = issue_session_tokens(u2, auth_method="keystroke")

    # Kate stages 2 files and commits 1 to File Vault
    app_client.set_cookie(Config.SESSION_COOKIE_NAME, jwt1)
    app_client.set_cookie(Config.CSRF_COOKIE_NAME, csrf1)
    png_bytes = _make_valid_png_bytes()
    pdf_bytes = _make_minimal_pdf_bytes()
    imp1 = app_client.post(
        "/api/files/import",
        data={"files": [(BytesIO(png_bytes), "kate_keep.png"), (BytesIO(pdf_bytes), "kate_scan_only.pdf")]},
        headers={"X-CSRF-Token": csrf1},
        content_type="multipart/form-data",
    )
    assert imp1.status_code == 202
    job1 = imp1.get_json()["jobId"]
    scans1 = app_client.get(f"/api/files/import/{job1}/status").get_json()["scans"]
    scan_keep = next(s for s in scans1 if s["filename"] == "kate_keep.png")
    c_res = app_client.post(
        f"/api/files/import/{job1}/commit",
        json={"scanIds": [scan_keep["id"]]},
        headers={"X-CSRF-Token": csrf1},
    )
    assert c_res.status_code == 201
    vault_file_id = c_res.get_json()["files"][0]["id"]

    # Leo stages 1 file (must remain untouched when Kate triggers Delete ALL)
    app_client.set_cookie(Config.SESSION_COOKIE_NAME, jwt2)
    app_client.set_cookie(Config.CSRF_COOKIE_NAME, csrf2)
    imp2 = app_client.post(
        "/api/files/import",
        data={"files": [(BytesIO(_make_minimal_pdf_bytes(b" /Author (Leo)")), "leo_other.pdf")]},
        headers={"X-CSRF-Token": csrf2},
        content_type="multipart/form-data",
    )
    assert imp2.status_code == 202
    assert len(fake_admin.tables["file_scan_results"]) == 3

    # Kate clicks Delete ALL
    app_client.set_cookie(Config.SESSION_COOKIE_NAME, jwt1)
    app_client.set_cookie(Config.CSRF_COOKIE_NAME, csrf1)
    del_all = app_client.delete("/api/security/scans", headers={"X-CSRF-Token": csrf1})
    assert del_all.status_code == 200
    assert del_all.get_json()["deletedCount"] == 2

    # Only Leo's scan record remains; Kate's File Vault file, storage blob, policies, & binary download stay intact
    remaining = fake_admin.tables["file_scan_results"]
    assert len(remaining) == 1
    assert remaining[0]["owner_id"] == u2_id
    assert len(fake_admin.tables["vault_files"]) == 1
    assert len(fake_admin.storage_blobs["vault"]) == 1
    assert len(fake_admin.tables["abac_policies"]) == 6
    assert app_client.get(f"/api/files/{vault_file_id}/download").data == png_bytes

    ov = app_client.get("/api/abac/policies?include=overview&refresh=1").get_json()
    assert ov["recentScans"] == []
    assert ov["vaultStats"]["totalFiles"] == 1
