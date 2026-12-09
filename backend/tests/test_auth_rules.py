"""Unit tests for Formula 1-6, 5-WPM bands, best2 enrollment, O(1) logout, 3-round reset, and delete cleanup."""
import random

from config import (
    Config,
    assign_tier_for_wpm,
    compute_enrolled_wpm,
    is_wpm_in_tier,
)
from routes import auth as auth_routes
from routes import dashboard as dash_routes
from services.crypto import decode_pg_bytea, decrypt_template, encode_pg_bytea, encrypt_template
from services.keystroke import build_median_template, compute_sample_hash, recompute_wpm_from_events


def _sample_for_wpm(
    phrase: str,
    target_wpm: float,
    seed: int = 11,
    pattern: list[float] | None = None,
    jitter: float = 0.05,
):
    rng = random.Random(seed)
    target_total_ms = (len(phrase) / 5.0) / (target_wpm / 60000.0)
    weights = pattern or [rng.choice([0.55, 0.72, 1.0, 1.45, 1.95]) for _ in range(len(phrase) - 1)]
    noisy = [w * (1.0 + rng.uniform(-jitter, jitter)) for w in weights]
    last_dwell = 65.0
    interval_budget = max(1400.0, target_total_ms - last_dwell)
    sum_w = sum(noisy)
    dts = [d * (interval_budget / sum(max(25.0, (x / sum_w) * interval_budget) for x in noisy))
           for d in (max(25.0, (x / sum_w) * interval_budget) for x in noisy)]

    events = [
        {"key": phrase[0], "code": "Code_0", "dwell": 70.0, "flight": 0.0, "t": 0.0}
    ]
    t_cursor = 0.0
    for i in range(1, len(phrase)):
        dt = dts[i - 1]
        t_cursor += dt
        prev_dwell = events[-1]["dwell"]
        flight = max(5.0, round(dt - prev_dwell, 2))
        dwell = last_dwell if i == len(phrase) - 1 else round(max(22.0, min(200.0, dt * 0.44)), 2)
        events.append({"key": phrase[i], "code": f"Code_{i}", "dwell": dwell, "flight": flight, "t": round(t_cursor, 2)})
    return events, weights


class _FakeQuery:
    def __init__(self, table_name, store):
        self.table_name = table_name
        self.store = store
        self._filters = {}
        self._mode = None

    def select(self, *_args):
        return self

    def eq(self, col, val):
        self._filters[col] = val
        return self

    def gte(self, *_args):
        return self

    def order(self, *_args, **_kwargs):
        return self

    def limit(self, *_args):
        return self

    def insert(self, row):
        self.store.setdefault(self.table_name, []).append(dict(row))
        return self

    def update(self, patch):
        for row in self.store.get(self.table_name, []):
            if all(row.get(k) == v for k, v in self._filters.items()):
                row.update(patch)
        return self

    def upsert(self, row, **_kwargs):
        rows = self.store.setdefault(self.table_name, [])
        uid = row.get("user_id")
        for existing in rows:
            if existing.get("user_id") == uid:
                existing.update(row)
                return self
        rows.append(dict(row))
        return self

    def delete(self):
        self._mode = "delete"
        return self

    def execute(self):
        rows = self.store.get(self.table_name, [])
        if self._mode == "delete":
            remaining = [r for r in rows if not all(r.get(k) == v for k, v in self._filters.items())]
            self.store[self.table_name] = remaining
            return type("Res", (), {"data": []})()
        if self._filters:
            rows = [r for r in rows if all(r.get(k) == v for k, v in self._filters.items())]
        return type("Res", (), {"data": rows})()


class _FakeAdmin:
    def __init__(self, store):
        self.store = store
        self.auth = self
        self.admin = self
        self.deleted_auth_ids = []

    def table(self, name):
        return _FakeQuery(name, self.store)

    def create_user(self, _payload):
        return type("Created", (), {"user": type("User", (), {"id": "user-new-999"})()})()

    def delete_user(self, uid):
        self.deleted_auth_ids.append(uid)


def test_enrolled_wpm_best2_and_5wpm_bands():
    assert compute_enrolled_wpm([65, 68, 75], "best2") == 71.5
    assert compute_enrolled_wpm([76, 78, 80], "best2") == 79.0
    assert compute_enrolled_wpm([85, 88, 92], "best2") == 90.0

    assert assign_tier_for_wpm(75.0) == "Initiate"
    assert assign_tier_for_wpm(79.9) == "Initiate"
    assert assign_tier_for_wpm(80.0) == "Sentinel"
    assert assign_tier_for_wpm(84.9) == "Sentinel"
    assert assign_tier_for_wpm(85.0) == "Guardian"
    assert assign_tier_for_wpm(89.9) == "Guardian"
    assert assign_tier_for_wpm(90.0) == "Vanguard"
    assert assign_tier_for_wpm(94.9) == "Vanguard"
    assert assign_tier_for_wpm(95.0) == "Phantom"
    assert assign_tier_for_wpm(130.0) == "Phantom"

    # Enrolled 78 -> Initiate 75-80 -> 76, 79, 81 pass, 74 & 83 fail
    assert is_wpm_in_tier(74.0, "Initiate") is False
    assert is_wpm_in_tier(76.0, "Initiate") is True
    assert is_wpm_in_tier(79.0, "Initiate") is True
    assert is_wpm_in_tier(81.0, "Initiate") is True
    assert is_wpm_in_tier(83.0, "Initiate") is False

    # Enrolled 89 -> Guardian 85-90 -> 86 passes, 91 passes, 93 fails
    assert is_wpm_in_tier(86.0, "Guardian") is True
    assert is_wpm_in_tier(91.0, "Guardian") is True
    assert is_wpm_in_tier(93.0, "Guardian") is False

    # Top band Phantom 95+ -> no upper ceiling
    assert is_wpm_in_tier(93.0, "Phantom") is True
    assert is_wpm_in_tier(145.0, "Phantom") is True


def test_challenge_single_use_anti_replay(app_client):
    res = app_client.get("/api/auth/challenge")
    assert res.status_code == 200
    nonce = res.get_json()["challengeNonce"]
    assert auth_routes.consume_challenge_nonce(nonce) is True
    assert auth_routes.consume_challenge_nonce(nonce) is False


def test_enrollment_rejects_under_75_best2_and_accepts_75_plus(app_client, monkeypatch):
    store = {"profiles": [], "keystroke_templates": [], "login_attempts": [], "password_resets": []}
    fake_admin = _FakeAdmin(store)
    monkeypatch.setattr(auth_routes, "get_admin_client", lambda: fake_admin)

    # (65, 68, 75) -> 71.5 -> rejected cleanly without creating account
    s_low1, rhythm = _sample_for_wpm(Config.ENROLLMENT_PHRASE, target_wpm=65.0, seed=1)
    s_low2, _ = _sample_for_wpm(Config.ENROLLMENT_PHRASE, target_wpm=68.0, seed=2, pattern=rhythm)
    s_low3, _ = _sample_for_wpm(Config.ENROLLMENT_PHRASE, target_wpm=75.0, seed=3, pattern=rhythm)

    n_low = app_client.get("/api/auth/challenge").get_json()["challengeNonce"]
    r_low = app_client.post(
        "/api/auth/register",
        json={
            "role": "USER",
            "username": "enroll_low",
            "email": "enroll_low@example.com",
            "password": "StrongPassword9",
            "samples": [
                {"phrase": Config.ENROLLMENT_PHRASE, "events": s_low1},
                {"phrase": Config.ENROLLMENT_PHRASE, "events": s_low2},
                {"phrase": Config.ENROLLMENT_PHRASE, "events": s_low3},
            ],
            "challengeNonce": n_low,
        },
    )
    assert r_low.status_code == 403
    assert r_low.get_json()["code"] == "BELOW_MFBAS"
    assert len(store["profiles"]) == 0

    # (85, 88, 92) -> 90.0 -> Vanguard (90-95) -> 201 CREATED
    s1, _ = _sample_for_wpm(Config.ENROLLMENT_PHRASE, target_wpm=85.0, seed=4, pattern=rhythm)
    s2, _ = _sample_for_wpm(Config.ENROLLMENT_PHRASE, target_wpm=88.0, seed=5, pattern=rhythm)
    s3, _ = _sample_for_wpm(Config.ENROLLMENT_PHRASE, target_wpm=92.0, seed=6, pattern=rhythm)

    n_ok = app_client.get("/api/auth/challenge").get_json()["challengeNonce"]
    r_ok = app_client.post(
        "/api/auth/register",
        json={
            "role": "USER",
            "username": "enroll_vanguard",
            "email": "enroll_vanguard@example.com",
            "password": "StrongPassword9",
            "samples": [
                {"phrase": Config.ENROLLMENT_PHRASE, "events": s1},
                {"phrase": Config.ENROLLMENT_PHRASE, "events": s2},
                {"phrase": Config.ENROLLMENT_PHRASE, "events": s3},
            ],
            "challengeNonce": n_ok,
        },
    )
    assert r_ok.status_code == 201
    assert r_ok.get_json()["tier"] == "Vanguard"
    assert 89.5 <= r_ok.get_json()["enrolledWpm"] <= 90.5


def test_login_band_lockout_ema_logout_reset_and_delete(app_client, monkeypatch):
    enrolled, rhythm = _sample_for_wpm(Config.ENROLLMENT_PHRASE, target_wpm=78.0, seed=10)
    enrolled_wpm = recompute_wpm_from_events(enrolled, len(Config.ENROLLMENT_PHRASE))
    tpl = build_median_template([enrolled], wpm=enrolled_wpm, recent_hashes=[compute_sample_hash(enrolled)])
    nonce_b, cipher_b = encrypt_template(tpl, Config.KEYSTROKE_ENC_KEY)

    store = {
        "profiles": [
            {
                "id": "user-123",
                "username": "alice",
                "email": "alice@example.com",
                "role": "USER",
                "tier": "Initiate",
                "tier_locked": True,
                "session_version": 1,
                "last_login_at": None,
                "created_at": "2026-01-01T00:00:00Z",
            }
        ],
        "keystroke_templates": [
            {
                "user_id": "user-123",
                "nonce": encode_pg_bytea(nonce_b),
                "ciphertext": encode_pg_bytea(cipher_b),
                "enrolled_wpm": enrolled_wpm,
            }
        ],
        "login_attempts": [],
        "password_resets": [
            {"id": "pr-1", "user_id": "user-123", "token_hash": "h", "expires_at": "2030-01-01T00:00:00Z"}
        ],
    }
    fake_admin = _FakeAdmin(store)
    monkeypatch.setattr(auth_routes, "get_admin_client", lambda: fake_admin)
    monkeypatch.setattr(dash_routes, "get_admin_client", lambda: fake_admin)
    monkeypatch.setattr("middleware.auth_required.get_admin_client", lambda: fake_admin)

    def next_nonce():
        return app_client.get("/api/auth/challenge").get_json()["challengeNonce"]

    # 1. Invalid password -> 401
    monkeypatch.setattr(auth_routes, "verify_user_password", lambda _e, _p: False)
    r1 = app_client.post(
        "/api/auth/login",
        json={
            "identifier": "alice",
            "password": "WrongPassword1",
            "phrase": Config.ENROLLMENT_PHRASE,
            "events": enrolled,
            "challengeNonce": next_nonce(),
        },
    )
    assert r1.status_code == 401
    assert r1.get_json()["remainingAttempts"] == 7

    monkeypatch.setattr(auth_routes, "verify_user_password", lambda _e, _p: True)
    monkeypatch.setattr(dash_routes, "verify_user_password", lambda _e, _p: True)

    # 2. Outside band (83 WPM against Initiate 75-80 -> max 82) -> 403 TIER_SPEED_MISMATCH
    fast_83, _ = _sample_for_wpm(Config.ENROLLMENT_PHRASE, target_wpm=83.0, seed=15, pattern=rhythm)
    r_band = app_client.post(
        "/api/auth/login",
        json={
            "identifier": "alice",
            "password": "ValidPassword1",
            "phrase": Config.ENROLLMENT_PHRASE,
            "events": fast_83,
            "challengeNonce": next_nonce(),
        },
    )
    assert r_band.status_code == 403
    assert r_band.get_json()["code"] == "TIER_SPEED_MISMATCH"
    assert "75 to 80" in r_band.get_json()["message"]

    # 3. Valid speed (81 within grace) & matching rhythm -> 200 PASS, EMA adapts, band stays Initiate
    store["login_attempts"].clear()
    good_81, _ = _sample_for_wpm(Config.ENROLLMENT_PHRASE, target_wpm=81.0, seed=18, pattern=rhythm, jitter=0.15)
    r_ok = app_client.post(
        "/api/auth/login",
        json={
            "identifier": "alice",
            "password": "ValidPassword1",
            "phrase": Config.ENROLLMENT_PHRASE,
            "events": good_81,
            "challengeNonce": next_nonce(),
        },
    )
    assert r_ok.status_code == 200
    body = r_ok.get_json()
    assert body["user"]["tier"] == "Initiate"
    csrf_tok = body["csrfToken"]

    stored_row = store["keystroke_templates"][0]
    assert stored_row["enrolled_wpm"] == enrolled_wpm
    dec = decrypt_template(
        decode_pg_bytea(stored_row["nonce"]),
        decode_pg_bytea(stored_row["ciphertext"]),
        Config.KEYSTROKE_ENC_KEY,
    )
    assert dec["norm_intervals"] != tpl["norm_intervals"]

    # 4. Dashboard 3-round reset recomputes enrolled_wpm & moves band to Vanguard
    rs1, _ = _sample_for_wpm(Config.ENROLLMENT_PHRASE, target_wpm=86.0, seed=21, pattern=rhythm)
    rs2, _ = _sample_for_wpm(Config.ENROLLMENT_PHRASE, target_wpm=90.0, seed=22, pattern=rhythm)
    rs3, _ = _sample_for_wpm(Config.ENROLLMENT_PHRASE, target_wpm=94.0, seed=23, pattern=rhythm)
    r_reset = app_client.post(
        "/api/dashboard/reset-keystroke",
        headers={"X-CSRF-Token": csrf_tok},
        json={
            "password": "ValidPassword1",
            "samples": [
                {"phrase": Config.ENROLLMENT_PHRASE, "events": rs1},
                {"phrase": Config.ENROLLMENT_PHRASE, "events": rs2},
                {"phrase": Config.ENROLLMENT_PHRASE, "events": rs3},
            ],
            "challengeNonce": next_nonce(),
        },
    )
    assert r_reset.status_code == 200
    assert r_reset.get_json()["tier"] == "Vanguard"

    # 5. Fast O(1) logout revokes token immediately without hitting Supabase
    r_out = app_client.post("/api/auth/logout")
    assert r_out.status_code == 200
    r_me_after_logout = app_client.get("/api/auth/me")
    assert r_me_after_logout.status_code == 401

    # Re-login to test full Delete Account cleanup order
    good_91, _ = _sample_for_wpm(Config.ENROLLMENT_PHRASE, target_wpm=91.0, seed=29, pattern=rhythm)
    r_login2 = app_client.post(
        "/api/auth/login",
        json={
            "identifier": "alice",
            "password": "ValidPassword1",
            "phrase": Config.ENROLLMENT_PHRASE,
            "events": good_91,
            "challengeNonce": next_nonce(),
        },
    )
    assert r_login2.status_code == 200
    csrf2 = r_login2.get_json()["csrfToken"]

    r_del = app_client.delete(
        "/api/dashboard/account",
        headers={"X-CSRF-Token": csrf2},
        json={"username": "alice", "password": "ValidPassword1"},
    )
    assert r_del.status_code == 200
    assert store["keystroke_templates"] == []
    assert store["login_attempts"] == []
    assert store["password_resets"] == []
    assert store["profiles"] == []
    assert fake_admin.deleted_auth_ids == ["user-123"]
