"""Unit tests for tier boundaries and Flask login decision order & lockout."""
import random

from config import Config, assign_tier_for_wpm
from routes import auth as auth_routes
from services.crypto import encode_pg_bytea, encrypt_template
from services.keystroke import build_template


def _sample(phrase: str, base_dwell=92.0, base_flight=120.0, seed=11):
    rng = random.Random(seed)
    return [
        {
            "key": ch,
            "dwell": round(base_dwell + rng.uniform(-12, 12), 2),
            "flight": 0.0 if i == 0 else round(base_flight + rng.uniform(-14, 14), 2),
        }
        for i, ch in enumerate(phrase)
    ]


class _FakeQuery:
    def __init__(self, table_name, store):
        self.table_name = table_name
        self.store = store
        self._filters = {}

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

    def execute(self):
        rows = self.store.get(self.table_name, [])
        if self._filters:
            rows = [r for r in rows if all(r.get(k) == v for k, v in self._filters.items())]
        return type("Res", (), {"data": rows})()


class _FakeAdmin:
    def __init__(self, store):
        self.store = store

    def table(self, name):
        return _FakeQuery(name, self.store)


def test_tier_boundaries_inclusive_lower_bound():
    assert assign_tier_for_wpm(65) == Config.BASIC_TIER_NAME
    assert assign_tier_for_wpm(74.9) == Config.BASIC_TIER_NAME
    assert assign_tier_for_wpm(75) == "Initiate"
    assert assign_tier_for_wpm(79) == "Initiate"
    assert assign_tier_for_wpm(80) == "Sentinel"
    assert assign_tier_for_wpm(89) == "Sentinel"
    assert assign_tier_for_wpm(90) == "Guardian"
    assert assign_tier_for_wpm(94) == "Guardian"
    assert assign_tier_for_wpm(95) == "Phantom"


def test_challenge_single_use_anti_replay(app_client):
    res = app_client.get("/api/auth/challenge")
    assert res.status_code == 200
    nonce = res.get_json()["challengeNonce"]
    assert auth_routes.consume_challenge_nonce(nonce) is True
    assert auth_routes.consume_challenge_nonce(nonce) is False


def test_login_decision_order_and_tier_lock(app_client, monkeypatch):
    enrolled = _sample(Config.ENROLLMENT_PHRASE, base_dwell=92, base_flight=120, seed=1)
    tpl = build_template(enrolled, wpm=82.0)
    nonce_b, cipher_b = encrypt_template(tpl, Config.KEYSTROKE_ENC_KEY)

    store = {
        "profiles": [
            {
                "id": "user-123",
                "username": "alice",
                "email": "alice@example.com",
                "role": "USER",
                "tier": "Sentinel",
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
                "enrolled_wpm": 82.0,
            }
        ],
        "login_attempts": [],
    }
    fake_admin = _FakeAdmin(store)
    monkeypatch.setattr(auth_routes, "get_admin_client", lambda: fake_admin)

    def next_nonce():
        return app_client.get("/api/auth/challenge").get_json()["challengeNonce"]

    # 1. Invalid password -> 401 INVALID_CREDENTIALS
    monkeypatch.setattr(auth_routes, "verify_user_password", lambda _e, _p: False)
    r1 = app_client.post(
        "/api/auth/login",
        json={
            "identifier": "alice",
            "password": "WrongPassword1",
            "phrase": Config.ENROLLMENT_PHRASE,
            "wpm": 85,
            "events": enrolled,
            "challengeNonce": next_nonce(),
        },
    )
    assert r1.status_code == 401
    assert r1.get_json()["code"] == "INVALID_CREDENTIALS"

    # Enable valid password for subsequent checks
    monkeypatch.setattr(auth_routes, "verify_user_password", lambda _e, _p: True)

    # 2. Phrase not exact -> 422 PHRASE_MISMATCH
    r2 = app_client.post(
        "/api/auth/login",
        json={
            "identifier": "alice",
            "password": "ValidPassword1",
            "phrase": "wrong phrase",
            "wpm": 85,
            "events": enrolled,
            "challengeNonce": next_nonce(),
        },
    )
    assert r2.status_code == 422
    assert r2.get_json()["code"] == "PHRASE_MISMATCH"

    # 3. Speed < 65 -> 403 TOO_SLOW
    r3 = app_client.post(
        "/api/auth/login",
        json={
            "identifier": "alice",
            "password": "ValidPassword1",
            "phrase": Config.ENROLLMENT_PHRASE,
            "wpm": 58,
            "events": enrolled,
            "challengeNonce": next_nonce(),
        },
    )
    assert r3.status_code == 403
    assert r3.get_json()["code"] == "TOO_SLOW"

    # 4. Speed 65..74 -> 403 BELOW_MFBAS
    r4 = app_client.post(
        "/api/auth/login",
        json={
            "identifier": "alice",
            "password": "ValidPassword1",
            "phrase": Config.ENROLLMENT_PHRASE,
            "wpm": 70,
            "events": enrolled,
            "challengeNonce": next_nonce(),
        },
    )
    assert r4.status_code == 403
    assert r4.get_json()["code"] == "BELOW_MFBAS"

    # 5. Pattern mismatch -> 403 PATTERN_MISMATCH
    impostor = _sample(Config.ENROLLMENT_PHRASE, base_dwell=210, base_flight=300, seed=55)
    r5 = app_client.post(
        "/api/auth/login",
        json={
            "identifier": "alice",
            "password": "ValidPassword1",
            "phrase": Config.ENROLLMENT_PHRASE,
            "wpm": 96,
            "events": impostor,
            "challengeNonce": next_nonce(),
        },
    )
    assert r5.status_code == 403
    assert r5.get_json()["code"] == "PATTERN_MISMATCH"

    # 6. Lockout check after 5 failures -> 429 ACCOUNT_LOCKED
    r_locked = app_client.post(
        "/api/auth/login",
        json={
            "identifier": "alice",
            "password": "ValidPassword1",
            "phrase": Config.ENROLLMENT_PHRASE,
            "wpm": 96,
            "events": enrolled,
            "challengeNonce": next_nonce(),
        },
    )
    assert r_locked.status_code == 429
    assert r_locked.get_json()["code"] == "ACCOUNT_LOCKED"

    # Clear attempts and verify successful login preserves locked tier ('Sentinel') even at 99 WPM
    store["login_attempts"].clear()
    good_attempt = _sample(Config.ENROLLMENT_PHRASE, base_dwell=95, base_flight=123, seed=7)
    r_ok = app_client.post(
        "/api/auth/login",
        json={
            "identifier": "alice",
            "password": "ValidPassword1",
            "phrase": Config.ENROLLMENT_PHRASE,
            "wpm": 99,
            "events": good_attempt,
            "challengeNonce": next_nonce(),
        },
    )
    assert r_ok.status_code == 200
    body = r_ok.get_json()
    assert body["user"]["tier"] == "Sentinel"
    assert body["matchScore"] >= 80.0
