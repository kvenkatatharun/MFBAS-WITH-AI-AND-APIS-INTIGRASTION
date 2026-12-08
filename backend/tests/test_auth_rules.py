"""Unit tests for tier boundaries, server WPM recomputation, STRICT_TIER_MATCH, and lockout."""
import random

from config import Config, assign_tier_for_wpm, is_wpm_in_tier
from routes import auth as auth_routes
from services.crypto import encode_pg_bytea, encrypt_template
from services.keystroke import build_template, recompute_wpm_from_events


def _sample_for_wpm(phrase: str, target_wpm: float, seed: int = 11):
    rng = random.Random(seed)
    target_total_ms = (len(phrase) / 5.0) / (target_wpm / 60000.0)
    per_char_ms = target_total_ms / len(phrase)
    events = []
    t_cursor = 0.0
    for i, ch in enumerate(phrase):
        dwell = round(max(22.0, min(200.0, per_char_ms * 0.44 + rng.uniform(-9, 9))), 2)
        flight = 0.0 if i == 0 else round(max(12.0, per_char_ms * 0.56 + rng.uniform(-11, 11)), 2)
        if i > 0:
            t_cursor += events[-1]["dwell"] + flight
        events.append({"key": ch, "code": f"Code_{i}", "dwell": dwell, "flight": flight, "t": round(t_cursor, 2)})
    return events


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
    assert is_wpm_in_tier(84.0, "Sentinel") is True
    assert is_wpm_in_tier(96.0, "Sentinel") is False


def test_challenge_single_use_anti_replay(app_client):
    res = app_client.get("/api/auth/challenge")
    assert res.status_code == 200
    nonce = res.get_json()["challengeNonce"]
    assert auth_routes.consume_challenge_nonce(nonce) is True
    assert auth_routes.consume_challenge_nonce(nonce) is False


def test_login_decision_order_strict_tier_and_lockout(app_client, monkeypatch):
    enrolled = _sample_for_wpm(Config.ENROLLMENT_PHRASE, target_wpm=84.0, seed=1)
    enrolled_wpm = recompute_wpm_from_events(enrolled, len(Config.ENROLLMENT_PHRASE))
    tpl = build_template(enrolled, wpm=enrolled_wpm)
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
                "enrolled_wpm": enrolled_wpm,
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
            "wpm": 99,
            "events": enrolled,
            "challengeNonce": next_nonce(),
        },
    )
    assert r1.status_code == 401
    assert r1.get_json()["code"] == "INVALID_CREDENTIALS"

    monkeypatch.setattr(auth_routes, "verify_user_password", lambda _e, _p: True)

    # 2. Phrase not exact -> 422 PHRASE_MISMATCH
    r2 = app_client.post(
        "/api/auth/login",
        json={
            "identifier": "alice",
            "password": "ValidPassword1",
            "phrase": "wrong phrase",
            "events": enrolled,
            "challengeNonce": next_nonce(),
        },
    )
    assert r2.status_code == 422
    assert r2.get_json()["code"] == "PHRASE_MISMATCH"

    # 3. Server-recomputed speed < 65 (spoofed client wpm=95 is ignored!) -> 403 TOO_SLOW
    slow_events = _sample_for_wpm(Config.ENROLLMENT_PHRASE, target_wpm=55.0, seed=5)
    r3 = app_client.post(
        "/api/auth/login",
        json={
            "identifier": "alice",
            "password": "ValidPassword1",
            "phrase": Config.ENROLLMENT_PHRASE,
            "wpm": 95,
            "events": slow_events,
            "challengeNonce": next_nonce(),
        },
    )
    assert r3.status_code == 403
    assert r3.get_json()["code"] == "TOO_SLOW"

    # 4. Speed 65..74 -> 403 BELOW_MFBAS
    mid_events = _sample_for_wpm(Config.ENROLLMENT_PHRASE, target_wpm=70.0, seed=6)
    r4 = app_client.post(
        "/api/auth/login",
        json={
            "identifier": "alice",
            "password": "ValidPassword1",
            "phrase": Config.ENROLLMENT_PHRASE,
            "events": mid_events,
            "challengeNonce": next_nonce(),
        },
    )
    assert r4.status_code == 403
    assert r4.get_json()["code"] == "BELOW_MFBAS"

    # 5. Pattern mismatch (98 WPM impostor rhythm vs 84 WPM template) -> 403 PATTERN_MISMATCH
    impostor = _sample_for_wpm(Config.ENROLLMENT_PHRASE, target_wpm=130.0, seed=55)
    r5 = app_client.post(
        "/api/auth/login",
        json={
            "identifier": "alice",
            "password": "ValidPassword1",
            "phrase": Config.ENROLLMENT_PHRASE,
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
            "events": enrolled,
            "challengeNonce": next_nonce(),
        },
    )
    assert r_locked.status_code == 429
    assert r_locked.get_json()["code"] == "ACCOUNT_LOCKED"

    # Clear attempts; test STRICT_TIER_MATCH=True rejects 97 WPM for Sentinel user
    store["login_attempts"].clear()
    fast_97 = _sample_for_wpm(Config.ENROLLMENT_PHRASE, target_wpm=97.0, seed=9)
    monkeypatch.setattr(Config, "STRICT_TIER_MATCH", True)
    r_strict = app_client.post(
        "/api/auth/login",
        json={
            "identifier": "alice",
            "password": "ValidPassword1",
            "phrase": Config.ENROLLMENT_PHRASE,
            "events": fast_97,
            "challengeNonce": next_nonce(),
        },
    )
    assert r_strict.status_code == 403
    assert r_strict.get_json()["code"] == "TIER_SPEED_MISMATCH"

    # With STRICT_TIER_MATCH=False and matching Sentinel cadence -> 200 & tier stays locked
    monkeypatch.setattr(Config, "STRICT_TIER_MATCH", False)
    good_attempt = _sample_for_wpm(Config.ENROLLMENT_PHRASE, target_wpm=84.5, seed=7)
    r_ok = app_client.post(
        "/api/auth/login",
        json={
            "identifier": "alice",
            "password": "ValidPassword1",
            "phrase": Config.ENROLLMENT_PHRASE,
            "events": good_attempt,
            "challengeNonce": next_nonce(),
        },
    )
    assert r_ok.status_code == 200
    body = r_ok.get_json()
    assert body["user"]["tier"] == "Sentinel"
    assert body["matchScore"] >= 80.0
