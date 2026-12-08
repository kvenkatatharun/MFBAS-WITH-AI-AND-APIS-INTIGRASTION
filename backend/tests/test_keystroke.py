"""Unit tests for pure keystroke validation, WPM recomputation, and z-score matching."""
import random

from config import Config
from services.keystroke import (
    build_template,
    compute_wpm_from_events,
    match_template,
    recompute_wpm_from_events,
    validate_raw_events,
)


def _make_sample(phrase: str, target_wpm: float = 84.0, seed: int = 7):
    rng = random.Random(seed)
    target_total_ms = (len(phrase) / 5.0) / (target_wpm / 60000.0)
    per_char_ms = target_total_ms / len(phrase)
    events = []
    t_cursor = 0.0
    for i, ch in enumerate(phrase):
        dwell = round(max(25.0, min(180.0, per_char_ms * 0.44 + rng.uniform(-10, 10))), 2)
        flight = 0.0 if i == 0 else round(max(15.0, per_char_ms * 0.56 + rng.uniform(-12, 12)), 2)
        if i > 0:
            t_cursor += events[-1]["dwell"] + flight
        events.append({"key": ch, "code": f"Key_{i}", "dwell": dwell, "flight": flight, "t": round(t_cursor, 2)})
    return events


def test_validate_raw_events_accepts_realistic_sample():
    events = _make_sample(Config.ENROLLMENT_PHRASE, target_wpm=84.0)
    ok, msg = validate_raw_events(events, Config.ENROLLMENT_PHRASE)
    assert ok is True
    assert msg == ""


def test_validate_raw_events_rejects_impossible_sub_1500ms_duration():
    rng = random.Random(10)
    t_cursor = 0.0
    events = []
    for i, ch in enumerate(Config.ENROLLMENT_PHRASE):
        dwell = round(12.0 + rng.uniform(0, 6), 2)
        flight = 0.0 if i == 0 else round(6.0 + rng.uniform(0, 6), 2)
        if i > 0:
            t_cursor += events[-1]["dwell"] + flight
        events.append({"key": ch, "code": f"K{i}", "dwell": dwell, "flight": flight, "t": round(t_cursor, 2)})

    ok, msg = validate_raw_events(events, Config.ENROLLMENT_PHRASE)
    assert ok is False
    assert "1.5" in msg


def test_validate_raw_events_rejects_uniform_bot_timing():
    events = [
        {"key": ch, "dwell": 90.0, "flight": 0.0 if i == 0 else 100.0}
        for i, ch in enumerate(Config.ENROLLMENT_PHRASE)
    ]
    ok, _ = validate_raw_events(events, Config.ENROLLMENT_PHRASE)
    assert ok is False


def test_validate_raw_events_rejects_wrong_length():
    events = _make_sample(Config.ENROLLMENT_PHRASE[:-3])
    ok, _ = validate_raw_events(events, Config.ENROLLMENT_PHRASE)
    assert ok is False


def test_recompute_wpm_matches_target():
    events = _make_sample(Config.ENROLLMENT_PHRASE, target_wpm=88.0, seed=3)
    wpm = recompute_wpm_from_events(events, len(Config.ENROLLMENT_PHRASE))
    assert 82.0 <= wpm <= 95.0


def test_template_match_passes_normal_human_variance():
    enrolled = _make_sample(Config.ENROLLMENT_PHRASE, target_wpm=85.0, seed=1)
    tpl = build_template(enrolled, wpm=85.0)
    attempt = _make_sample(Config.ENROLLMENT_PHRASE, target_wpm=86.0, seed=9)
    score = match_template(tpl, attempt)
    assert score >= 80.0


def test_template_match_rejects_impostor_cadence():
    enrolled = _make_sample(Config.ENROLLMENT_PHRASE, target_wpm=92.0, seed=2)
    tpl = build_template(enrolled, wpm=92.0)
    impostor = _make_sample(Config.ENROLLMENT_PHRASE, target_wpm=45.0, seed=42)
    score = match_template(tpl, impostor)
    assert score < 80.0


def test_compute_wpm_formula():
    assert compute_wpm_from_events(45, 6000) == 90.0
