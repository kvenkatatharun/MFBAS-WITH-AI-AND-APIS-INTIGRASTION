"""Unit tests for pure keystroke validation, template generation, and z-score matching."""
import random

from config import Config
from services.keystroke import build_template, compute_wpm_from_events, match_template, validate_raw_events


def _make_sample(phrase: str, base_dwell=95.0, base_flight=125.0, seed=7):
    rng = random.Random(seed)
    events = []
    for i, ch in enumerate(phrase):
        dwell = round(base_dwell + rng.uniform(-14, 14), 2)
        flight = 0.0 if i == 0 else round(base_flight + rng.uniform(-18, 18), 2)
        events.append({"key": ch, "dwell": dwell, "flight": flight})
    return events


def test_validate_raw_events_accepts_realistic_sample():
    events = _make_sample(Config.ENROLLMENT_PHRASE)
    ok, msg = validate_raw_events(events, Config.ENROLLMENT_PHRASE)
    assert ok is True
    assert msg == ""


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


def test_template_match_passes_normal_human_variance():
    enrolled = _make_sample(Config.ENROLLMENT_PHRASE, base_dwell=96, base_flight=128, seed=1)
    tpl = build_template(enrolled, wpm=86.0)

    # Second attempt by the same user with natural +/- 15ms jitter
    attempt = _make_sample(Config.ENROLLMENT_PHRASE, base_dwell=101, base_flight=132, seed=9)
    score = match_template(tpl, attempt)
    assert score >= 80.0


def test_template_match_rejects_impostor_cadence():
    enrolled = _make_sample(Config.ENROLLMENT_PHRASE, base_dwell=85, base_flight=110, seed=2)
    tpl = build_template(enrolled, wpm=92.0)

    impostor = _make_sample(Config.ENROLLMENT_PHRASE, base_dwell=195, base_flight=290, seed=42)
    score = match_template(tpl, impostor)
    assert score < 80.0


def test_compute_wpm_formula():
    # 45 chars = 9 words; over 0.1 min (6000ms) -> 90 WPM
    assert compute_wpm_from_events(45, 6000) == 90.0
