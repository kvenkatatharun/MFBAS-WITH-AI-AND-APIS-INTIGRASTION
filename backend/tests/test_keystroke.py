"""Unit tests for Formula 1-6: scale-invariant matching, middle-80% trimmed scale, 50% threshold, and EMA."""
import random

from config import Config
from services.keystroke import (
    build_median_template,
    build_template,
    compute_sample_hash,
    compute_wpm_from_events,
    match_template,
    recompute_wpm_from_events,
    update_template_ema,
    validate_raw_events,
)


def _make_rhythm_sample(
    phrase: str,
    intervals_ms: list[float] | None = None,
    speed_scale: float = 1.0,
    jitter: float = 0.08,
    seed: int = 7,
    outliers: tuple[int, ...] = (),
):
    rng = random.Random(seed)
    base = intervals_ms or [rng.choice([70.0, 95.0, 130.0, 175.0, 225.0]) for _ in range(len(phrase) - 1)]

    events = [
        {
            "key": phrase[0],
            "code": "Key_0",
            "dwell": round(max(25.0, 72.0 / speed_scale), 2),
            "flight": 0.0,
            "t": 0.0,
        }
    ]
    t_cursor = 0.0
    for i in range(1, len(phrase)):
        dt = base[i - 1] / speed_scale
        if i - 1 in outliers:
            dt *= 2.8
        else:
            dt = max(35.0, dt * (1.0 + rng.uniform(-jitter, jitter)))
        t_cursor += dt
        prev_dwell = events[-1]["dwell"]
        flight = max(5.0, round(dt - prev_dwell, 2))
        dwell = round(max(25.0, min(220.0, dt * 0.44)), 2)
        events.append(
            {
                "key": phrase[i],
                "code": f"Key_{i}",
                "dwell": dwell,
                "flight": flight,
                "t": round(t_cursor, 2),
            }
        )
    return events, base


def test_validate_raw_events_accepts_realistic_sample():
    events, _ = _make_rhythm_sample(Config.ENROLLMENT_PHRASE, speed_scale=1.0)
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
    events, _ = _make_rhythm_sample(Config.ENROLLMENT_PHRASE[:-3])
    ok, _ = validate_raw_events(events, Config.ENROLLMENT_PHRASE)
    assert ok is False


def test_scale_invariant_match_passes_with_jitter_and_outliers():
    s1, rhythm = _make_rhythm_sample(Config.ENROLLMENT_PHRASE, speed_scale=1.0, jitter=0.10, seed=1)
    s2, _ = _make_rhythm_sample(Config.ENROLLMENT_PHRASE, rhythm, speed_scale=1.02, jitter=0.12, seed=2)
    s3, _ = _make_rhythm_sample(Config.ENROLLMENT_PHRASE, rhythm, speed_scale=0.98, jitter=0.10, seed=3)
    tpl = build_median_template([s1, s2, s3], wpm=86.0)

    attempt, _ = _make_rhythm_sample(
        Config.ENROLLMENT_PHRASE,
        rhythm,
        speed_scale=1.15,
        jitter=0.30,
        seed=9,
        outliers=(5, 22),
    )
    score = match_template(tpl, attempt, Config.KEYSTROKE_REL_TOLERANCE, Config.KEYSTROKE_ABS_TOLERANCE)
    assert score >= Config.KEYSTROKE_MATCH_THRESHOLD


def test_completely_different_rhythm_fails():
    enrolled, rhythm = _make_rhythm_sample(Config.ENROLLMENT_PHRASE, seed=14)
    tpl = build_template(enrolled, wpm=86.0)

    inverted = [245.0 if x < 110 else 65.0 if x > 160 else 135.0 for x in rhythm]
    impostor, _ = _make_rhythm_sample(Config.ENROLLMENT_PHRASE, inverted, speed_scale=1.0, jitter=0.05, seed=42)
    score = match_template(tpl, impostor, Config.KEYSTROKE_REL_TOLERANCE, Config.KEYSTROKE_ABS_TOLERANCE)
    assert score < Config.KEYSTROKE_MATCH_THRESHOLD


def test_ema_adaptation_updates_template_without_changing_enrolled_wpm():
    s1, rhythm = _make_rhythm_sample(Config.ENROLLMENT_PHRASE, seed=20)
    tpl = build_template(s1, wpm=84.0)
    attempt, _ = _make_rhythm_sample(Config.ENROLLMENT_PHRASE, rhythm, jitter=0.20, seed=21)
    h = compute_sample_hash(attempt)
    updated = update_template_ema(tpl, attempt, alpha=0.15, sample_hash=h)

    assert updated["enrolled_wpm"] == 84.0
    assert h in updated["recent_hashes"]
    assert updated["norm_intervals"] != tpl["norm_intervals"]


def test_recompute_wpm_with_backspace_pause():
    events, _ = _make_rhythm_sample(Config.ENROLLMENT_PHRASE, speed_scale=1.0, seed=4)
    for ev in events[10:]:
        ev["t"] = round(ev["t"] + 450.0, 2)
    wpm = recompute_wpm_from_events(events, len(Config.ENROLLMENT_PHRASE))
    assert 55.0 <= wpm <= 105.0


def test_compute_wpm_formula():
    assert compute_wpm_from_events(45, 6000) == 90.0
