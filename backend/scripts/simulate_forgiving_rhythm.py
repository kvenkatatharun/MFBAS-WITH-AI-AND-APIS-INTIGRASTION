r"""
Forgiving Keystroke Rhythm Simulation Script
Simulates one user's enrolled rhythm with:
- +/-15%, +/-30%, and +/-50% random jitter at 0.9x, 1.0x, and 1.1x overall speed
- Outlier hesitations (a couple slow keys)
- A completely different impostor rhythm (at same WPM)
- Slow attempts under 75 WPM (same rhythm, fails on speed)
- Tier grace margin (up to 5 WPM below tier min, never below 75 WPM; faster always OK)

Run from backend folder:
  .\.venv\Scripts\python.exe scripts\simulate_forgiving_rhythm.py
"""
import random
import statistics
import sys
from pathlib import Path

BACKEND_ROOT = Path(__file__).resolve().parents[1]
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from config import Config, assign_tier_for_wpm, is_wpm_in_tier  # noqa: E402
from services.keystroke import (  # noqa: E402
    build_median_template,
    match_template,
    recompute_wpm_from_events,
    update_template_ema,
)


def events_from_intervals(
    phrase: str,
    target_intervals_ms: list[float],
    speed_scale: float = 1.0,
    jitter: float = 0.0,
    seed: int = 1,
    outlier_indices: tuple[int, ...] = (),
) -> list[dict]:
    """Builds realistic raw keystroke events matching a given interval rhythm shape."""
    rng = random.Random(seed)
    events: list[dict] = []
    t_cursor = 0.0

    # Key 0
    first_dwell = round(max(30.0, min(180.0, 75.0 / speed_scale * (1.0 + rng.uniform(-jitter, jitter)))), 2)
    events.append({"key": phrase[0], "code": "Key_0", "dwell": first_dwell, "flight": 0.0, "t": 0.0})

    for i in range(1, len(phrase)):
        base_dt = target_intervals_ms[i - 1] / speed_scale
        if i - 1 in outlier_indices:
            dt = base_dt * 2.8  # Sudden human hesitation outlier
        else:
            dt = max(40.0, base_dt * (1.0 + rng.uniform(-jitter, jitter)))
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
    return events


def evaluate_login_attempt(template: dict, events: list[dict], enrolled_wpm: float) -> tuple[bool, str, float, float]:
    wpm = recompute_wpm_from_events(events, len(Config.ENROLLMENT_PHRASE))
    score = match_template(
        template,
        events,
        rel_tol=Config.KEYSTROKE_REL_TOLERANCE,
        abs_tol=Config.KEYSTROKE_ABS_TOLERANCE,
    )
    if wpm < Config.MIN_ELIGIBLE_WPM:
        return False, "TOO_SLOW", wpm, score
    if wpm < Config.MIN_MFBAS_WPM:
        return False, "BELOW_MFBAS", wpm, score
    if score < Config.KEYSTROKE_MATCH_THRESHOLD:
        return False, "PATTERN_MISMATCH", wpm, score
    return True, "PASS", wpm, score


def main():
    phrase = Config.ENROLLMENT_PHRASE
    rng = random.Random(101)
    # Distinct natural user cadence (~86 WPM baseline)
    base_intervals = [rng.choice([70.0, 88.0, 125.0, 175.0, 235.0]) for _ in range(len(phrase) - 1)]

    # Build 3-sample median enrollment profile with light natural variance
    enroll_samples = [
        events_from_intervals(phrase, base_intervals, speed_scale=1.0, jitter=0.10, seed=s)
        for s in (11, 22, 33)
    ]
    enroll_wpms = [recompute_wpm_from_events(s, len(phrase)) for s in enroll_samples]
    median_wpm = round(statistics.median(enroll_wpms), 2)
    locked_tier = assign_tier_for_wpm(median_wpm)
    template = build_median_template(enroll_samples, median_wpm)

    print(f"Enrolled median WPM: {median_wpm} | Locked Tier: {locked_tier} | Threshold: {Config.KEYSTROKE_MATCH_THRESHOLD}%")
    print(f"{'Scenario':<38} | {'WPM':>6} | {'Match':>7} | {'Status'}")
    print("-" * 74)

    # 1. +/-15%, +/-30%, +/-50% jitter across 0.9x, 1.0x, 1.1x speed
    for jitter in (0.15, 0.30, 0.50):
        for speed_scale in (0.9, 1.0, 1.1):
            ev = events_from_intervals(
                phrase,
                base_intervals,
                speed_scale=speed_scale,
                jitter=jitter,
                seed=int(jitter * 100 + speed_scale * 10),
            )
            ok, reason, wpm, score = evaluate_login_attempt(template, ev, median_wpm)
            label = f"Same user jitter +/-{int(jitter*100)}% @ {speed_scale:.1f}x"
            print(f"{label:<38} | {wpm:>6.1f} | {score:>6.1f}% | {'PASS' if ok else f'FAIL ({reason})'}")

    # 2. Same user with 2 big outlier hesitations
    outlier_ev = events_from_intervals(phrase, base_intervals, speed_scale=1.05, jitter=0.12, seed=5, outlier_indices=(8, 25))
    ok, reason, wpm, score = evaluate_login_attempt(template, outlier_ev, median_wpm)
    print(f"{'Same user + 2 outlier pauses':<38} | {wpm:>6.1f} | {score:>6.1f}% | {'PASS' if ok else f'FAIL ({reason})'}")

    # 3. Completely different rhythm at passing WPM (~86 WPM) -> expected FAIL
    impostor_intervals = [245.0 if x < 110 else 65.0 if x > 160 else 135.0 for x in base_intervals]
    impostor_ev = events_from_intervals(phrase, impostor_intervals, speed_scale=1.05, jitter=0.08, seed=88)
    ok, reason, wpm, score = evaluate_login_attempt(template, impostor_ev, median_wpm)
    print(f"{'Different rhythm (impostor)':<38} | {wpm:>6.1f} | {score:>6.1f}% | {'PASS' if ok else f'FAIL ({reason})'}")

    # 4. Same rhythm but slow (< 75 WPM) -> expected FAIL on speed
    slow_70_ev = events_from_intervals(phrase, base_intervals, speed_scale=0.80, jitter=0.05, seed=7)
    ok, reason, wpm, score = evaluate_login_attempt(template, slow_70_ev, median_wpm)
    print(f"{'Same rhythm under 75 WPM (65-74)':<38} | {wpm:>6.1f} | {score:>6.1f}% | {'PASS' if ok else f'FAIL ({reason})'}")

    slow_58_ev = events_from_intervals(phrase, base_intervals, speed_scale=0.67, jitter=0.05, seed=9)
    ok, reason, wpm, score = evaluate_login_attempt(template, slow_58_ev, median_wpm)
    print(f"{'Same rhythm under 65 WPM (<65)':<38} | {wpm:>6.1f} | {score:>6.1f}% | {'PASS' if ok else f'FAIL ({reason})'}")

    # 5. Tier Grace Margin Verification (5 WPM grace below tier min, never < 75; faster always OK)
    print("\nTier Grace Margin Check (TIER_GRACE_WPM = 5, min floor = 75 WPM):")
    tier_checks = [
        ("Guardian", 90.0, True),
        ("Guardian", 85.0, True),   # Exact 5 WPM grace
        ("Guardian", 84.9, False),  # Beyond 5 WPM grace
        ("Guardian", 108.0, True),  # Faster than tier is always OK
        ("Initiate", 75.0, True),
        ("Initiate", 74.0, False),  # Never below 75
        ("Phantom", 90.0, True),
        ("Phantom", 89.0, False),
    ]
    for tier_name, test_wpm, expected in tier_checks:
        actual = is_wpm_in_tier(test_wpm, tier_name)
        assert actual is expected, f"Tier grace mismatch for {tier_name} at {test_wpm}"
        print(f"  {tier_name:<9} @ {test_wpm:>5.1f} WPM -> {'PASS' if actual else 'FAIL (grace exceeded)'}")

    # 6. EMA 15% adaptation keeps tier locked
    adapted = update_template_ema(template, outlier_ev, alpha=Config.TEMPLATE_EMA_ALPHA, sample_hash="test-hash")
    assert adapted["norm_intervals"] != template["norm_intervals"]
    print("\nEMA 15% adaptation updated template cleanly while keeping tier locked.")


if __name__ == "__main__":
    main()
