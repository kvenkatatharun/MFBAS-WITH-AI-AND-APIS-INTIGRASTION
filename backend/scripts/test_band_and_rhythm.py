r"""
Section E Verification Script: Enrollment Best-2, Band Bounds, Grace Window & Light Rhythm
1. Enrollment rounds: (65,68,75)->71.5, (76,78,80)->79, (85,88,92)->90, (95,97,99)->98
2. Login against enrolled 78 (band 75-80): 74 (fail), 76 (pass), 79 (pass), 81 (pass), 83 (fail)
3. Login against enrolled 88 (band 85-90, Formula 4 window 83..92): 82 (fail), 84 (pass), 86 (pass), 89 (pass), 91 (pass), 93 (fail)
4. Rhythm check: +/-15% and +/-30% jitter pass (>= 50%); completely different rhythm fails (< 50%)

Run from backend folder:
  .\.venv\Scripts\python.exe scripts\test_band_and_rhythm.py
"""
import random
import sys
from pathlib import Path

BACKEND_ROOT = Path(__file__).resolve().parents[1]
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from config import (  # noqa: E402
    Config,
    assign_tier_for_wpm,
    compute_enrolled_wpm,
    get_allowed_login_range,
    is_wpm_in_tier,
)
from services.keystroke import (  # noqa: E402
    build_median_template,
    match_template,
    recompute_wpm_from_events,
)


def events_for_target_wpm(
    phrase: str,
    target_wpm: float,
    weights: list[float],
    jitter: float = 0.0,
    seed: int = 1,
) -> list[dict]:
    """Generates calibrated keystroke events matching exact target_wpm and normalized interval shape."""
    rng = random.Random(seed)
    total_ms = (len(phrase) / 5.0) / (target_wpm / 60000.0)
    raw_weights = [w * (1.0 + rng.uniform(-jitter, jitter)) for w in weights]
    last_dwell = 65.0
    available_interval_ms = max(1400.0, total_ms - last_dwell)
    sum_w = sum(raw_weights)
    dts = [max(25.0, (w / sum_w) * available_interval_ms) for w in raw_weights]

    # Rescale exactly so t[last] - t[0] + dwell[last] == target total_ms
    scale_fix = available_interval_ms / sum(dts)
    dts = [d * scale_fix for d in dts]

    events = [{"key": phrase[0], "code": "K0", "dwell": 70.0, "flight": 0.0, "t": 0.0}]
    t_cursor = 0.0
    for i in range(1, len(phrase)):
        dt = dts[i - 1]
        t_cursor += dt
        prev_dwell = events[-1]["dwell"]
        flight = max(4.0, round(dt - prev_dwell, 2))
        dwell = last_dwell if i == len(phrase) - 1 else round(max(24.0, min(180.0, dt * 0.43)), 2)
        events.append(
            {
                "key": phrase[i],
                "code": f"K{i}",
                "dwell": dwell,
                "flight": flight,
                "t": round(t_cursor, 2),
            }
        )
    return events


def main():
    phrase = Config.ENROLLMENT_PHRASE
    rng = random.Random(77)
    base_weights = [rng.choice([0.55, 0.72, 1.0, 1.45, 1.95]) for _ in range(len(phrase) - 1)]

    # 1. Enrollment Best-2 Scenarios
    print("=== 1. ENROLLMENT (3 ROUNDS, ENROLL_METHOD='best2') ===")
    enroll_cases = [
        (65.0, 68.0, 75.0),
        (76.0, 78.0, 80.0),
        (85.0, 88.0, 92.0),
        (95.0, 97.0, 99.0),
    ]
    for r1, r2, r3 in enroll_cases:
        e1 = events_for_target_wpm(phrase, r1, base_weights, jitter=0.05, seed=1)
        e2 = events_for_target_wpm(phrase, r2, base_weights, jitter=0.05, seed=2)
        e3 = events_for_target_wpm(phrase, r3, base_weights, jitter=0.05, seed=3)
        wpms = [recompute_wpm_from_events(e, len(phrase)) for e in (e1, e2, e3)]
        enrolled_wpm = compute_enrolled_wpm(wpms, Config.ENROLL_METHOD)
        band = assign_tier_for_wpm(enrolled_wpm)
        reg_status = "201 ACCEPTED" if enrolled_wpm >= Config.MIN_MFBAS_WPM else "403 BELOW_MFBAS (<75)"
        print(f"  Rounds ({r1:.0f}, {r2:.0f}, {r3:.0f}) -> enrolled_wpm={enrolled_wpm:.1f} | band={band:<23} | {reg_status}")

    # 2. Login against enrolled 78 (Initiate 75-80, grace window 75..82)
    print("\n=== 2. LOGIN VS ENROLLED 78 (Band: Initiate 75-80, Allowed: 75..82) ===")
    band_78 = assign_tier_for_wpm(78.0)
    low78, high78 = get_allowed_login_range(band_78)
    for wpm in (74.0, 76.0, 79.0, 81.0, 83.0):
        ok = wpm >= Config.MIN_MFBAS_WPM and is_wpm_in_tier(wpm, band_78)
        reason = "PASS" if ok else ("BELOW_MFBAS (<75)" if wpm < 75 else "FAIL (OUTSIDE BAND GRACE)")
        print(f"  login_wpm={wpm:>4.1f} (window {int(low78)}..{int(high78)}) -> {reason}")

    # 3. Login against enrolled 88 (Guardian 85-90, Formula 4 window 83..92)
    print("\n=== 3. LOGIN VS ENROLLED 88 (Band: Guardian 85-90, Formula 4 Allowed: 83..92) ===")
    band_88 = assign_tier_for_wpm(88.0)
    low88, high88 = get_allowed_login_range(band_88)
    for wpm in (82.0, 84.0, 86.0, 89.0, 91.0, 93.0):
        ok = is_wpm_in_tier(wpm, band_88)
        print(f"  login_wpm={wpm:>4.1f} (window {int(low88)}..{int(high88)}) -> {'PASS' if ok else 'FAIL (OUTSIDE BAND GRACE)'}")

    # 4. Rhythm Jitter & Impostor Check (Threshold = 50%)
    print(f"\n=== 4. RHYTHM CHECK (Threshold = {Config.KEYSTROKE_MATCH_THRESHOLD:.0f}%) ===")
    rounds = [
        events_for_target_wpm(phrase, 80.0, base_weights, jitter=0.08, seed=10),
        events_for_target_wpm(phrase, 82.0, base_weights, jitter=0.08, seed=20),
        events_for_target_wpm(phrase, 84.0, base_weights, jitter=0.08, seed=30),
    ]
    tpl = build_median_template(rounds, 83.0)

    for label, jitter, w, seed in [
        ("Same user +/-15% jitter", 0.15, base_weights, 41),
        ("Same user +/-30% jitter", 0.30, base_weights, 42),
        ("Completely different rhythm", 0.05, [2.1 if x < 0.8 else 0.45 if x > 1.3 else 1.0 for x in base_weights], 99),
    ]:
        ev = events_for_target_wpm(phrase, 81.0, w, jitter=jitter, seed=seed)
        score = match_template(tpl, ev, Config.KEYSTROKE_REL_TOLERANCE, Config.KEYSTROKE_ABS_TOLERANCE)
        status = "PASS" if score >= Config.KEYSTROKE_MATCH_THRESHOLD else "FAIL"
        print(f"  {label:<28} -> score={score:>5.1f}% -> {status}")


if __name__ == "__main__":
    main()
