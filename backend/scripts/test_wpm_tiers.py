r"""
Synthetic WPM & Tier Verification Script (55, 65, 70, 75, 82, 91, 97 WPM)
Run from backend folder:
  .\.venv\Scripts\python.exe scripts\test_wpm_tiers.py
"""
import random
import sys
from pathlib import Path

BACKEND_ROOT = Path(__file__).resolve().parents[1]
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from config import Config, assign_tier_for_wpm  # noqa: E402
from services.keystroke import recompute_wpm_from_events, validate_raw_events  # noqa: E402


def generate_synthetic_events(phrase: str, target_wpm: float, seed: int = 42):
    rng = random.Random(seed)
    target_total_ms = (len(phrase) / 5.0) / (target_wpm / 60000.0)
    per_char_ms = target_total_ms / len(phrase)

    events = []
    t_cursor = 0.0
    for idx, ch in enumerate(phrase):
        dwell = round(max(20.0, per_char_ms * 0.44 + rng.uniform(-6, 6)), 2)
        flight = 0.0 if idx == 0 else round(max(12.0, per_char_ms * 0.56 + rng.uniform(-8, 8)), 2)
        if idx > 0:
            t_cursor += events[-1]["dwell"] + flight
        events.append(
            {
                "key": ch,
                "code": f"Code_{idx}",
                "dwell": dwell,
                "flight": flight,
                "t": round(t_cursor, 2),
            }
        )
    return events


def main():
    test_speeds = [55, 65, 70, 75, 82, 91, 97]
    print(f"{'Target':>6} | {'Server WPM':>10} | {'Register Result':<22} | {'Login Result':<24} | Tier")
    print("-" * 92)

    for target in test_speeds:
        events = generate_synthetic_events(Config.ENROLLMENT_PHRASE, target, seed=target)
        valid, reason = validate_raw_events(events, Config.ENROLLMENT_PHRASE, Config.MIN_PHRASE_TOTAL_MS)
        if not valid:
            print(f"{target:>6} | {'INVALID':>10} | {reason:<22} | {'REJECTED':<24} | None")
            continue

        wpm = recompute_wpm_from_events(events, len(Config.ENROLLMENT_PHRASE))
        tier = assign_tier_for_wpm(wpm) if wpm >= Config.MIN_ELIGIBLE_WPM else "None"

        if wpm < Config.MIN_ELIGIBLE_WPM:
            reg_res = "403 TOO_SLOW"
            login_res = "403 TOO_SLOW"
        elif wpm < Config.MIN_MFBAS_WPM:
            reg_res = "201 REGISTERED (65-74)"
            login_res = "403 BELOW_MFBAS (<75)"
        else:
            reg_res = "201 REGISTERED"
            login_res = "200 ELIGIBLE FOR MATCH"

        print(f"{target:>6} | {wpm:>10.2f} | {reg_res:<22} | {login_res:<24} | {tier}")


if __name__ == "__main__":
    main()
