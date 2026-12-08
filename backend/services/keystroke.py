"""
Pure Keystroke Biometric Validation, Server WPM Computation, Template Extraction & Z-Score Matching
Never trusts client-supplied WPM; recomputes elapsed duration and WPM strictly from raw events.
"""
import math
import statistics
from typing import Any

MIN_DWELL_MS = 10.0
MAX_DWELL_MS = 1200.0
MIN_FLIGHT_MS = 0.0
MAX_FLIGHT_MS = 4000.0
DEFAULT_MIN_TOTAL_MS = 1500.0


def compute_elapsed_ms_from_events(events: list[dict[str, Any]]) -> float:
    """
    Computes total phrase typing duration in milliseconds from raw events.
    Uses monotonic `t` timestamps (time since first keydown) when provided,
    falling back to dwell + flight summation for synthetic event sequences.
    """
    if not events:
        return 0.0

    has_timestamps = all(isinstance(e.get("t"), (int, float)) for e in events)
    if has_timestamps:
        first_t = float(events[0]["t"])
        last_t = float(events[-1]["t"])
        last_dwell = float(events[-1]["dwell"])
        if last_t >= first_t and (last_t - first_t + last_dwell) > 0:
            return round(last_t - first_t + last_dwell, 2)

    total = float(events[0]["dwell"])
    for ev in events[1:]:
        total += float(ev.get("flight", 0.0)) + float(ev["dwell"])
    return round(total, 2)


def recompute_wpm_from_events(events: list[dict[str, Any]], phrase_len: int) -> float:
    """Server-authoritative WPM = (phrase_len / 5) / minutes."""
    elapsed_ms = compute_elapsed_ms_from_events(events)
    if elapsed_ms <= 0 or phrase_len <= 0:
        return 0.0
    minutes = elapsed_ms / 60000.0
    return round((phrase_len / 5.0) / minutes, 2)


def validate_raw_events(
    events: list[dict[str, Any]],
    phrase: str,
    min_total_ms: float = DEFAULT_MIN_TOTAL_MS,
) -> tuple[bool, str]:
    """
    Validates raw captured keystroke events:
    - Exact count matching enrollment phrase length
    - Rejects impossible total typing duration (< 1.5s)
    - Plausible dwell/flight millisecond ranges
    - Rejects synthetic/replayed constant-timing payloads
    """
    if not isinstance(events, list) or len(events) != len(phrase):
        return False, "Keystroke sample length must match the enrollment phrase."

    dwells: list[float] = []
    flights: list[float] = []

    for idx, item in enumerate(events):
        if not isinstance(item, dict):
            return False, "Malformed keystroke event payload."

        key = item.get("key")
        dwell = item.get("dwell")
        flight = item.get("flight", 0)

        if key != phrase[idx]:
            return False, "Captured key sequence does not match the enrollment phrase."

        if not isinstance(dwell, (int, float)) or not isinstance(flight, (int, float)):
            return False, "Timing measurements must be numeric."

        if not (MIN_DWELL_MS <= float(dwell) <= MAX_DWELL_MS):
            return False, "Key dwell timing outside plausible human range."

        if not (MIN_FLIGHT_MS <= float(flight) <= MAX_FLIGHT_MS):
            return False, "Key flight timing outside plausible human range."

        dwells.append(float(dwell))
        flights.append(float(flight))

    # Reject superhuman / impossible total typing duration (< 1.5s)
    total_ms = compute_elapsed_ms_from_events(events)
    if total_ms < min_total_ms:
        return False, "Impossible typing duration detected (under 1.5 seconds)."

    # Anti-automation / anti-replay constant-value check
    if len(dwells) >= 5:
        dwell_std = statistics.pstdev(dwells)
        flight_std = statistics.pstdev(flights[1:]) if len(flights) > 2 else 0.0
        if dwell_std < 1.5 and flight_std < 1.5:
            return False, "Synthetic or flat keystroke timing rejected."

        most_common_dwell = max(dwells.count(val) for val in set(dwells))
        if most_common_dwell / len(dwells) > 0.85:
            return False, "Suspiciously uniform keystroke timing rejected."

    return True, ""


def compute_wpm_from_events(phrase_len: int, elapsed_ms: float) -> float:
    """Calculates WPM = (correct characters / 5) / minutes."""
    if elapsed_ms <= 0 or phrase_len <= 0:
        return 0.0
    minutes = elapsed_ms / 60000.0
    return round((phrase_len / 5.0) / minutes, 2)


def build_template(events: list[dict[str, Any]], wpm: float) -> dict[str, Any]:
    """
    Builds per-position and global biometric statistics from validated events.
    Raw events are discarded after encrypting this compact statistical template.
    """
    dwells = [float(e["dwell"]) for e in events]
    flights = [float(e.get("flight", 0.0)) for e in events]

    global_dwell_mean = statistics.mean(dwells)
    global_dwell_std = max(16.0, statistics.pstdev(dwells) if len(dwells) > 1 else 22.0)

    non_initial_flights = flights[1:] if len(flights) > 1 else flights
    global_flight_mean = statistics.mean(non_initial_flights)
    global_flight_std = max(
        24.0,
        statistics.pstdev(non_initial_flights) if len(non_initial_flights) > 1 else 32.0,
    )

    positions = []
    for idx, e in enumerate(events):
        d = float(e["dwell"])
        f = float(e.get("flight", 0.0))
        positions.append(
            {
                "dwell_mean": round(d, 2),
                "dwell_std": round(max(18.0, global_dwell_std * 0.65), 2),
                "flight_mean": round(f, 2),
                "flight_std": round(max(26.0, global_flight_std * 0.7), 2) if idx > 0 else 40.0,
            }
        )

    return {
        "version": 1,
        "phrase_len": len(events),
        "enrolled_wpm": round(float(wpm), 2),
        "global_dwell_mean": round(global_dwell_mean, 2),
        "global_dwell_std": round(global_dwell_std, 2),
        "global_flight_mean": round(global_flight_mean, 2),
        "global_flight_std": round(global_flight_std, 2),
        "positions": positions,
    }


def match_template(template: dict[str, Any], attempt_events: list[dict[str, Any]]) -> float:
    """
    Computes a 0..100 biometric similarity score using per-position z-scores
    and global cadence distance, tolerant to normal human micro-variance.
    """
    positions = template.get("positions", [])
    if not positions or len(attempt_events) != len(positions):
        return 0.0

    z_errors: list[float] = []

    for idx, (pos_stats, ev) in enumerate(zip(positions, attempt_events)):
        dwell = float(ev["dwell"])
        d_mean = float(pos_stats["dwell_mean"])
        d_std = max(20.0, float(pos_stats["dwell_std"]))
        z_dwell = abs(dwell - d_mean) / d_std
        z_errors.append(min(4.5, z_dwell))

        if idx > 0:
            flight = float(ev.get("flight", 0.0))
            f_mean = float(pos_stats["flight_mean"])
            f_std = max(28.0, float(pos_stats["flight_std"]))
            z_flight = abs(flight - f_mean) / f_std
            z_errors.append(min(4.5, z_flight))

    attempt_dwell_mean = statistics.mean(float(e["dwell"]) for e in attempt_events)
    attempt_flight_mean = (
        statistics.mean(float(e.get("flight", 0.0)) for e in attempt_events[1:])
        if len(attempt_events) > 1
        else 0.0
    )

    global_d_z = abs(attempt_dwell_mean - template["global_dwell_mean"]) / max(
        22.0, template["global_dwell_std"]
    )
    global_f_z = abs(attempt_flight_mean - template["global_flight_mean"]) / max(
        30.0, template["global_flight_std"]
    )

    mean_z = statistics.mean(z_errors) * 0.72 + (global_d_z + global_f_z) * 0.14
    score = 100.0 * math.exp(-0.26 * (mean_z ** 1.35))
    return round(max(0.0, min(100.0, score)), 2)
