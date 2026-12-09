"""
Forgiving Keystroke Dynamics Verification, Median Enrollment & Adaptive EMA Template
Exact Formulas:
1. elapsed_ms = t[last] - t[0] + dwell[last]; WPM = (45 / 5) / (elapsed_ms / 60000)
2. dt[i] = max(5, t[i] - t[i-1]) for i = 1..44
3. scale = mean of middle 80% of dt (drop lowest 10% & highest 10%)
4. norm[i] = dt[i] / scale
5. Match at position i if |ref[i] - cur[i]| <= max(0.50 * ref[i], 0.35); score = matched / 44 * 100
6. EMA learning after verified login: new_ref[i] = 0.85 * old_ref[i] + 0.15 * cur[i]
"""
import hashlib
import statistics
from typing import Any

MIN_DWELL_MS = 10.0
MAX_DWELL_MS = 1200.0
MIN_FLIGHT_MS = 0.0
MAX_FLIGHT_MS = 10000.0
DEFAULT_MIN_TOTAL_MS = 1500.0


def compute_sample_hash(events: list[dict[str, Any]]) -> str:
    """Creates a canonical SHA-256 fingerprint of raw timing pairs to detect replay copies."""
    sig = "|".join(
        f"{e.get('key', '')}:{round(float(e.get('dwell', 0)), 1)}:{round(float(e.get('flight', 0)), 1)}"
        for e in events
    )
    return hashlib.sha256(sig.encode("utf-8")).hexdigest()


def compute_elapsed_ms_from_events(events: list[dict[str, Any]]) -> float:
    """
    Computes exact duration per Formula 1: elapsed_ms = t[last] - t[0] + dwell[last].
    Falls back cleanly to dwell + flight summation only if `t` timestamps are omitted.
    """
    if not events:
        return 0.0

    has_timestamps = all(isinstance(e.get("t"), (int, float)) for e in events)
    if has_timestamps:
        first_t = float(events[0]["t"])
        last_t = float(events[-1]["t"])
        last_dwell = float(events[-1]["dwell"])
        elapsed = last_t - first_t + last_dwell
        if elapsed > 0:
            return round(elapsed, 2)

    total = float(events[0]["dwell"])
    for ev in events[1:]:
        total += float(ev.get("flight", 0.0)) + float(ev["dwell"])
    return round(total, 2)


def recompute_wpm_from_events(events: list[dict[str, Any]], phrase_len: int) -> float:
    """Server-authoritative WPM = (phrase_len / 5) / (elapsed_ms / 60000)."""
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
    Validates raw keystroke events:
    - Final text length & characters match enrollment phrase
    - Rejects impossible duration (< 1.5s)
    - Rejects constant synthetic/bot timing payloads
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

    total_ms = compute_elapsed_ms_from_events(events)
    if total_ms < min_total_ms:
        return False, "Impossible typing duration detected (under 1.5 seconds)."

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
    """Calculates WPM = (phrase_len / 5) / (elapsed_ms / 60000)."""
    if elapsed_ms <= 0 or phrase_len <= 0:
        return 0.0
    return round((phrase_len / 5.0) / (elapsed_ms / 60000.0), 2)


def extract_intervals_ms(events: list[dict[str, Any]]) -> list[float]:
    """Formula 5 Step 1: dt[i] = max(5, t[i] - t[i-1]) for i = 1..44."""
    if len(events) < 2:
        return []

    has_t = all(isinstance(e.get("t"), (int, float)) for e in events)
    intervals: list[float] = []
    for i in range(1, len(events)):
        if has_t:
            dt = float(events[i]["t"]) - float(events[i - 1]["t"])
            if dt <= 0:
                dt = float(events[i - 1]["dwell"]) + float(events[i].get("flight", 0.0))
        else:
            dt = float(events[i - 1]["dwell"]) + float(events[i].get("flight", 0.0))
        intervals.append(max(5.0, dt))
    return intervals


def trimmed_middle_mean(intervals: list[float]) -> float:
    """Formula 5 Step 2: mean of middle 80% of dt (drop lowest 10% and highest 10%)."""
    if not intervals:
        return 5.0
    ordered = sorted(intervals)
    drop = len(ordered) // 10
    core = ordered[drop : len(ordered) - drop] if drop > 0 and len(ordered) > 2 * drop else ordered
    return max(5.0, statistics.mean(core))


def normalize_intervals(events: list[dict[str, Any]]) -> list[float]:
    """Formula 5 Step 3: norm[i] = dt[i] / scale."""
    raw = extract_intervals_ms(events)
    if not raw:
        return []
    scale = trimmed_middle_mean(raw)
    return [round(val / scale, 4) for val in raw]


def build_median_template(
    samples: list[list[dict[str, Any]]],
    wpm: float,
    recent_hashes: list[str] | None = None,
) -> dict[str, Any]:
    """
    Builds encrypted template from median across N rounds at each normalized position i.
    """
    if not samples:
        raise ValueError("At least one keystroke sample is required.")

    norm_vectors = [normalize_intervals(sample) for sample in samples]
    interval_count = len(norm_vectors[0])
    median_norms = [
        round(statistics.median(vec[i] for vec in norm_vectors), 4)
        for i in range(interval_count)
    ]

    hashes = list(recent_hashes or [compute_sample_hash(s) for s in samples])[-10:]

    return {
        "version": 2,
        "phrase_len": len(samples[0]),
        "enrolled_wpm": round(float(wpm), 2),
        "sample_count": len(samples),
        "norm_intervals": median_norms,
        "recent_hashes": hashes,
    }


def build_template(events: list[dict[str, Any]], wpm: float) -> dict[str, Any]:
    """Single-sample wrapper delegating cleanly to build_median_template."""
    return build_median_template([events], wpm)


def _extract_reference_norms(template: dict[str, Any]) -> list[float]:
    """Reads v2 norm_intervals or cleanly converts legacy v1 templates."""
    if "norm_intervals" in template and template["norm_intervals"]:
        return [float(x) for x in template["norm_intervals"]]

    positions = template.get("positions", [])
    if len(positions) < 2:
        return []
    raw = [
        max(5.0, float(positions[i - 1]["dwell_mean"]) + float(positions[i].get("flight_mean", 0.0)))
        for i in range(1, len(positions))
    ]
    scale = trimmed_middle_mean(raw)
    return [round(val / scale, 4) for val in raw]


def match_template(
    template: dict[str, Any],
    attempt_events: list[dict[str, Any]],
    rel_tol: float = 0.50,
    abs_tol: float = 0.35,
) -> float:
    """
    Formula 5 Steps 4-5:
      match at i if |ref[i] - cur[i]| <= max(0.50 * ref[i], 0.35)
      score = matched / 44 * 100
    """
    ref_norms = _extract_reference_norms(template)
    cur_norms = normalize_intervals(attempt_events)
    if not ref_norms or len(cur_norms) != len(ref_norms):
        return 0.0

    matched = sum(
        1
        for ref, cur in zip(ref_norms, cur_norms)
        if abs(ref - cur) <= max(rel_tol * ref, abs_tol)
    )
    return round((matched / len(ref_norms)) * 100.0, 2)


def update_template_ema(
    template: dict[str, Any],
    attempt_events: list[dict[str, Any]],
    alpha: float = 0.15,
    sample_hash: str | None = None,
) -> dict[str, Any]:
    """
    Formula 6: new_ref[i] = 0.85 * old_ref[i] + 0.15 * cur[i].
    Leaves enrolled_wpm and band locked untouched.
    """
    ref_norms = _extract_reference_norms(template)
    cur_norms = normalize_intervals(attempt_events)
    if not ref_norms or len(cur_norms) != len(ref_norms):
        return template

    alpha_clamped = max(0.0, min(1.0, float(alpha)))
    blended = [
        round((1.0 - alpha_clamped) * ref + alpha_clamped * cur, 4)
        for ref, cur in zip(ref_norms, cur_norms)
    ]

    hashes = list(template.get("recent_hashes", []))
    if sample_hash and sample_hash not in hashes:
        hashes.append(sample_hash)
    hashes = hashes[-10:]

    return {
        "version": 2,
        "phrase_len": int(template.get("phrase_len", len(attempt_events))),
        "enrolled_wpm": float(template.get("enrolled_wpm", 75.0)),
        "sample_count": int(template.get("sample_count", 1)),
        "norm_intervals": blended,
        "recent_hashes": hashes,
    }
