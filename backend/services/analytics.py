"""
Vectorized Biometric Analytics Engine (NumPy + Pandas) & Encrypted Session Store
- Pure vectorized metrics: intervals, trimmed_mean, accuracy, consistency, quality_bands, profile_from_sessions
- Stores per-session timing arrays (never typed text or raw keycodes) encrypted with AES-256-GCM
  (AAD 'mfbas-keystroke-session-v1') inside public.keystroke_sessions (capped at 30 per user)
- 60-second per-user in-memory analytics cache cleanly invalidated on new sessions/resets
"""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import logging
import math
import threading
import time
from typing import Any

import numpy as np
import pandas as pd

from config import Config, get_allowed_login_range, get_band_bounds_by_name
from services.crypto import decode_pg_bytea, decrypt_session_payload, encode_pg_bytea, encrypt_session_payload
from services.keystroke import recompute_wpm_from_events

logger = logging.getLogger("mfbas.analytics")

MAX_SESSION_POSITIONS = 45
MAX_SESSIONS_PER_USER = 30
ANALYTICS_CACHE_TTL_SECONDS = 60.0

_SESSION_EXECUTOR = ThreadPoolExecutor(max_workers=2, thread_name_prefix="mfbas-ks-sess")
_CACHE_LOCK = threading.Lock()
_USER_FETCH_LOCK_GUARD = threading.Lock()
_USER_FETCH_LOCKS: dict[str, threading.Lock] = {}
_ANALYTICS_CACHE: dict[tuple[str, str], tuple[float, Any]] = {}


def get_analytics_user_lock(user_id: str) -> threading.Lock:
    """Single-flight per-user lock preventing concurrent analytics panels from querying Supabase 3x."""
    with _USER_FETCH_LOCK_GUARD:
        lock = _USER_FETCH_LOCKS.get(user_id)
        if lock is None:
            lock = threading.Lock()
            _USER_FETCH_LOCKS[user_id] = lock
        return lock


def get_cached_analytics(user_id: str, key: str) -> dict[str, Any] | None:
    now = time.monotonic()
    with _CACHE_LOCK:
        entry = _ANALYTICS_CACHE.get((user_id, key))
        if not entry:
            return None
        expires_at, payload = entry
        if now >= expires_at:
            del _ANALYTICS_CACHE[(user_id, key)]
            return None
        return payload


def set_cached_analytics(user_id: str, key: str, payload: dict[str, Any]) -> None:
    expires_at = time.monotonic() + ANALYTICS_CACHE_TTL_SECONDS
    with _CACHE_LOCK:
        now = time.monotonic()
        stale = [k for k, (exp, _) in _ANALYTICS_CACHE.items() if now >= exp]
        for k in stale:
            del _ANALYTICS_CACHE[k]
        _ANALYTICS_CACHE[(user_id, key)] = (expires_at, payload)


def invalidate_analytics_cache(user_id: str | None) -> None:
    if not user_id:
        return
    with _CACHE_LOCK:
        targets = [k for k in _ANALYTICS_CACHE if k[0] == user_id]
        for k in targets:
            del _ANALYTICS_CACHE[k]


def intervals(events: list[dict], max_len: int = MAX_SESSION_POSITIONS) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    """
    Extracts aligned per-key Hold (keyup - keydown), Press (keydown - prev keyup),
    and Release (keyup - prev keyup = press + hold for i >= 1) arrays as rounded float64 NumPy vectors.
    """
    if not events:
        empty = np.zeros(0, dtype=np.float64)
        return empty, empty, empty

    trimmed = events[:max_len]
    hold = np.array([max(0.0, float(ev.get("dwell", 0.0))) for ev in trimmed], dtype=np.float64)
    press = np.array([max(0.0, float(ev.get("flight", 0.0))) for ev in trimmed], dtype=np.float64)
    press[0] = 0.0
    release = np.zeros_like(hold)
    if len(hold) > 1:
        release[1:] = press[1:] + hold[1:]

    return np.round(hold, 1), np.round(press, 1), np.round(release, 1)


def _trim_array(arr: np.ndarray, drop_frac: float = 0.10) -> np.ndarray:
    """Drops lowest and highest drop_frac elements cleanly when sample size >= 5."""
    clean = arr[np.isfinite(arr) & (arr > 0)]
    if clean.size == 0:
        return clean
    sorted_arr = np.sort(clean)
    k = int(math.floor(sorted_arr.size * drop_frac)) if sorted_arr.size >= 5 else 0
    if k > 0 and (sorted_arr.size - 2 * k) >= 1:
        return sorted_arr[k : sorted_arr.size - k]
    return sorted_arr


def trimmed_mean(values: Any, drop_frac: float = 0.10) -> float:
    """Vectorized trimmed mean dropping lowest and highest 10%."""
    arr = np.asarray(values, dtype=np.float64).ravel()
    trimmed = _trim_array(arr, drop_frac=drop_frac)
    if trimmed.size == 0:
        return 0.0
    return float(round(float(np.mean(trimmed)), 1))


def accuracy(correct_chars: int, total_key_presses: int) -> float:
    """
    Accuracy = correct final characters / total key presses (backspaces and wrong keys lower it),
    returned as a 0.0..100.0 percentage rounded to 1 decimal.
    """
    if correct_chars <= 0 or total_key_presses <= 0:
        return 0.0
    ratio = min(1.0, max(0.0, float(correct_chars) / float(total_key_presses)))
    return float(round(ratio * 100.0, 1))


def consistency(events_or_intervals: Any) -> float:
    """
    Consistency = 100 * exp(-CV), where CV = std / mean of trimmed positive key intervals
    (dropping lowest & highest 10%), computed via NumPy and rounded to 1 decimal.
    """
    if isinstance(events_or_intervals, list) and events_or_intervals and isinstance(events_or_intervals[0], dict):
        hold, press, _release = intervals(events_or_intervals)
        # Positive step intervals across typed sequence
        raw = press[1:] + hold[:-1] if hold.size > 1 else hold
    else:
        raw = np.asarray(events_or_intervals, dtype=np.float64).ravel()

    trimmed = _trim_array(raw, drop_frac=0.10)
    if trimmed.size < 2:
        return 100.0 if trimmed.size == 1 else 0.0

    mean_val = float(np.mean(trimmed))
    if mean_val <= 0.0:
        return 0.0
    cv = float(np.std(trimmed, ddof=0) / mean_val)
    score = 100.0 * math.exp(-cv)
    return float(round(min(100.0, max(0.0, score)), 1))


def quality_bands(values: Any) -> dict[str, Any]:
    """
    Categorizes millisecond latencies into 4 bands (inclusive lower bounds):
      excellent: < 50 ms
      good:      50 <= x < 100 ms
      average:   100 <= x < 200 ms
      poor:      >= 200 ms
    """
    arr = np.asarray(values, dtype=np.float64).ravel()
    arr = arr[np.isfinite(arr)]
    total = int(arr.size)

    if total == 0:
        return {
            "total": 0,
            "counts": {"excellent": 0, "good": 0, "average": 0, "poor": 0},
            "percentages": {"excellent": 0.0, "good": 0.0, "average": 0.0, "poor": 0.0},
        }

    exc = int(np.sum(arr < 50.0))
    good = int(np.sum((arr >= 50.0) & (arr < 100.0)))
    avg = int(np.sum((arr >= 100.0) & (arr < 200.0)))
    poor = int(np.sum(arr >= 200.0))

    return {
        "total": total,
        "counts": {
            "excellent": exc,
            "good": good,
            "average": avg,
            "poor": poor,
        },
        "percentages": {
            "excellent": float(round((exc / total) * 100.0, 1)),
            "good": float(round((good / total) * 100.0, 1)),
            "average": float(round((avg / total) * 100.0, 1)),
            "poor": float(round((poor / total) * 100.0, 1)),
        },
    }


def _pad_to_45(arr: list[float] | np.ndarray, n: int = MAX_SESSION_POSITIONS) -> np.ndarray:
    out = np.full(n, np.nan, dtype=np.float64)
    if arr is None:
        return out
    vec = np.asarray(arr, dtype=np.float64).ravel()[:n]
    out[: vec.size] = vec
    return out


def profile_from_sessions(decrypted_sessions: list[dict[str, Any]]) -> dict[str, list[float]]:
    """
    Computes vectorized per-character mean & std envelopes (rounded to 1 decimal)
    across enrollment keystroke sessions using Pandas DataFrames.
    """
    if not decrypted_sessions:
        return {
            "holdMean": [],
            "holdStd": [],
            "pressMean": [],
            "pressStd": [],
            "releaseMean": [],
            "releaseStd": [],
        }

    def _stats(field: str) -> tuple[list[float], list[float]]:
        df = pd.DataFrame([_pad_to_45(s.get(field)) for s in decrypted_sessions])
        means = df.mean(axis=0, skipna=True).fillna(0.0).round(1).tolist()
        stds = df.std(axis=0, ddof=0, skipna=True).fillna(0.0).round(1).tolist()
        return [float(x) for x in means], [float(x) for x in stds]

    h_m, h_s = _stats("hold")
    p_m, p_s = _stats("press")
    r_m, r_s = _stats("release")
    return {
        "holdMean": h_m,
        "holdStd": h_s,
        "pressMean": p_m,
        "pressStd": p_s,
        "releaseMean": r_m,
        "releaseStd": r_s,
    }


def _enforce_session_retention(admin, user_id: str) -> None:
    """Deletes oldest keystroke_sessions rows when a user exceeds 30 stored records."""
    try:
        res = (
            admin.table("keystroke_sessions")
            .select("id")
            .eq("user_id", user_id)
            .order("created_at", desc=True)
            .limit(60)
            .execute()
        )
        rows = res.data or []
        if len(rows) > MAX_SESSIONS_PER_USER:
            stale_ids = [r["id"] for r in rows[MAX_SESSIONS_PER_USER:] if r.get("id")]
            if stale_ids:
                admin.table("keystroke_sessions").delete().in_("id", stale_ids).execute()
    except Exception as exc:
        logger.warning(f"keystroke_session_retention_skipped reason={type(exc).__name__}")


def save_keystroke_session(
    admin,
    user_id: str,
    kind: str,
    passed: bool,
    events: list[dict],
    total_key_presses: int | None = None,
    wpm: float | None = None,
    phrase_len: int | None = None,
) -> bool:
    """
    Encrypts hold/press/release vectors cleanly with AAD 'mfbas-keystroke-session-v1',
    inserts into public.keystroke_sessions, prunes >30 old records, and invalidates analytics cache.
    """
    if not user_id or not events or not Config.KEYSTROKE_ENC_KEY:
        return False

    try:
        hold, press, release = intervals(events)
        expected_chars = phrase_len or len(Config.ENROLLMENT_PHRASE)
        press_count = int(total_key_presses or len(events))
        acc_val = accuracy(expected_chars, press_count)
        cons_val = consistency(events)
        wpm_val = float(round(wpm if wpm is not None else recompute_wpm_from_events(events, expected_chars), 2))

        payload_bytes = encrypt_session_payload(
            {
                "hold": hold.tolist(),
                "press": press.tolist(),
                "release": release.tolist(),
            },
            Config.KEYSTROKE_ENC_KEY,
        )

        admin.table("keystroke_sessions").insert(
            {
                "user_id": user_id,
                "kind": "enroll" if kind == "enroll" else "login",
                "passed": bool(passed),
                "wpm": wpm_val,
                "accuracy": acc_val,
                "consistency": cons_val,
                "payload": encode_pg_bytea(payload_bytes),
                "created_at": datetime.now(timezone.utc).isoformat(),
            }
        ).execute()

        _enforce_session_retention(admin, user_id)
        invalidate_analytics_cache(user_id)
        return True
    except Exception as exc:
        logger.warning(f"keystroke_session_save_skipped reason={type(exc).__name__}")
        return False


def save_keystroke_session_async(admin, **kwargs) -> None:
    """Runs save_keystroke_session on a background thread so auth responses stay instant."""
    try:
        _SESSION_EXECUTOR.submit(save_keystroke_session, admin, **kwargs)
    except Exception:
        pass


def clear_enroll_sessions(admin, user_id: str) -> None:
    """Removes 'enroll' sessions on Reset Keystroke Analysis while preserving login history."""
    try:
        admin.table("keystroke_sessions").delete().eq("user_id", user_id).eq("kind", "enroll").execute()
        invalidate_analytics_cache(user_id)
    except Exception as exc:
        logger.warning(f"clear_enroll_sessions_skipped reason={type(exc).__name__}")


def _extract_normalized_wave(row: dict | None, enc_key: str) -> list[float]:
    """Produces normalized 0..1 ECG wave amplitudes from last encrypted session's hold+press arrays."""
    if not row or not row.get("payload"):
        return []
    try:
        dec = decrypt_session_payload(decode_pg_bytea(row["payload"]), enc_key)
        hold = np.asarray(dec.get("hold") or [], dtype=np.float64)
        press = np.asarray(dec.get("press") or [], dtype=np.float64)
        n = min(hold.size, press.size)
        if n == 0:
            return []
        combo = hold[:n] + press[:n]
        p_min = float(np.min(combo))
        span = float(np.max(combo) - p_min)
        norm = (combo - p_min) / span if span > 1e-6 else np.full(n, 0.5)
        return [float(round(x, 3)) for x in norm.tolist()]
    except Exception:
        return []


def build_performance_payload(sessions_rows: list[dict], enc_key: str) -> dict[str, Any]:
    """Vectorized Panel 1 response via Pandas (last 10 vs prior 10 trend + ECG intervals)."""
    if not sessions_rows:
        return {
            "has_data": False,
            "emptyMessage": "Log in with Keystroke Analysis on a desktop to see your rhythm here.",
            "sessionCount": 0,
            "accuracyAvg": 0.0,
            "consistencyAvg": 0.0,
            "accuracyDelta": 0.0,
            "consistencyDelta": 0.0,
            "heartbeatWave": [],
        }

    df = pd.DataFrame(sessions_rows)
    df["accuracy"] = pd.to_numeric(df["accuracy"], errors="coerce").fillna(0.0)
    df["consistency"] = pd.to_numeric(df["consistency"], errors="coerce").fillna(0.0)

    recent_df = df.iloc[:10]
    prev_df = df.iloc[10:20]

    acc_avg = float(round(float(recent_df["accuracy"].mean()), 1))
    cons_avg = float(round(float(recent_df["consistency"].mean()), 1))

    if len(prev_df) > 0:
        acc_delta = float(round(acc_avg - float(prev_df["accuracy"].mean()), 1))
        cons_delta = float(round(cons_avg - float(prev_df["consistency"].mean()), 1))
    else:
        acc_delta = 0.0
        cons_delta = 0.0

    wave = _extract_normalized_wave(sessions_rows[0], enc_key)

    return {
        "has_data": True,
        "sessionCount": int(len(df)),
        "accuracyAvg": acc_avg,
        "consistencyAvg": cons_avg,
        "accuracyDelta": acc_delta,
        "consistencyDelta": cons_delta,
        "heartbeatWave": wave,
    }


def build_keystroke_id_payload(sessions_rows: list[dict], enc_key: str) -> dict[str, Any]:
    """Decrypts owner's sessions server-side and returns profile envelope + session series."""
    if not sessions_rows:
        return {
            "has_data": False,
            "emptyMessage": "Complete desktop enrollment or login with Keystroke Analysis to build your fingerprint.",
            "enrollmentProfile": profile_from_sessions([]),
            "sessions": [],
        }

    # Build lightweight numeric records (ordered chronologically for friendly "Login 1, Login 2..." labels)
    ordered_rows = list(reversed(sessions_rows))
    decrypted_items: list[dict[str, Any]] = []
    enroll_series: list[dict[str, Any]] = []
    login_counter = 0
    enroll_counter = 0

    for row in ordered_rows:
        try:
            dec = decrypt_session_payload(decode_pg_bytea(row["payload"]), enc_key)
        except Exception:
            continue

        kind = "enroll" if row.get("kind") == "enroll" else "login"
        if kind == "enroll":
            enroll_counter += 1
            enroll_series.append(dec)
            label = f"Enrollment {enroll_counter}"
        else:
            login_counter += 1
            label = f"Login {login_counter}"

        hold_arr = [float(round(v, 1)) for v in (dec.get("hold") or [])[:MAX_SESSION_POSITIONS]]
        press_arr = [float(round(v, 1)) for v in (dec.get("press") or [])[:MAX_SESSION_POSITIONS]]
        release_arr = [float(round(v, 1)) for v in (dec.get("release") or [])[:MAX_SESSION_POSITIONS]]

        decrypted_items.append(
            {
                "id": str(row.get("id") or f"s-{len(decrypted_items)}"),
                "kind": kind,
                "label": label,
                "createdAt": row.get("created_at"),
                "passed": bool(row.get("passed", False)),
                "wpm": float(round(float(row.get("wpm") or 0.0), 1)),
                "accuracy": float(round(float(row.get("accuracy") or 0.0), 1)),
                "consistency": float(round(float(row.get("consistency") or 0.0), 1)),
                "hold": hold_arr,
                "press": press_arr,
                "release": release_arr,
            }
        )

    if not decrypted_items:
        return {
            "has_data": False,
            "emptyMessage": "Log in with Keystroke Analysis on a desktop to inspect your Keystroke ID curves.",
            "enrollmentProfile": profile_from_sessions([]),
            "sessions": [],
        }

    profile_env = profile_from_sessions(enroll_series if enroll_series else [decrypted_items[0]])
    # Present newest sessions first in picker while keeping clear numbers
    return {
        "has_data": True,
        "enrollmentProfile": profile_env,
        "sessions": list(reversed(decrypted_items)),
    }


def build_trend_payload(
    sessions_rows: list[dict],
    attempts_rows: list[dict],
    profile: dict,
    enrolled_wpm: float,
) -> dict[str, Any]:
    """Vectorized Pandas pipeline building last-20 speed & locked-band trend chart."""
    tier_name = str(profile.get("tier") or "OTP Only")
    is_otp_only = (profile.get("enrollment_status") == "otp_only") or (tier_name == "OTP Only")

    if is_otp_only:
        band_start_val = None
        band_end_val = None
        allowed_low_val = None
        allowed_high_val = None
    else:
        bs, be = get_band_bounds_by_name(tier_name)
        al, ah = get_allowed_login_range(tier_name)
        band_start_val = int(bs)
        band_end_val = None if math.isinf(be) else int(be)
        allowed_low_val = int(al)
        allowed_high_val = None if math.isinf(ah) else int(ah)

    events_frames: list[pd.DataFrame] = []

    login_ks = [r for r in (sessions_rows or []) if r.get("kind") == "login"]
    if login_ks:
        ks_df = pd.DataFrame(login_ks)
        ks_df["wpm"] = pd.to_numeric(ks_df["wpm"], errors="coerce").fillna(0.0).round(1)
        ks_df["passed"] = ks_df["passed"].astype(bool)
        ks_df["method"] = "keystroke"
        events_frames.append(ks_df[["created_at", "wpm", "passed", "method"]])

    otp_att = [r for r in (attempts_rows or []) if "OTP_ZEN" in str(r.get("reason") or "").upper()]
    if otp_att:
        otp_df = pd.DataFrame(otp_att)
        otp_df["wpm"] = np.nan
        otp_df["passed"] = otp_df["success"].astype(bool)
        otp_df["method"] = "otp_zen"
        events_frames.append(otp_df[["created_at", "wpm", "passed", "method"]])

    if not events_frames:
        return {
            "has_data": False,
            "emptyMessage": "Log in to track your WPM and locked-band stability over time.",
            "tier": tier_name,
            "enrolledWpm": float(round(enrolled_wpm or 0.0, 1)),
            "bandStart": band_start_val,
            "bandEnd": band_end_val,
            "allowedLow": allowed_low_val,
            "allowedHigh": allowed_high_val,
            "streak": 0,
            "points": [],
        }

    combined = pd.concat(events_frames, ignore_index=True)
    combined["_ts"] = pd.to_datetime(combined["created_at"], utc=True, errors="coerce")
    combined = combined.sort_values("_ts", ascending=True).tail(20).reset_index(drop=True)

    # Current streak of consecutive passing logins from latest backwards
    passed_desc = combined["passed"].to_numpy()[::-1]
    streak = 0
    for ok in passed_desc:
        if ok:
            streak += 1
        else:
            break

    wpm_vals = [
        None if pd.isna(v) else float(round(float(v), 1))
        for v in combined["wpm"].tolist()
    ]
    methods = combined["method"].tolist()
    passed_list = [bool(p) for p in combined["passed"].tolist()]
    created_list = [str(c or "") for c in combined["created_at"].tolist()]

    points = [
        {
            "index": idx + 1,
            "createdAt": created_list[idx],
            "wpm": wpm_vals[idx],
            "method": methods[idx],
            "passed": passed_list[idx],
        }
        for idx in range(len(created_list))
    ]

    return {
        "has_data": True,
        "tier": tier_name,
        "enrolledWpm": float(round(enrolled_wpm or 0.0, 1)),
        "bandStart": band_start_val,
        "bandEnd": band_end_val,
        "allowedLow": allowed_low_val,
        "allowedHigh": allowed_high_val,
        "streak": int(streak),
        "points": points,
    }
