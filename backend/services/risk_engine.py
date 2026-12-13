"""
Server-Authoritative Risk Analysis Engine (Phase A)
- Single source of truth for per-account risk score (0-100), immutable risk_events ledger,
  recovery budgets/caps, time decay, confirmed-malware floor decay, and 3-hour critical lockdowns.
- Strictly keyed per account_id (USER, ADMIN, primary, and each sub-account stay isolated).
- Enforces atomic idempotency (source + source_id) and Postgres RPC transactions (record_risk_event_tx)
  with thread-locked per-account Python fallback for unit/integration test doubles.
- Supports injectable UTC clock for deterministic tests of decay, half-life, and 10800s unlock.
"""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import logging
import math
import threading
import time
from typing import Any, Callable
import uuid

from config import Config
from services.notify import send_risk_increase_email, send_risk_lockdown_email
from services.recovery import get_active_backup_email
from services.supabase_client import get_admin_client

logger = logging.getLogger("mfbas.risk_engine")
_RISK_ENGINE_POOL = ThreadPoolExecutor(max_workers=6, thread_name_prefix="mfbas-risk-eng")

# Injectable UTC clock for tests (defaults to live datetime.now(timezone.utc))
_CLOCK_FN: Callable[[], datetime] = lambda: datetime.now(timezone.utc)

# Per-account state read cache (short TTL + immediate invalidation on every write/expiry)
_CACHE_LOCK = threading.Lock()
_RISK_SUMMARY_CACHE: dict[str, tuple[float, dict]] = {}
_LOCKDOWN_CACHE: dict[str, tuple[float, dict | None]] = {}

# Per-account in-process lock protecting fallback Python ledger transactions
_ACCOUNT_LOCKS_GUARD = threading.Lock()
_ACCOUNT_TX_LOCKS: dict[str, threading.Lock] = {}


def set_clock_for_tests(clock_fn: Callable[[], datetime] | None = None) -> None:
    """Allows tests to simulate elapsed 24h decay, 7d malware half-life, or 10800s lock expiry."""
    global _CLOCK_FN
    _CLOCK_FN = clock_fn if clock_fn is not None else (lambda: datetime.now(timezone.utc))


def get_utc_now(now_override: datetime | None = None) -> datetime:
    dt = now_override or _CLOCK_FN()
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _get_account_tx_lock(account_id: str) -> threading.Lock:
    with _ACCOUNT_LOCKS_GUARD:
        lock = _ACCOUNT_TX_LOCKS.get(account_id)
        if lock is None:
            lock = threading.Lock()
            _ACCOUNT_TX_LOCKS[account_id] = lock
        return lock


def invalidate_risk_cache(account_id: str | None) -> None:
    if not account_id:
        return
    with _CACHE_LOCK:
        _RISK_SUMMARY_CACHE.pop(account_id, None)
        _LOCKDOWN_CACHE.pop(account_id, None)
    # Also clear Phase B/C explanation cache when risk state changes
    try:
        from services.risk_ai import _EXPLAIN_LOCK, _EXPLAIN_CACHE

        with _EXPLAIN_LOCK:
            for k in [key for key in _EXPLAIN_CACHE if key[0] == account_id]:
                _EXPLAIN_CACHE.pop(k, None)
    except Exception:
        pass
    try:
        from services.vault_pipeline import invalidate_user_vault_cache

        invalidate_user_vault_cache(account_id)
    except Exception:
        pass


def clear_all_risk_caches() -> None:
    with _CACHE_LOCK:
        _RISK_SUMMARY_CACHE.clear()
        _LOCKDOWN_CACHE.clear()


def _parse_iso(raw: Any) -> datetime | None:
    if not raw:
        return None
    if isinstance(raw, datetime):
        return raw if raw.tzinfo else raw.replace(tzinfo=timezone.utc)
    try:
        dt = datetime.fromisoformat(str(raw).replace("Z", "+00:00"))
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def band_for_score(score: float | int) -> str:
    """Maps 0-100 risk score into LOW / MODERATE / ELEVATED / HIGH / CRITICAL without float boundary gaps."""
    val = max(0.0, min(100.0, float(score or 0.0)))
    bands = Config.RISK_BANDS
    for idx, band in enumerate(bands):
        if idx + 1 < len(bands):
            if val < float(bands[idx + 1]["min"]):
                return band["name"]
        else:
            return band["name"]
    return "CRITICAL"


def band_to_display_level(band: str) -> str:
    """Preserves friendly Policy 06 Title-Case severity naming cleanly."""
    mapping = {
        "LOW": "Low",
        "MODERATE": "Medium",
        "ELEVATED": "Medium",
        "HIGH": "High",
        "CRITICAL": "Critical",
    }
    return mapping.get(str(band or "LOW").upper(), "Low")


def _compute_decayed_malware_floor(floor_val: float, malware_at: datetime | None, now: datetime) -> float:
    if floor_val <= 0 or malware_at is None:
        return max(0.0, round(float(floor_val or 0.0), 2))
    elapsed_days = max(0.0, (now - malware_at).total_seconds() / 86400.0)
    if elapsed_days <= 0:
        return round(floor_val, 2)
    half_life = max(0.1, float(Config.RISK_SERIOUS_HALF_LIFE_DAYS))
    decayed = floor_val * math.pow(0.5, elapsed_days / half_life)
    return round(max(0.0, decayed), 2)


def _compute_idle_decayed_score(
    score: float,
    malware_floor: float,
    last_decay_or_event_at: datetime | None,
    now: datetime,
) -> float:
    if score <= malware_floor or last_decay_or_event_at is None:
        return round(max(malware_floor, min(100.0, score)), 2)
    elapsed_secs = max(0.0, (now - last_decay_or_event_at).total_seconds())
    days_idle = int(elapsed_secs // 86400)
    if days_idle < 1:
        return round(max(malware_floor, min(100.0, score)), 2)
    drop = days_idle * float(Config.RISK_TIME_DECAY_PER_24H)
    return round(max(malware_floor, min(100.0, score - drop)), 2)


def _serialize_risk_lockdown(row: dict | None, now: datetime) -> dict[str, Any] | None:
    if not row:
        return None
    until_dt = _parse_iso(row.get("locked_until"))
    if row.get("status") != "active" or (until_dt is not None and now >= until_dt):
        return None
    return {
        "id": row.get("id"),
        "lockdown_id": row.get("id"),
        "account_id": row.get("account_id"),
        "started_at": row.get("started_at"),
        "locked_until": row.get("locked_until"),
        "score_at_lock": float(row.get("score_at_lock") or 80.0),
        "reason": row.get("reason") or "Critical risk score threshold reached",
        "reason_code": row.get("reason_code") or "CRITICAL_RISK_LOCKDOWN",
        "status": "active",
        "kind": "risk_critical",
        "gateway": "risk_engine",
        "extended": False,
        "can_its_me_clear": False,
        "server_now": now.isoformat(),
    }


def _bump_account_session_version(admin, account_id: str) -> None:
    try:
        res = admin.table("profiles").select("session_version").eq("id", account_id).limit(1).execute()
        row = (res.data or [None])[0]
        if row is not None:
            next_sv = int(row.get("session_version") or 1) + 1
            admin.table("profiles").update({"session_version": next_sv}).eq("id", account_id).execute()
    except Exception:
        pass


def get_active_risk_lockdown(admin, account_id: str | None, now: datetime | None = None) -> dict[str, Any] | None:
    """
    Returns currently active 3-hour Critical Risk Lockdown for account_id (after lazy expiry).
    When expired (locked_until <= now), atomically marks status='expired', resets score to
    RISK_POST_LOCKDOWN_SCORE (60) to prevent relock loops, and returns None (never auto-logs in).
    """
    if not account_id or admin is None:
        return None

    now_dt = get_utc_now(now)
    now_mono = time.monotonic()

    with _CACHE_LOCK:
        cached = _LOCKDOWN_CACHE.get(account_id)
        if cached and cached[0] > now_mono:
            cached_row = cached[1]
            if cached_row is None:
                return None
            until_dt = _parse_iso(cached_row.get("locked_until"))
            if until_dt and now_dt < until_dt:
                return {**cached_row, "server_now": now_dt.isoformat()}

    try:
        rows = (
            admin.table("risk_lockdowns")
            .select("id,account_id,started_at,locked_until,score_at_lock,reason,reason_code,status")
            .eq("account_id", account_id)
            .order("started_at", desc=True)
            .limit(3)
            .execute()
            .data
            or []
        )
    except Exception:
        return None

    active_row = next((r for r in rows if r.get("status") == "active"), None)
    if not active_row:
        with _CACHE_LOCK:
            _LOCKDOWN_CACHE[account_id] = (now_mono + 5.0, None)
        return None

    until_dt = _parse_iso(active_row.get("locked_until"))
    if until_dt is not None and now_dt >= until_dt:
        # Lazy expiry cleanly sets post-lockdown baseline to RISK_POST_LOCKDOWN_SCORE (60)
        now_iso = now_dt.isoformat()
        try:
            admin.table("risk_lockdowns").update(
                {"status": "expired", "released_at": now_iso}
            ).eq("id", active_row["id"]).execute()
        except Exception:
            pass

        post_score = float(Config.RISK_POST_LOCKDOWN_SCORE)
        post_band = band_for_score(post_score)
        try:
            sc_rows = (
                admin.table("risk_scores")
                .select("score,version")
                .eq("account_id", account_id)
                .limit(1)
                .execute()
                .data
                or []
            )
            cur_ver = int(sc_rows[0].get("version") or 1) if sc_rows else 1
            if sc_rows:
                admin.table("risk_scores").update(
                    {
                        "score": post_score,
                        "band": post_band,
                        "version": cur_ver + 1,
                        "last_delta": 0.0,
                        "last_reason_code": "RISK_LOCKDOWN_EXPIRED",
                        "last_reason_label": f"3-hour critical risk lockdown completed; score reset to {int(post_score)}",
                        "confirmed_malware_floor": min(post_score, float(sc_rows[0].get("confirmed_malware_floor") or 0.0)),
                        "last_decay_at": now_iso,
                        "updated_at": now_iso,
                    }
                ).eq("account_id", account_id).execute()
            try:
                admin.table("risk_events").insert(
                    {
                        "id": str(uuid.uuid4()),
                        "account_id": account_id,
                        "source": "lockdown",
                        "event_type": "risk_lockdown_expired",
                        "severity": "info",
                        "points": 0.0,
                        "reason_code": "RISK_LOCKDOWN_EXPIRED",
                        "reason_label": f"Critical risk lockdown expired; score reset to {int(post_score)}",
                        "idempotency_key": f"lockdown_expired:{active_row['id']}",
                        "metadata": {"postLockdownScore": post_score},
                        "processing_status": "applied",
                        "created_at": now_iso,
                    }
                ).execute()
            except Exception:
                pass
        except Exception:
            pass

        invalidate_risk_cache(account_id)
        return None

    serialized = _serialize_risk_lockdown(active_row, now_dt)
    with _CACHE_LOCK:
        _LOCKDOWN_CACHE[account_id] = (now_mono + 5.0, serialized)
    return serialized


def resolve_active_account_lock(admin, account_id: str | None, now: datetime | None = None) -> dict[str, Any] | None:
    """
    Canonical lockdown precedence resolver:
    1. Active 3-hour Critical Risk Lockdown outranks short lockdown and is never shortened by IT'S ME.
    2. Otherwise returns active short lockdown (keystroke/otp_zen) if present.
    """
    if not account_id or admin is None:
        return None

    risk_lock = get_active_risk_lockdown(admin, account_id, now=now)
    if risk_lock:
        return risk_lock

    from services.lockdown import get_active_lockdown_for_user, serialize_lockdown_payload

    short_lock = get_active_lockdown_for_user(admin, account_id)
    if short_lock:
        payload = serialize_lockdown_payload(short_lock)
        payload["kind"] = "short"
        payload["can_its_me_clear"] = True
        payload["reason_code"] = "ACCOUNT_LOCKDOWN"
        return payload
    return None


def _execute_python_tx(
    *,
    admin,
    account_id: str,
    source: str,
    event_type: str,
    severity: str,
    points: float,
    reason_code: str,
    reason_label: str,
    idempotency_key: str,
    metadata: dict,
    now_dt: datetime,
    is_serious_incident: bool,
) -> dict[str, Any]:
    """
    Thread-safe transactional risk ledger fallback matching record_risk_event_tx SQL RPC semantics 1:1.
    Used when running against mock test stores or before the Postgres RPC is created.
    """
    now_iso = now_dt.isoformat()
    tx_lock = _get_account_tx_lock(account_id)
    with tx_lock:
        # 1. Lazy lockdown expiry first so expired locks settle before new points apply
        existing_locks = (
            admin.table("risk_lockdowns")
            .select("id,account_id,started_at,locked_until,score_at_lock,reason,reason_code,status")
            .eq("account_id", account_id)
            .execute()
            .data
            or []
        )
        active_lock = next((r for r in existing_locks if r.get("status") == "active"), None)
        post_score = float(Config.RISK_POST_LOCKDOWN_SCORE)
        expired_reset_score: float | None = None
        if active_lock:
            until_dt = _parse_iso(active_lock.get("locked_until"))
            if until_dt is not None and now_dt >= until_dt:
                admin.table("risk_lockdowns").update(
                    {"status": "expired", "released_at": now_iso}
                ).eq("id", active_lock["id"]).execute()
                active_lock = None
                expired_reset_score = post_score

        # 2. Ensure risk_scores row exists cleanly
        sc_rows = (
            admin.table("risk_scores")
            .select("*")
            .eq("account_id", account_id)
            .limit(1)
            .execute()
            .data
            or []
        )
        if sc_rows:
            sc_row = dict(sc_rows[0])
        else:
            sc_row = {
                "account_id": account_id,
                "score": 0.0,
                "band": "LOW",
                "version": 1,
                "last_delta": 0.0,
                "last_reason_code": None,
                "last_reason_label": None,
                "last_event_at": None,
                "last_decay_at": now_iso,
                "recovery_24h_used": 0.0,
                "confirmed_malware_floor": 0.0,
                "malware_last_at": None,
                "updated_at": now_iso,
            }
            admin.table("risk_scores").insert(sc_row).execute()

        if expired_reset_score is not None:
            sc_row["score"] = min(float(sc_row.get("score") or 0.0), expired_reset_score)
            sc_row["confirmed_malware_floor"] = min(
                float(sc_row.get("confirmed_malware_floor") or 0.0),
                float(sc_row["score"]),
            )
            sc_row["last_decay_at"] = now_iso

        # 3. Strict idempotency check (source + source_id unique constraint)
        dup_rows = (
            admin.table("risk_events")
            .select("id")
            .eq("idempotency_key", idempotency_key)
            .limit(1)
            .execute()
            .data
            or []
        )
        if dup_rows:
            return {
                "duplicate": True,
                "account_id": account_id,
                "score": round(float(sc_row.get("score") or 0.0), 2),
                "band": str(sc_row.get("band") or band_for_score(sc_row.get("score") or 0.0)),
                "version": int(sc_row.get("version") or 1),
                "delta": 0.0,
                "lockdown_created": False,
                "lockdown_active": bool(active_lock),
                "lockdown_id": active_lock["id"] if active_lock else None,
                "locked_until": active_lock["locked_until"] if active_lock else None,
            }

        cur_score = float(sc_row.get("score") or 0.0)
        prev_band_before = band_for_score(cur_score)
        cur_ver = int(sc_row.get("version") or 1)
        malware_floor = float(sc_row.get("confirmed_malware_floor") or 0.0)
        malware_at = _parse_iso(sc_row.get("malware_last_at"))
        last_decay_at = _parse_iso(sc_row.get("last_decay_at")) or _parse_iso(sc_row.get("last_event_at"))

        # 4. Decay previous malware floor & apply lazy 24h idle decay BEFORE applying this event
        prev_malware_floor = _compute_decayed_malware_floor(malware_floor, malware_at, now_dt)
        cur_score = _compute_idle_decayed_score(cur_score, prev_malware_floor, last_decay_at, now_dt)
        malware_floor = prev_malware_floor
        if prev_malware_floor > 0 and malware_at is not None and now_dt > malware_at:
            malware_at = now_dt
        if is_serious_incident and points > 0:
            malware_floor = round(min(100.0, prev_malware_floor + float(points)), 2)
            malware_at = now_dt

        # 6. Rolling 24h recovery budget (-15 max) & malware floor protection
        cutoff_24h = (now_dt - timedelta(hours=24)).isoformat()
        recent_ev = (
            admin.table("risk_events")
            .select("points,created_at")
            .eq("account_id", account_id)
            .gte("created_at", cutoff_24h)
            .execute()
            .data
            or []
        )
        rec_used = sum(abs(float(r.get("points") or 0.0)) for r in recent_ev if float(r.get("points") or 0.0) < 0)

        if points < 0:
            avail_rec = max(0.0, float(Config.RISK_RECOVERY_CAP_24H) - rec_used)
            drop = min(abs(float(points)), avail_rec)
            new_score = max(malware_floor, min(100.0, cur_score - drop))
            applied_delta = round(new_score - cur_score, 2)
        else:
            new_score = min(100.0, max(0.0, cur_score + float(points)))
            applied_delta = round(new_score - cur_score, 2)

        new_score = round(max(0.0, min(100.0, new_score)), 2)
        new_band = band_for_score(new_score)
        new_ver = cur_ver + 1

        event_id = str(uuid.uuid4())
        admin.table("risk_events").insert(
            {
                "id": event_id,
                "account_id": account_id,
                "source": source,
                "event_type": event_type,
                "severity": severity,
                "points": applied_delta if points < 0 else round(float(points), 2),
                "reason_code": reason_code,
                "reason_label": reason_label,
                "idempotency_key": idempotency_key,
                "metadata": metadata or {},
                "processing_status": "applied",
                "created_at": now_iso,
            }
        ).execute()

        admin.table("risk_scores").update(
            {
                "score": new_score,
                "band": new_band,
                "version": new_ver,
                "last_delta": applied_delta,
                "last_reason_code": reason_code,
                "last_reason_label": reason_label,
                "last_event_at": now_iso,
                "last_decay_at": now_iso if points > 0 else (sc_row.get("last_decay_at") or now_iso),
                "recovery_24h_used": round(rec_used + (abs(applied_delta) if applied_delta < 0 else 0.0), 2),
                "confirmed_malware_floor": round(malware_floor, 2),
                "malware_last_at": malware_at.isoformat() if malware_at else None,
                "updated_at": now_iso,
            }
        ).eq("account_id", account_id).execute()

        # 7. Enact ONE 3-hour Critical Risk Lockdown at score >= 80 (revokes sessions atomically)
        lock_created = False
        lock_id = active_lock["id"] if active_lock else None
        locked_until_iso = active_lock["locked_until"] if active_lock else None
        if new_score >= float(Config.RISK_CRITICAL_THRESHOLD):
            if active_lock is None:
                lock_id = str(uuid.uuid4())
                locked_until_iso = (now_dt + timedelta(seconds=max(1, int(Config.RISK_LOCKDOWN_SECONDS)))).isoformat()
                admin.table("risk_lockdowns").insert(
                    {
                        "id": lock_id,
                        "account_id": account_id,
                        "started_at": now_iso,
                        "locked_until": locked_until_iso,
                        "score_at_lock": new_score,
                        "trigger_event_ids": [event_id],
                        "reason": reason_label or reason_code,
                        "reason_code": "CRITICAL_RISK_LOCKDOWN",
                        "status": "active",
                    }
                ).execute()
                _bump_account_session_version(admin, account_id)
                lock_created = True

        return {
            "duplicate": False,
            "event_id": event_id,
            "account_id": account_id,
            "previous_band": prev_band_before,
            "score": new_score,
            "band": new_band,
            "version": new_ver,
            "delta": applied_delta,
            "lockdown_created": lock_created,
            "lockdown_active": bool(lock_created or active_lock),
            "lockdown_id": lock_id,
            "locked_until": locked_until_iso,
        }


def record_risk_event(
    *,
    admin,
    account_id: str | None,
    source: str,
    event_type: str,
    severity: str,
    points: float,
    reason_code: str,
    reason_label: str,
    idempotency_key: str,
    metadata: dict | None = None,
    now: datetime | None = None,
    is_serious_incident: bool = False,
    user_profile: dict | None = None,
    ip: str = "unknown",
    device_class: str = "desktop",
    user_agent: str = "",
) -> dict[str, Any]:
    """
    Records a single server-authoritative risk event and atomically updates score + lockdown state.
    - Uses Postgres RPC `record_risk_event_tx` on live Supabase (falls back cleanly in test stubs).
    - Never fails caller flows if risk storage is unavailable.
    """
    if not account_id or admin is None:
        return {"duplicate": False, "score": 0.0, "band": "LOW", "delta": 0.0, "lockdown_created": False}

    now_dt = get_utc_now(now)
    safe_meta = metadata or {}
    is_real_sb = type(admin).__module__.startswith("supabase")

    res_payload: dict[str, Any]
    if is_real_sb:
        try:
            rpc_res = admin.rpc(
                "record_risk_event_tx",
                {
                    "p_account_id": account_id,
                    "p_source": source,
                    "p_event_type": event_type,
                    "p_severity": severity,
                    "p_points": round(float(points), 2),
                    "p_reason_code": reason_code,
                    "p_reason_label": reason_label,
                    "p_idempotency_key": idempotency_key,
                    "p_metadata": safe_meta,
                    "p_now": now_dt.isoformat(),
                    "p_lockdown_threshold": float(Config.RISK_CRITICAL_THRESHOLD),
                    "p_lockdown_seconds": int(Config.RISK_LOCKDOWN_SECONDS),
                    "p_recovery_cap_24h": float(Config.RISK_RECOVERY_CAP_24H),
                    "p_decay_per_24h": float(Config.RISK_TIME_DECAY_PER_24H),
                    "p_serious_half_life_days": float(Config.RISK_SERIOUS_HALF_LIFE_DAYS),
                    "p_is_serious_incident": bool(is_serious_incident),
                    "p_post_lockdown_score": float(Config.RISK_POST_LOCKDOWN_SCORE),
                },
            ).execute()
            raw_data = rpc_res.data
            if isinstance(raw_data, list):
                raw_data = raw_data[0] if raw_data else {}
            res_payload = dict(raw_data or {})
        except Exception as exc:
            logger.warning(f"risk_rpc_fallback err={type(exc).__name__}")
            try:
                res_payload = _execute_python_tx(
                    admin=admin,
                    account_id=account_id,
                    source=source,
                    event_type=event_type,
                    severity=severity,
                    points=points,
                    reason_code=reason_code,
                    reason_label=reason_label,
                    idempotency_key=idempotency_key,
                    metadata=safe_meta,
                    now_dt=now_dt,
                    is_serious_incident=is_serious_incident,
                )
            except Exception as inner_exc:
                logger.warning(f"risk_event_record_skipped reason={type(inner_exc).__name__}")
                return {"duplicate": False, "score": 0.0, "band": "LOW", "delta": 0.0, "lockdown_created": False}
    else:
        res_payload = _execute_python_tx(
            admin=admin,
            account_id=account_id,
            source=source,
            event_type=event_type,
            severity=severity,
            points=points,
            reason_code=reason_code,
            reason_label=reason_label,
            idempotency_key=idempotency_key,
            metadata=safe_meta,
            now_dt=now_dt,
            is_serious_incident=is_serious_incident,
        )

    if not res_payload.get("duplicate"):
        invalidate_risk_cache(account_id)

    # Fire either 3h critical lockdown alert OR friendly Risk Increase Report email asynchronously
    should_send_critical = bool(res_payload.get("lockdown_created"))
    should_send_risk_increase = (
        not should_send_critical
        and not res_payload.get("duplicate")
        and Config.NOTIFY_ON_RISK_INCREASE
        and float(res_payload.get("delta") or 0.0) >= float(Config.RISK_ALERT_MIN_DELTA)
    )
    if should_send_critical or should_send_risk_increase:
        target_profile = user_profile
        if not target_profile:
            try:
                prow = (
                    admin.table("profiles")
                    .select("id,username,email,role,tier,account_type")
                    .eq("id", account_id)
                    .limit(1)
                    .execute()
                    .data
                    or [None]
                )[0]
                target_profile = prow
            except Exception:
                target_profile = None
        if target_profile:
            backup_addr = get_active_backup_email(admin, account_id)
            if should_send_critical:
                send_risk_lockdown_email(
                    target_profile,
                    {
                        "risk_score": res_payload.get("score", 80),
                        "reason_label": reason_label,
                        "ip": ip,
                        "device_class": device_class,
                        "user_agent": user_agent,
                        "backup_email": backup_addr,
                    },
                )
            else:
                send_risk_increase_email(
                    target_profile,
                    {
                        "score": res_payload.get("score", 0),
                        "band": res_payload.get("band", "MODERATE"),
                        "previous_band": res_payload.get("previous_band") or "",
                        "delta": res_payload.get("delta", 0),
                        "source": source,
                        "reason_label": reason_label,
                        "ip": ip,
                        "device_class": device_class,
                        "user_agent": user_agent,
                        "backup_email": backup_addr,
                    },
                )

    return res_payload


# ---------------------------------------------------------------------------
# Semantic Module Signal Producers (Keystroke, OTP ZEN, ClamAV, ABAC)
# ---------------------------------------------------------------------------


def _count_recent_events(admin, account_id: str, reason_codes: tuple[str, ...], window_seconds: int, now_dt: datetime) -> list[dict]:
    cutoff = (now_dt - timedelta(seconds=window_seconds)).isoformat()
    try:
        rows = (
            admin.table("risk_events")
            .select("id,points,reason_code,created_at")
            .eq("account_id", account_id)
            .gte("created_at", cutoff)
            .order("created_at", desc=True)
            .limit(40)
            .execute()
            .data
            or []
        )
        return [r for r in rows if r.get("reason_code") in reason_codes]
    except Exception:
        return []


def record_wrong_password_signal(admin, user_id: str | None, source_id: str, now: datetime | None = None) -> dict:
    """
    Wrong password contributes +1, strictly capped at +10 per account per rolling hour
    so strangers cannot weaponize password guessing to trigger a critical 3h lockdown.
    """
    if not user_id:
        return {"duplicate": False, "delta": 0.0, "lockdown_created": False}
    now_dt = get_utc_now(now)
    recent = _count_recent_events(admin, user_id, ("WRONG_PASSWORD",), 3600, now_dt)
    used_pts = sum(max(0.0, float(r.get("points") or 0.0)) for r in recent)
    remaining = max(0.0, float(Config.RISK_WRONG_PASSWORD_CAP_PER_HOUR) - used_pts)
    pts = min(float(Config.RISK_WRONG_PASSWORD_POINTS), remaining)
    return record_risk_event(
        admin=admin,
        account_id=user_id,
        source="auth",
        event_type="wrong_password",
        severity="low" if pts > 0 else "info",
        points=pts,
        reason_code="WRONG_PASSWORD",
        reason_label="Invalid password attempt" if pts > 0 else "Invalid password (hourly cap reached)",
        idempotency_key=f"auth_wrong_pw:{source_id}",
        now=now_dt,
    )


def _count_keystroke_streak_events(admin, account_id: str, now_dt: datetime) -> int:
    """
    Counts consecutive post-password keystroke failures within LOCKOUT_WINDOW_MINUTES,
    stopping at the most recent reset boundary (verified login or cleared/expired lockdown).
    """
    cutoff = (now_dt - timedelta(seconds=Config.LOCKOUT_WINDOW_MINUTES * 60)).isoformat()
    ks_codes = ("KEYSTROKE_FAIL", "KEYSTROKE_BURST_FAIL", "KEYSTROKE_ESCALATION_8")
    reset_codes = ("KEYSTROKE_LOGIN_VERIFIED", "LOCKDOWN_CLEARED_BY_USER", "RISK_LOCKDOWN_EXPIRED")
    try:
        rows = (
            admin.table("risk_events")
            .select("reason_code,created_at")
            .eq("account_id", account_id)
            .gte("created_at", cutoff)
            .order("created_at", desc=True)
            .limit(40)
            .execute()
            .data
            or []
        )
    except Exception:
        return 0

    streak = 0
    for row in rows:
        rc = str(row.get("reason_code") or "")
        if rc in reset_codes:
            break
        if rc in ks_codes:
            streak += 1
    return streak


def record_keystroke_failure_signal(
    admin,
    user_profile: dict,
    source_id: str,
    reason_code: str,
    ip: str = "unknown",
    device_class: str = "desktop",
    user_agent: str = "",
    now: datetime | None = None,
) -> dict:
    """
    Keystroke failure AFTER password passed:
    - Attempts 1..4 within 15m: +4
    - Attempts 5..8 within 15m: +6 each
    - 8th attempt in 15m adds +10 escalation bonus (+16 total on 8th failure)
    """
    now_dt = get_utc_now(now)
    user_id = user_profile["id"]
    attempt_num = _count_keystroke_streak_events(admin, user_id, now_dt) + 1

    if attempt_num >= 8:
        pts = float(Config.RISK_KEYSTROKE_BURST_5_TO_8_POINTS) + float(Config.RISK_KEYSTROKE_8TH_BONUS)
        ev_code = "KEYSTROKE_ESCALATION_8"
        label = f"Failed biometric burst (#{attempt_num} in 15m · escalation)"
        sev = "high"
    elif attempt_num >= 5:
        pts = float(Config.RISK_KEYSTROKE_BURST_5_TO_8_POINTS)
        ev_code = "KEYSTROKE_BURST_FAIL"
        label = f"Repeated failed biometric attempt (#{attempt_num} in 15m)"
        sev = "elevated"
    else:
        pts = float(Config.RISK_KEYSTROKE_FAIL_POINTS)
        ev_code = "KEYSTROKE_FAIL"
        label = "Failed biometric attempt"
        sev = "moderate"

    return record_risk_event(
        admin=admin,
        account_id=user_id,
        source="keystroke",
        event_type="biometric_failure",
        severity=sev,
        points=pts,
        reason_code=ev_code,
        reason_label=label,
        idempotency_key=f"keystroke_fail:{source_id}",
        metadata={"detailCode": reason_code, "attemptInWindow": attempt_num},
        now=now_dt,
        user_profile=user_profile,
        ip=ip,
        device_class=device_class,
        user_agent=user_agent,
    )


def record_keystroke_success_signal(admin, user_profile: dict, auth_event_id: str, now: datetime | None = None) -> dict:
    """
    Genuine Keystroke login recovery:
    -2 (keystroke verified) + -5 (complete login), idempotent per auth_event_id.
    """
    now_dt = get_utc_now(now)
    total_recovery = float(Config.RISK_RECOVERY_KEYSTROKE_VERIFIED) + float(Config.RISK_RECOVERY_LOGIN_COMPLETE)
    return record_risk_event(
        admin=admin,
        account_id=user_profile["id"],
        source="keystroke",
        event_type="biometric_verified",
        severity="info",
        points=total_recovery,
        reason_code="KEYSTROKE_LOGIN_VERIFIED",
        reason_label="Keystroke verified & login completed",
        idempotency_key=f"keystroke_ok:{auth_event_id}",
        now=now_dt,
        user_profile=user_profile,
    )


def record_otp_wrong_signal(
    admin,
    user_profile: dict,
    otp_id: str,
    ip: str = "unknown",
    device_class: str = "desktop",
    user_agent: str = "",
    now: datetime | None = None,
) -> dict:
    """Wrong OTP code after password passed adds +15 in lockstep with immediate short lockdown."""
    return record_risk_event(
        admin=admin,
        account_id=user_profile["id"],
        source="otp_zen",
        event_type="otp_wrong_code",
        severity="high",
        points=float(Config.RISK_OTP_WRONG_POINTS),
        reason_code="OTP_WRONG_CODE",
        reason_label="Incorrect OTP ZEN code entered",
        idempotency_key=f"otp_wrong:{otp_id}",
        now=get_utc_now(now),
        user_profile=user_profile,
        ip=ip,
        device_class=device_class,
        user_agent=user_agent,
    )


def record_otp_expired_signal(admin, user_id: str, otp_id: str, now: datetime | None = None) -> dict:
    """Expired OTP without entry adds +0 (logged safely without penalty)."""
    return record_risk_event(
        admin=admin,
        account_id=user_id,
        source="otp_zen",
        event_type="otp_expired",
        severity="info",
        points=float(Config.RISK_OTP_EXPIRED_POINTS),
        reason_code="OTP_EXPIRED",
        reason_label="OTP expired without entry",
        idempotency_key=f"otp_expired:{otp_id}",
        now=get_utc_now(now),
    )


def record_otp_success_signal(admin, user_profile: dict, otp_id: str, now: datetime | None = None) -> dict:
    """Genuine OTP ZEN login recovery: -3 (OTP verified) + -5 (complete login), idempotent per otp_id."""
    total_recovery = float(Config.RISK_RECOVERY_OTP_VERIFIED) + float(Config.RISK_RECOVERY_LOGIN_COMPLETE)
    return record_risk_event(
        admin=admin,
        account_id=user_profile["id"],
        source="otp_zen",
        event_type="otp_verified",
        severity="info",
        points=total_recovery,
        reason_code="OTP_LOGIN_VERIFIED",
        reason_label="OTP verified & login completed",
        idempotency_key=f"otp_ok:{otp_id}",
        now=get_utc_now(now),
        user_profile=user_profile,
    )


def record_clamav_scan_signal(
    admin,
    user_profile: dict,
    scan_id: str,
    outcome: str,
    threat_name: str | None = None,
    ip: str = "unknown",
    device_class: str = "desktop",
    now: datetime | None = None,
) -> dict:
    """
    ClamAV ledger signals:
    - 'malware': +30 (or +40 on repeat within 24h), marked serious_incident=True (quarantine included).
    - 'unavailable': +0 system-health event (never penalized as malware).
    - 'clean': -0.5 recovery, capped at -3.0 per rolling 24h.
    """
    now_dt = get_utc_now(now)
    user_id = user_profile["id"]

    if outcome == "malware":
        recent_mal = _count_recent_events(
            admin,
            user_id,
            ("CLAMAV_MALWARE_DETECTED", "CLAMAV_REPEAT_MALWARE_24H"),
            86400,
            now_dt,
        )
        is_repeat = len(recent_mal) >= 1
        pts = float(Config.RISK_CLAMAV_REPEAT_24H_POINTS if is_repeat else Config.RISK_CLAMAV_MALWARE_POINTS)
        return record_risk_event(
            admin=admin,
            account_id=user_id,
            source="clamav",
            event_type="malware_detected",
            severity="critical",
            points=pts,
            reason_code="CLAMAV_REPEAT_MALWARE_24H" if is_repeat else "CLAMAV_MALWARE_DETECTED",
            reason_label="Repeat malware upload quarantined" if is_repeat else "Malware blocked by ClamAV",
            idempotency_key=f"clamav:{scan_id}",
            metadata={"threatDetected": bool(threat_name), "quarantined": True},
            now=now_dt,
            is_serious_incident=True,
            user_profile=user_profile,
            ip=ip,
            device_class=device_class,
        )

    if outcome == "unavailable":
        return record_risk_event(
            admin=admin,
            account_id=user_id,
            source="clamav",
            event_type="scanner_unavailable",
            severity="info",
            points=float(Config.RISK_CLAMAV_UNAVAILABLE_POINTS),
            reason_code="CLAMAV_UNAVAILABLE",
            reason_label="ClamAV daemon unavailable (file held)",
            idempotency_key=f"clamav_health:{scan_id}",
            now=now_dt,
        )

    # Clean ClamAV scan (-0.5, daily cap -3.0)
    recent_clean = _count_recent_events(admin, user_id, ("CLAMAV_CLEAN_SCAN",), 86400, now_dt)
    used_clean = sum(abs(float(r.get("points") or 0.0)) for r in recent_clean)
    rem_clean = max(0.0, float(Config.RISK_RECOVERY_CLEAN_SCAN_DAILY_CAP) - used_clean)
    pts = -min(abs(float(Config.RISK_RECOVERY_CLEAN_SCAN)), rem_clean)
    return record_risk_event(
        admin=admin,
        account_id=user_id,
        source="clamav",
        event_type="clean_scan",
        severity="info",
        points=pts,
        reason_code="CLAMAV_CLEAN_SCAN",
        reason_label="Clean ClamAV scan verified",
        idempotency_key=f"clamav_clean:{scan_id}",
        now=now_dt,
    )


def record_abac_signal(
    admin,
    user_profile: dict,
    source_id: str,
    decision: str,
    reason_code: str,
    action: str = "view",
    is_foreign_target: bool = False,
    ip: str = "unknown",
    device_class: str = "desktop",
    now: datetime | None = None,
) -> dict:
    """
    ABAC & File Vault access signals:
    - Ordinary denials (file type / size quota) -> +0
    - Suspicious denials (Policy 05 unauthorized, foreign file access) -> +5..+12 + (+10 burst at 3+ in 10m)
    - Normal ALLOW access -> -0.5 (daily cap -3.0)
    """
    now_dt = get_utc_now(now)
    user_id = user_profile["id"]
    dec_upper = str(decision or "ALLOW").upper()
    rc_upper = str(reason_code or "").upper()

    if dec_upper == "ALLOW":
        recent_allow = _count_recent_events(admin, user_id, ("ABAC_ALLOW_NORMAL",), 86400, now_dt)
        used_allow = sum(abs(float(r.get("points") or 0.0)) for r in recent_allow)
        rem_allow = max(0.0, float(Config.RISK_RECOVERY_NORMAL_ACCESS_DAILY_CAP) - used_allow)
        pts = -min(abs(float(Config.RISK_RECOVERY_NORMAL_ACCESS)), rem_allow)
        return record_risk_event(
            admin=admin,
            account_id=user_id,
            source="abac",
            event_type="abac_allow",
            severity="info",
            points=pts,
            reason_code="ABAC_ALLOW_NORMAL",
            reason_label=f"Authorized Vault {action}",
            idempotency_key=f"abac:{source_id}",
            now=now_dt,
        )

    # Suspicious vs ordinary DENY classification
    suspicious_markers = (
        "OWNER_MISMATCH",
        "PRIMARY_VIEW_SUB_DENIED",
        "ADMIN_VIEW_ONLY_VAULT",
        "SUB_HIGH_RISK_IMPORT_BLOCKED",
        "DENY_ACTIVE_LOCKDOWN",
        "DENY_CRITICAL_RISK",
        "DENY_ROLE_RULE",
    )
    is_suspicious = is_foreign_target or any(m in rc_upper for m in suspicious_markers)

    if not is_suspicious:
        return record_risk_event(
            admin=admin,
            account_id=user_id,
            source="abac",
            event_type="abac_ordinary_deny",
            severity="info",
            points=float(Config.RISK_ABAC_ORDINARY_DENY_POINTS),
            reason_code="ABAC_ORDINARY_DENY",
            reason_label=f"File policy validation ({rc_upper or dec_upper})",
            idempotency_key=f"abac:{source_id}",
            now=now_dt,
        )

    suspicious_codes = (
        "ABAC_FOREIGN_FILE_ACCESS",
        "ABAC_REPEATED_DENY",
        "ABAC_UNAUTHORIZED_DENY",
        "ABAC_VIOLATION_BURST",
    )
    recent_susp = _count_recent_events(admin, user_id, suspicious_codes, 600, now_dt)
    count_in_10m = len(recent_susp) + 1

    if is_foreign_target or "OWNER_MISMATCH" in rc_upper:
        base_pts = float(Config.RISK_ABAC_FOREIGN_FILE_POINTS)
        ev_code = "ABAC_FOREIGN_FILE_ACCESS"
        label = "Unauthorized foreign account file access blocked"
    elif count_in_10m >= 2:
        base_pts = float(Config.RISK_ABAC_REPEATED_DENY_POINTS)
        ev_code = "ABAC_REPEATED_DENY"
        label = f"Repeated ABAC policy deny (#{count_in_10m} in 10m)"
    else:
        base_pts = float(Config.RISK_ABAC_SUSPICIOUS_BASE_POINTS)
        ev_code = "ABAC_UNAUTHORIZED_DENY"
        label = "Suspicious ABAC policy denial"

    burst_pts = float(Config.RISK_ABAC_BURST_BONUS) if count_in_10m == 3 else 0.0
    total_pts = base_pts + burst_pts
    if burst_pts > 0:
        ev_code = "ABAC_VIOLATION_BURST"
        label = "ABAC violation burst detected (3+ suspicious denies in 10m)"

    return record_risk_event(
        admin=admin,
        account_id=user_id,
        source="abac",
        event_type="abac_suspicious_deny",
        severity="high" if total_pts >= 12 else "elevated",
        points=total_pts,
        reason_code=ev_code,
        reason_label=label,
        idempotency_key=f"abac:{source_id}",
        metadata={"abacReason": rc_upper, "action": action, "in10mCount": count_in_10m},
        now=now_dt,
        user_profile=user_profile,
        ip=ip,
        device_class=device_class,
    )


def get_risk_summary_snapshot(
    admin,
    account_id: str | None,
    *,
    now: datetime | None = None,
    limit_events: int = 15,
    force_refresh: bool = False,
) -> dict[str, Any]:
    """
    Fast, read-cached, lazy-decaying risk summary for an account:
    - Applies lazy 24h idle decay & 7-day serious-incident floor decay on read.
    - Respects active critical lockdown precedence and versioned ETag freshness.
    """
    now_dt = get_utc_now(now)
    if not account_id or admin is None:
        return {
            "telemetryAvailable": False,
            "score": 0,
            "band": "LOW",
            "level": "Low",
            "version": 1,
            "delta": 0,
            "latestChange": None,
            "decision": "PENDING",
            "lockdown": None,
            "recentEvents": [],
            "signals": [],
            "updatedAt": now_dt.isoformat(),
        }

    now_mono = time.monotonic()
    if not force_refresh and now is None:
        with _CACHE_LOCK:
            cached = _RISK_SUMMARY_CACHE.get(account_id)
            if cached and cached[0] > now_mono:
                return cached[1]

    # Check active risk lockdown (triggers lazy expiry -> reset to 60 if elapsed)
    active_lock = get_active_risk_lockdown(admin, account_id, now=now_dt)

    is_real_sb = type(admin).__module__.startswith("supabase")

    def _db():
        return get_admin_client() if is_real_sb else admin

    def _q_score():
        return (
            _db().table("risk_scores")
            .select("*")
            .eq("account_id", account_id)
            .limit(1)
            .execute()
            .data
            or []
        )

    def _q_events():
        return (
            _db().table("risk_events")
            .select("id,source,event_type,severity,points,reason_code,reason_label,created_at")
            .eq("account_id", account_id)
            .order("created_at", desc=True)
            .limit(max(5, limit_events))
            .execute()
            .data
            or []
        )

    try:
        if is_real_sb:
            f_sc = _RISK_ENGINE_POOL.submit(_q_score)
            f_ev = _RISK_ENGINE_POOL.submit(_q_events)
            sc_rows = f_sc.result()
            ev_rows = f_ev.result()
        else:
            sc_rows = _q_score()
            ev_rows = _q_events()
    except Exception:
        return {
            "telemetryAvailable": False,
            "score": None,
            "band": "LOW",
            "level": "Unknown",
            "version": 1,
            "delta": 0,
            "latestChange": None,
            "decision": "PENDING",
            "lockdown": active_lock,
            "recentEvents": [],
            "signals": [],
            "updatedAt": now_dt.isoformat(),
        }

    sc = sc_rows[0] if sc_rows else {}
    raw_score = float(sc.get("score") or 0.0)
    malware_floor = _compute_decayed_malware_floor(
        float(sc.get("confirmed_malware_floor") or 0.0),
        _parse_iso(sc.get("malware_last_at")),
        now_dt,
    )
    last_decay_at = _parse_iso(sc.get("last_decay_at")) or _parse_iso(sc.get("last_event_at"))
    eff_score = _compute_idle_decayed_score(raw_score, malware_floor, last_decay_at, now_dt)

    # Persist lazy time decay smoothly when score decreased due to idle decay
    version = int(sc.get("version") or 1)
    if sc_rows and eff_score < raw_score - 0.01:
        version += 1
        try:
            admin.table("risk_scores").update(
                {
                    "score": eff_score,
                    "band": band_for_score(eff_score),
                    "version": version,
                    "confirmed_malware_floor": malware_floor,
                    "malware_last_at": now_dt.isoformat() if malware_floor > 0 and sc.get("malware_last_at") else sc.get("malware_last_at"),
                    "last_decay_at": now_dt.isoformat(),
                    "updated_at": now_dt.isoformat(),
                }
            ).eq("account_id", account_id).execute()
        except Exception:
            pass

    band = band_for_score(eff_score)
    level = band_to_display_level(band)
    if eff_score >= Config.RISK_DENY_MIN:
        decision = "DENY"
    elif eff_score >= Config.RISK_QUARANTINE_MIN:
        decision = "QUARANTINE"
    else:
        decision = "ALLOW"

    delta_val = float(sc.get("last_delta") or 0.0)
    latest_ev = ev_rows[0] if ev_rows else None
    latest_change = None
    if latest_ev or sc.get("last_reason_code"):
        ev_pts = float((latest_ev or {}).get("points") if latest_ev else delta_val)
        latest_change = {
            "delta": round(ev_pts, 2),
            "direction": "up" if ev_pts > 0 else ("down" if ev_pts < 0 else "flat"),
            "reasonCode": (latest_ev or {}).get("reason_code") or sc.get("last_reason_code"),
            "label": (latest_ev or {}).get("reason_label") or sc.get("last_reason_label") or "Status updated",
            "source": (latest_ev or {}).get("source") or "risk",
            "createdAt": (latest_ev or {}).get("created_at") or sc.get("last_event_at"),
        }

    serialized_events = [
        {
            "id": e.get("id"),
            "source": e.get("source"),
            "eventType": e.get("event_type"),
            "severity": e.get("severity"),
            "points": float(e.get("points") or 0.0),
            "reasonCode": e.get("reason_code"),
            "label": e.get("reason_label") or e.get("reason_code"),
            "createdAt": e.get("created_at"),
        }
        for e in ev_rows
    ]

    # Check both short and critical lockdown for complete view
    lock_info = active_lock or resolve_active_account_lock(admin, account_id, now=now_dt)

    payload = {
        "telemetryAvailable": True,
        "initialized": bool(sc_rows),
        "score": round(eff_score, 2),
        "scoreInt": int(round(eff_score)),
        "band": band,
        "level": level,
        "version": version,
        "delta": round(delta_val, 2),
        "latestChange": latest_change,
        "decision": decision,
        "confirmedMalwareFloor": malware_floor,
        "recoveryCap24h": float(Config.RISK_RECOVERY_CAP_24H),
        "recoveryUsed24h": float(sc.get("recovery_24h_used") or 0.0),
        "axes": _compute_triangle_axes(serialized_events, eff_score),
        "lockdown": lock_info,
        "recentEvents": serialized_events,
        "signals": [
            {
                "signal": e["reasonCode"],
                "points": e["points"],
                "detail": e["label"],
            }
            for e in serialized_events[:6]
        ],
        "thresholds": {
            "lowMax": 19,
            "moderateMax": 39,
            "elevatedMax": 59,
            "highMax": 79,
            "criticalMin": int(Config.RISK_CRITICAL_THRESHOLD),
        },
        "updatedAt": sc.get("updated_at") or now_dt.isoformat(),
    }

    if now is None:
        with _CACHE_LOCK:
            _RISK_SUMMARY_CACHE[account_id] = (now_mono + Config.RISK_SUMMARY_CACHE_TTL_SECONDS, payload)

    return payload


def _compute_triangle_axes(events: list[dict], total_score: float) -> dict[str, int]:
    """
    Derives the 3 Security Triangle dimensions (0-100) from real recent ledger categories:
    - identity: auth, keystroke, otp_zen positive pressures
    - vault: clamav, abac positive pressures
    - context: context & multi-signal correlation pressures
    """
    sums = {"identity": 0.0, "vault": 0.0, "context": 0.0}
    for ev in events:
        pts = max(0.0, float(ev.get("points") or 0.0))
        src = str(ev.get("source") or "").lower()
        if src in ("auth", "keystroke", "otp_zen", "lockdown"):
            sums["identity"] += pts
        elif src in ("clamav", "abac"):
            sums["vault"] += pts
        elif src in ("context", "correlation"):
            sums["context"] += pts

    # Keep triangle visually consistent with real risk pressure & total score
    if total_score <= 0:
        return {"identity": 0, "vault": 0, "context": 0}
    return {
        "identity": int(round(min(100.0, sums["identity"]))),
        "vault": int(round(min(100.0, sums["vault"]))),
        "context": int(round(min(100.0, sums["context"]))),
    }


def query_filtered_risk_events(
    admin,
    account_id: str,
    *,
    source: str | None = None,
    severity: str | None = None,
    date_range: str | None = None,
    query_text: str | None = None,
    page: int = 1,
    limit: int = 15,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Filters and paginates risk_events safely without transferring unbounded history."""
    now_dt = get_utc_now(now)
    q = (
        admin.table("risk_events")
        .select("id,source,event_type,severity,points,reason_code,reason_label,metadata,created_at")
        .eq("account_id", account_id)
    )

    if source and source.lower() != "all":
        q = q.eq("source", source.lower().strip())
    if severity and severity.lower() != "all":
        q = q.eq("severity", severity.lower().strip())

    days_map = {"24h": 1, "7d": 7, "30d": 30}
    if date_range and date_range.lower() in days_map:
        cutoff = (now_dt - timedelta(days=days_map[date_range.lower()])).isoformat()
        q = q.gte("created_at", cutoff)

    rows = q.order("created_at", desc=True).limit(200).execute().data or []

    needle = (query_text or "").strip().lower()
    if needle:
        rows = [
            r for r in rows
            if needle in str(r.get("reason_label") or "").lower()
            or needle in str(r.get("reason_code") or "").lower()
            or needle in str(r.get("source") or "").lower()
        ]

    total = len(rows)
    safe_limit = max(1, min(50, int(limit)))
    total_pages = max(1, (total + safe_limit - 1) // safe_limit)
    safe_page = max(1, min(total_pages, int(page)))
    offset = (safe_page - 1) * safe_limit
    slice_rows = rows[offset : offset + safe_limit]

    items = [
        {
            "id": e.get("id"),
            "source": e.get("source"),
            "eventType": e.get("event_type"),
            "severity": e.get("severity"),
            "points": float(e.get("points") or 0.0),
            "reasonCode": e.get("reason_code"),
            "label": e.get("reason_label") or e.get("reason_code"),
            "metadata": e.get("metadata") or {},
            "createdAt": e.get("created_at"),
        }
        for e in slice_rows
    ]
    return {
        "events": items,
        "total": total,
        "page": safe_page,
        "totalPages": total_pages,
        "limit": safe_limit,
    }


def get_managed_sub_accounts_risk(admin, parent_id: str, now: datetime | None = None) -> list[dict[str, Any]]:
    """Returns risk score + active lockdown posture for main account's own sub accounts only."""
    try:
        subs = (
            admin.table("profiles")
            .select("id,username,display_name,role,tier,enrollment_status")
            .eq("parent_id", parent_id)
            .execute()
            .data
            or []
        )
    except Exception:
        return []

    out = []
    for sub in subs:
        sid = sub.get("id")
        if not sid:
            continue
        snap = get_risk_summary_snapshot(admin, sid, now=now, limit_events=5)
        out.append(
            {
                "id": sid,
                "username": sub.get("username"),
                "displayName": sub.get("display_name") or "",
                "role": sub.get("role") or "USER",
                "score": snap.get("scoreInt", 0),
                "band": snap.get("band", "LOW"),
                "decision": snap.get("decision", "ALLOW"),
                "locked": bool((snap.get("lockdown") or {}).get("active")),
                "latestLabel": (snap.get("latestChange") or {}).get("label") or "No events yet",
            }
        )
    return out


def get_admin_risk_overview(admin, now: datetime | None = None) -> dict[str, Any]:
    """
    Server-enforced ADMIN system-wide anonymized risk summary:
    - Band distribution across accounts, active critical lockdowns, 24h correlations
    - Never exposes emails, usernames, raw IPs, keystrokes, or tokens
    """
    now_dt = get_utc_now(now)
    cutoff_24h = (now_dt - timedelta(hours=24)).isoformat()

    try:
        score_rows = admin.table("risk_scores").select("account_id,score,band,version,last_reason_code,updated_at").execute().data or []
    except Exception:
        score_rows = []
    try:
        lock_rows = admin.table("risk_lockdowns").select("id,account_id,status,locked_until").eq("status", "active").execute().data or []
    except Exception:
        lock_rows = []
    try:
        corr_rows = admin.table("risk_events").select("id,reason_code").eq("source", "correlation").gte("created_at", cutoff_24h).execute().data or []
    except Exception:
        corr_rows = []
    try:
        prof_rows = admin.table("profiles").select("id,role,account_type").execute().data or []
    except Exception:
        prof_rows = []

    prof_map = {str(p["id"]): p for p in prof_rows if p.get("id")}
    band_counts = {"LOW": 0, "MODERATE": 0, "ELEVATED": 0, "HIGH": 0, "CRITICAL": 0}
    elevated_entries = []

    for row in score_rows:
        sc_val = float(row.get("score") or 0.0)
        b = band_for_score(sc_val)
        band_counts[b] = band_counts.get(b, 0) + 1
        if sc_val >= 40:
            aid = str(row.get("account_id") or "")
            p = prof_map.get(aid) or {}
            elevated_entries.append(
                {
                    "accountTag": f"acct-{aid[:6]}" if aid else "acct",
                    "role": p.get("role") or "USER",
                    "accountType": p.get("account_type") or "main",
                    "score": int(round(sc_val)),
                    "band": b,
                    "lastReasonCode": row.get("last_reason_code") or "ELEVATED",
                    "updatedAt": row.get("updated_at"),
                }
            )

    active_critical = sum(
        1 for lr in lock_rows
        if (_parse_iso(lr.get("locked_until")) or now_dt) > now_dt
    )
    elevated_entries.sort(key=lambda x: x["score"], reverse=True)

    return {
        "totalTrackedAccounts": len(score_rows),
        "totalProfiles": len(prof_rows),
        "bandCounts": band_counts,
        "activeCriticalLockdowns": active_critical,
        "correlationsLast24h": len(corr_rows),
        "elevatedAccounts": elevated_entries[:12],
        "generatedAt": now_dt.isoformat(),
    }
