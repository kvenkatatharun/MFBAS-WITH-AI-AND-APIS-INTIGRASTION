"""
Policy 06: Real Dynamic Risk & Environment Scoring Engine
- Computes 0-100 risk score strictly from live Supabase user telemetry + request context
  (never uses random or hardcoded fake numbers)
- Missing telemetry falls back to Config.RISK_MISSING_DATA_ACTION ("pending_review" -> PENDING)
"""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import logging
import time

from config import Config
from services.risk_engine import get_risk_summary_snapshot
from services.supabase_client import get_admin_client

logger = logging.getLogger("mfbas.policy06_risk")
_RISK_QUERY_POOL = ThreadPoolExecutor(max_workers=6, thread_name_prefix="mfbas-risk")


def _score_to_level(score: int) -> str:
    if score >= Config.RISK_DENY_MIN:
        return "Critical"
    if score >= Config.RISK_QUARANTINE_MIN:
        return "High"
    if score > Config.RISK_LOW_MAX:
        return "Medium"
    return "Low"


def compute_user_risk_summary(
    *,
    admin,
    user: dict,
    auth_method: str = "keystroke",
    via_backup: bool = False,
    device_class: str = "desktop",
    content_flags: dict | None = None,
    prefetched_telemetry: dict | None = None,
) -> dict:
    """
    Aggregates real risk signals from Supabase:
      - Active or recent lockdowns (public.lockdowns)
      - Failed login attempts in last 24h / 15m (public.login_attempts)
      - Auth gateway (keystroke verified vs otp_zen vs backup email sign-in)
      - Device class (desktop / tablet / mobile)
      - Upload burst rate & prior quarantined/blocked uploads (public.import_jobs / quarantine_files / vault_audit)
      - File-level security flags (duplicate hash, PDF embedded files, encrypted archive)
    """
    now = datetime.now(timezone.utc)
    cutoff_24h = (now - timedelta(hours=24)).isoformat()
    cutoff_60s = (now - timedelta(seconds=60)).isoformat()

    user_id = user.get("id")
    if not user_id or admin is None:
        return {
            "telemetryAvailable": False,
            "score": None,
            "level": "Unknown",
            "decision": "PENDING" if Config.RISK_MISSING_DATA_ACTION == "pending_review" else "QUARANTINE",
            "signals": [
                {
                    "signal": "TELEMETRY_UNAVAILABLE",
                    "points": 0,
                    "detail": "Security telemetry context unavailable; review required before admission.",
                }
            ],
        }

    # Check persistent Risk Engine ledger first; add content flags cleanly without double-counting old logs
    persisted = None
    try:
        persisted = get_risk_summary_snapshot(admin, user_id, now=now)
    except Exception:
        persisted = None

    if persisted and persisted.get("initialized") and persisted.get("score") is not None:
        base_score = float(persisted["score"])
        signals = list(persisted.get("signals") or [])
        flags = content_flags or {}
        extra_pts = 0.0
        if flags.get("embedded_files"):
            extra_pts += 12
            signals.append({"signal": "PDF_EMBEDDED_FILES", "points": 12, "detail": "PDF contains embedded sub-attachments."})
        if flags.get("encrypted_entries"):
            extra_pts += 15
            signals.append({"signal": "ENCRYPTED_ARCHIVE_MEMBERS", "points": 15, "detail": "Archive contains encrypted entries unreadable to scanners."})
        if flags.get("is_duplicate"):
            extra_pts += 6
            signals.append({"signal": "DUPLICATE_SHA256", "points": 6, "detail": "Exact content duplicate of an existing vault file."})

        clamped = int(max(0, min(100, round(base_score + extra_pts))))
        level = _score_to_level(clamped)
        if clamped >= Config.RISK_DENY_MIN:
            decision = "DENY"
        elif clamped >= Config.RISK_QUARANTINE_MIN:
            decision = "QUARANTINE"
        else:
            decision = "ALLOW"

        return {
            "telemetryAvailable": True,
            "score": clamped,
            "level": level,
            "band": persisted.get("band"),
            "version": persisted.get("version"),
            "delta": persisted.get("delta"),
            "latestChange": persisted.get("latestChange"),
            "lockdown": persisted.get("lockdown"),
            "recentEvents": persisted.get("recentEvents") or [],
            "decision": decision,
            "signals": signals,
            "thresholds": {
                "lowMax": Config.RISK_LOW_MAX,
                "mediumMax": Config.RISK_MEDIUM_MAX,
                "quarantineMin": Config.RISK_QUARANTINE_MIN,
                "denyMin": Config.RISK_DENY_MIN,
            },
            "computedAt": now.isoformat(),
        }

    signals: list[dict] = []
    score = 0
    telemetry_errors = 0

    is_real_sb = type(admin).__module__.startswith("supabase")

    def _db():
        return get_admin_client() if is_real_sb else admin

    def _q_lockdowns():
        return (
            _db().table("lockdowns")
            .select("status,locked_until,started_at")
            .eq("user_id", user_id)
            .gte("started_at", cutoff_24h)
            .execute()
            .data
            or []
        )

    def _q_attempts():
        return (
            _db().table("login_attempts")
            .select("success")
            .eq("user_id", user_id)
            .eq("success", False)
            .gte("created_at", cutoff_24h)
            .limit(40)
            .execute()
            .data
            or []
        )

    def _q_jobs():
        return (
            _db().table("import_jobs")
            .select("id")
            .eq("owner_id", user_id)
            .gte("created_at", cutoff_60s)
            .limit(30)
            .execute()
            .data
            or []
        )

    def _q_quarantines():
        return (
            _db().table("quarantine_files")
            .select("id")
            .eq("owner_id", user_id)
            .gte("created_at", cutoff_24h)
            .limit(20)
            .execute()
            .data
            or []
        )

    if prefetched_telemetry is not None:
        lock_rows = prefetched_telemetry.get("lock_rows") or []
        attempts = prefetched_telemetry.get("attempts") or []
        recent_jobs = prefetched_telemetry.get("recent_jobs") or []
        q_rows = prefetched_telemetry.get("q_rows") or []
        telemetry_errors = int(prefetched_telemetry.get("errors") or 0)
    else:
        if is_real_sb:
            f_lock = _RISK_QUERY_POOL.submit(_q_lockdowns)
            f_att = _RISK_QUERY_POOL.submit(_q_attempts)
            f_jobs = _RISK_QUERY_POOL.submit(_q_jobs)
            f_q = _RISK_QUERY_POOL.submit(_q_quarantines)
            futures = (("lock", f_lock), ("att", f_att), ("jobs", f_jobs), ("q", f_q))
            resolved = {}
            for key, fut in futures:
                try:
                    resolved[key] = fut.result()
                except Exception:
                    resolved[key] = []
                    telemetry_errors += 1
            lock_rows = resolved["lock"]
            attempts = resolved["att"]
            recent_jobs = resolved["jobs"]
            q_rows = resolved["q"]
        else:
            lock_rows, attempts, recent_jobs, q_rows = [], [], [], []
            for name, fn in (("lock", _q_lockdowns), ("att", _q_attempts), ("jobs", _q_jobs), ("q", _q_quarantines)):
                try:
                    val = fn()
                    if name == "lock":
                        lock_rows = val
                    elif name == "att":
                        attempts = val
                    elif name == "jobs":
                        recent_jobs = val
                    else:
                        q_rows = val
                except Exception:
                    telemetry_errors += 1

    # 1) Lockdown check (active + recent 24h)
    active_lock = False
    for row in lock_rows:
        st = str(row.get("status") or "").lower()
        until_raw = row.get("locked_until")
        until_dt = None
        if until_raw:
            try:
                until_dt = datetime.fromisoformat(str(until_raw).replace("Z", "+00:00"))
            except ValueError:
                until_dt = None
        if st in ("active", "extended") and (until_dt is None or until_dt > now):
            active_lock = True
            break
    if active_lock:
        score += 65
        signals.append({"signal": "ACTIVE_LOCKDOWN", "points": 65, "detail": "Account currently under security lockdown."})
    elif lock_rows:
        score += 22
        signals.append({"signal": "RECENT_LOCKDOWN_24H", "points": 22, "detail": f"{len(lock_rows)} lockdown event(s) within 24h."})

    # 2) Failed login attempts in last 24h
    failed_count = sum(1 for a in attempts if not bool(a.get("success", False)))
    if failed_count > 0:
        pts = min(25, failed_count * 5)
        score += pts
        signals.append({"signal": "RECENT_FAILED_LOGINS", "points": pts, "detail": f"{failed_count} failed auth attempt(s) in past 24h."})

    # 3) Upload burst velocity + prior quarantined uploads
    if len(recent_jobs) >= Config.RISK_UPLOAD_BURST_PER_MIN:
        score += 25
        signals.append({"signal": "UPLOAD_BURST", "points": 25, "detail": f"Rapid upload burst ({len(recent_jobs)} jobs in 60s)."})
    if q_rows:
        pts = min(20, len(q_rows) * 10)
        score += pts
        signals.append({"signal": "PRIOR_QUARANTINE_24H", "points": pts, "detail": f"{len(q_rows)} file(s) quarantined in past 24h."})

    if telemetry_errors >= 3:
        return {
            "telemetryAvailable": False,
            "score": None,
            "level": "Unknown",
            "decision": "PENDING" if Config.RISK_MISSING_DATA_ACTION == "pending_review" else "QUARANTINE",
            "signals": [
                {
                    "signal": "TELEMETRY_QUERY_FAILED",
                    "points": 0,
                    "detail": "Unable to read security history tables; pending review enforced.",
                }
            ],
        }

    # 4) Session gateway / recovery / device telemetry
    if auth_method != "keystroke":
        score += 5
        signals.append({"signal": "OTP_GATEWAY_SESSION", "points": 5, "detail": "Signed in via OTP ZEN without live desktop keystroke template."})
    else:
        signals.append({"signal": "KEYSTROKE_BIOMETRIC_SESSION", "points": 0, "detail": "Desktop keystroke cadence verified."})

    if via_backup:
        score += 8
        signals.append({"signal": "BACKUP_RECOVERY_CHANNEL", "points": 8, "detail": "Active session authenticated via backup email."})

    d_cls = (device_class or "desktop").lower()
    if d_cls == "mobile":
        score += 8
        signals.append({"signal": "MOBILE_ENVIRONMENT", "points": 8, "detail": "Mobile device session telemetry (+8 baseline)."})
    elif d_cls == "tablet":
        score += 5
        signals.append({"signal": "TABLET_ENVIRONMENT", "points": 5, "detail": "Tablet device session telemetry (+5 baseline)."})

    # 5) Content signals forwarded from Policies 01-04
    flags = content_flags or {}
    if flags.get("embedded_files"):
        score += 12
        signals.append({"signal": "PDF_EMBEDDED_FILES", "points": 12, "detail": "PDF contains embedded sub-attachments."})
    if flags.get("encrypted_entries"):
        score += 15
        signals.append({"signal": "ENCRYPTED_ARCHIVE_MEMBERS", "points": 15, "detail": "Archive contains encrypted entries unreadable to scanners."})
    if flags.get("is_duplicate"):
        score += 6
        signals.append({"signal": "DUPLICATE_SHA256", "points": 6, "detail": "Exact content duplicate of an existing vault file."})

    clamped = max(0, min(100, score))
    level = _score_to_level(clamped)
    if clamped >= Config.RISK_DENY_MIN:
        decision = "DENY"
    elif clamped >= Config.RISK_QUARANTINE_MIN:
        decision = "QUARANTINE"
    else:
        decision = "ALLOW"

    return {
        "telemetryAvailable": True,
        "score": clamped,
        "level": level,
        "decision": decision,
        "signals": signals,
        "thresholds": {
            "lowMax": Config.RISK_LOW_MAX,
            "mediumMax": Config.RISK_MEDIUM_MAX,
            "quarantineMin": Config.RISK_QUARANTINE_MIN,
            "denyMin": Config.RISK_DENY_MIN,
        },
        "computedAt": now.isoformat(),
    }


def evaluate_risk_policy(
    *,
    admin,
    user: dict,
    auth_method: str = "keystroke",
    via_backup: bool = False,
    device_class: str = "desktop",
    content_flags: dict | None = None,
    prefetched_telemetry: dict | None = None,
) -> dict:
    """Evaluates Policy 06 dynamic environment risk using real Supabase session & file telemetry."""
    t0 = time.perf_counter()
    summary = compute_user_risk_summary(
        admin=admin,
        user=user,
        auth_method=auth_method,
        via_backup=via_backup,
        device_class=device_class,
        content_flags=content_flags,
        prefetched_telemetry=prefetched_telemetry,
    )

    if not summary.get("telemetryAvailable"):
        dec = summary["decision"]
        return {
            "policy_key": "policy_06_risk",
            "policy_number": 6,
            "title": "Risk & Environment Check",
            "status": "PENDING" if dec == "PENDING" else "FAIL",
            "decision": dec,
            "reason_code": "RISK_TELEMETRY_UNAVAILABLE",
            "reason": "Risk telemetry could not be verified; upload marked for review.",
            "details": summary,
            "duration_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        }

    score = int(summary["score"])
    level = summary["level"]
    dec = summary["decision"]
    status = "PASS" if dec == "ALLOW" else "FAIL"
    code = f"RISK_{level.upper()}"
    reason = f"Computed contextual risk score {score}/100 ({level})."

    return {
        "policy_key": "policy_06_risk",
        "policy_number": 6,
        "title": "Risk & Environment Check",
        "status": status,
        "decision": dec,
        "reason_code": code,
        "reason": reason,
        "details": summary,
        "duration_ms": round((time.perf_counter() - t0) * 1000.0, 2),
    }
