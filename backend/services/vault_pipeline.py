"""
MFBAS File Vault & ABAC 6-Policy Background Verification Pipeline
Runs staged verification asynchronously via ThreadPoolExecutor (non-blocking API responses):
  select_file -> import_source -> abac_start -> metadata ->
  Policy 01 (File Type) -> Policy 03 (Size & Quota) -> Policy 04 (Integrity) ->
  Policy 02 (ClamAV INSTREAM) -> Policy 05 (ABAC Ownership) -> Policy 06 (Risk Score) ->
  FINAL DECISION (ALLOW | DENY | QUARANTINE | PENDING)

Security guarantees:
- QUARANTINED items are moved immediately to private 'quarantine' Storage and isolated from File Vault
- DENIED items are deleted from staging cleanly with zero vault insertion
- PENDING items (e.g. ClamAV unavailable with CLAMAV_DOWN_ACTION=pending) are NEVER allowed into File Vault
- Only ALLOW items can be committed into public.vault_files + private 'vault' Storage
"""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import logging
import os
import threading
import time
import uuid

from config import Config
from services.import_sources import remove_staging_file
from services.policies import (
    evaluate_authorization,
    evaluate_content_integrity,
    evaluate_file_type,
    evaluate_malware_scan,
    evaluate_risk_policy,
    evaluate_size_and_quota,
)
from services.supabase_client import get_admin_client
from services.risk_context import evaluate_vault_context_and_correlations
from services.risk_engine import record_abac_signal, record_clamav_scan_signal
from services.vault_storage import get_storage_provider

logger = logging.getLogger("mfbas.vault_pipeline")

_PIPELINE_POOL = ThreadPoolExecutor(max_workers=4, thread_name_prefix="mfbas-vault-scan")
_VAULT_QUERY_POOL = ThreadPoolExecutor(max_workers=8, thread_name_prefix="mfbas-vault-q")
_STAGED_CACHE_LOCK = threading.Lock()
_VAULT_CACHE_LOCK = threading.Lock()
_VAULT_READ_CACHE: dict[tuple[str, str], tuple[float, object]] = {}
_POLICY_DEFS_CACHE: tuple[float, list[dict]] | None = None
_VAULT_CACHE_TTL = 15.0
_POLICY_DEFS_TTL = 60.0
_COMMIT_LOCKS_GUARD = threading.Lock()
_JOB_COMMIT_LOCKS: dict[str, threading.Lock] = {}
# Maps (owner_id, scan_result_id) -> {"staging_path": ..., "expires_at": ...} for ALLOW commit
_READY_STAGED_ITEMS: dict[tuple[str, str], dict] = {}


def get_cached_vault_read(user_id: str, cache_key: str):
    now = time.monotonic()
    with _VAULT_CACHE_LOCK:
        entry = _VAULT_READ_CACHE.get((user_id, cache_key))
        if not entry:
            return None
        expires_at, payload = entry
        if now >= expires_at:
            del _VAULT_READ_CACHE[(user_id, cache_key)]
            return None
        return payload


def set_cached_vault_read(user_id: str, cache_key: str, payload) -> None:
    expires_at = time.monotonic() + _VAULT_CACHE_TTL
    with _VAULT_CACHE_LOCK:
        now = time.monotonic()
        stale = [k for k, (exp, _) in _VAULT_READ_CACHE.items() if now >= exp]
        for k in stale:
            del _VAULT_READ_CACHE[k]
        _VAULT_READ_CACHE[(user_id, cache_key)] = (expires_at, payload)


def invalidate_user_vault_cache(user_id: str | None) -> None:
    if not user_id:
        return
    with _VAULT_CACHE_LOCK:
        keys = [k for k in _VAULT_READ_CACHE if k[0] == user_id]
        for k in keys:
            del _VAULT_READ_CACHE[k]


def get_cached_policy_defs():
    global _POLICY_DEFS_CACHE
    now = time.monotonic()
    with _VAULT_CACHE_LOCK:
        if _POLICY_DEFS_CACHE is not None and now < _POLICY_DEFS_CACHE[0]:
            return _POLICY_DEFS_CACHE[1]
    return None


def set_cached_policy_defs(defs: list[dict]) -> None:
    global _POLICY_DEFS_CACHE
    with _VAULT_CACHE_LOCK:
        _POLICY_DEFS_CACHE = (time.monotonic() + _POLICY_DEFS_TTL, defs)


def get_job_commit_lock(job_id: str) -> threading.Lock:
    """Returns a per-job lock so concurrent duplicate commit calls serialize cleanly."""
    with _COMMIT_LOCKS_GUARD:
        lock = _JOB_COMMIT_LOCKS.get(job_id)
        if lock is None:
            lock = threading.Lock()
            _JOB_COMMIT_LOCKS[job_id] = lock
        return lock

ORDERED_STAGE_KEYS = [
    "select_file",
    "import_source",
    "abac_start",
    "metadata",
    "policy_01_file_type",
    "policy_03_size_quota",
    "policy_04_content_integrity",
    "policy_02_malware",
    "policy_05_authorization",
    "policy_06_risk",
    "final_decision",
]


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _initial_stages(source: str) -> list[dict]:
    now_iso = _utc_now_iso()
    stages = []
    for key in ORDERED_STAGE_KEYS:
        if key in ("select_file", "import_source"):
            stages.append({"key": key, "status": "DONE", "at": now_iso, "detail": f"Staged via {source}"})
        else:
            stages.append({"key": key, "status": "PENDING", "at": None, "detail": None})
    return stages


def _mark_stage(stages: list[dict], stage_key: str, status: str, detail: str | None = None) -> None:
    now_iso = _utc_now_iso()
    for entry in stages:
        if entry["key"] == stage_key:
            entry["status"] = status
            entry["at"] = now_iso
            entry["detail"] = detail
            return


def _combine_decisions(policy_results: list[dict]) -> str:
    """
    Combines decisions strictly by fail-safe priority:
      QUARANTINE > DENY > PENDING > ALLOW
    An evaluation MUST have all active checks explicitly ALLOW to pass.
    """
    decisions = [p.get("decision", "DENY") for p in policy_results]
    if "QUARANTINE" in decisions:
        return "QUARANTINE"
    if "DENY" in decisions:
        return "DENY"
    if "PENDING" in decisions:
        return "PENDING"
    if policy_results and all(d == "ALLOW" for d in decisions):
        return "ALLOW"
    return "DENY"


def write_vault_audit(
    admin,
    *,
    user_id: str | None,
    action: str,
    target_type: str,
    target_id: str | None = None,
    decision: str | None = None,
    reason_code: str | None = None,
    ip: str | None = None,
    device_class: str | None = None,
    metadata: dict | None = None,
) -> None:
    try:
        admin.table("vault_audit").insert(
            {
                "id": str(uuid.uuid4()),
                "user_id": user_id,
                "actor_id": user_id,
                "action": action,
                "target_type": target_type,
                "target_id": target_id,
                "decision": decision,
                "reason_code": reason_code,
                "ip": ip,
                "device_class": device_class,
                "metadata": metadata or {},
            }
        ).execute()
    except Exception as exc:
        logger.warning(f"vault_audit_write_failed action={action} err={type(exc).__name__}")


def cleanup_ready_staged_item(owner_id: str, scan_result_id: str) -> str | None:
    with _STAGED_CACHE_LOCK:
        entry = _READY_STAGED_ITEMS.pop((owner_id, scan_result_id), None)
    return entry.get("staging_path") if entry else None


def pop_ready_staged_item(owner_id: str, scan_result_id: str) -> dict | None:
    now = time.time()
    with _STAGED_CACHE_LOCK:
        expired = [k for k, v in _READY_STAGED_ITEMS.items() if v.get("expires_at", 0) < now]
        for k in expired:
            entry = _READY_STAGED_ITEMS.pop(k, None)
            if entry:
                remove_staging_file(entry.get("staging_path"))
        return _READY_STAGED_ITEMS.pop((owner_id, scan_result_id), None)


def peek_ready_staged_item(owner_id: str, scan_result_id: str) -> dict | None:
    """Reads cached staged metadata without discarding it, preserving safe retry on commit errors."""
    now = time.time()
    with _STAGED_CACHE_LOCK:
        expired = [k for k, v in _READY_STAGED_ITEMS.items() if v.get("expires_at", 0) < now]
        for k in expired:
            entry = _READY_STAGED_ITEMS.pop(k, None)
            if entry:
                remove_staging_file(entry.get("staging_path"))
        entry = _READY_STAGED_ITEMS.get((owner_id, scan_result_id))
        if not entry:
            return None
        path = entry.get("staging_path")
        if not path or not os.path.isfile(path):
            _READY_STAGED_ITEMS.pop((owner_id, scan_result_id), None)
            return None
        return dict(entry)


def consume_ready_staged_item(owner_id: str, scan_result_id: str) -> None:
    """Removes staged entry and deletes temporary disk file only after durable vault commit."""
    with _STAGED_CACHE_LOCK:
        entry = _READY_STAGED_ITEMS.pop((owner_id, scan_result_id), None)
    if entry:
        remove_staging_file(entry.get("staging_path"))


def _persist_quarantine(
    admin,
    *,
    owner_id: str,
    scan_result_id: str,
    staged: dict,
    detected_mime: str,
    reason_code: str,
    reason: str,
    threat_name: str | None = None,
) -> str | None:
    storage_key = f"{owner_id}/q_{uuid.uuid4().hex}_{staged['sanitized_name'][:48]}"
    provider = get_storage_provider(admin)
    stored_path = None
    try:
        provider.save_file(
            Config.QUARANTINE_BUCKET,
            storage_key,
            staged["staging_path"],
            detected_mime or staged["claimed_mime"],
        )
        stored_path = storage_key
    except Exception as exc:
        logger.warning(f"quarantine_storage_save_failed reason={type(exc).__name__}")

    try:
        admin.table("quarantine_files").insert(
            {
                "id": str(uuid.uuid4()),
                "owner_id": owner_id,
                "scan_result_id": scan_result_id,
                "original_name": staged["original_name"],
                "mime_type": detected_mime or staged["claimed_mime"],
                "size_bytes": staged["size_bytes"],
                "sha256": staged["sha256"],
                "quarantine_bucket": Config.QUARANTINE_BUCKET,
                "quarantine_path": stored_path,
                "reason_code": reason_code,
                "reason": reason,
                "threat_name": threat_name,
                "status": "quarantined",
            }
        ).execute()
    except Exception as exc:
        logger.warning(f"quarantine_row_insert_failed reason={type(exc).__name__}")
    return stored_path


def _update_scan_row(admin, scan_id: str, fields: dict) -> None:
    fields["updated_at"] = _utc_now_iso()
    try:
        admin.table("file_scan_results").update(fields).eq("id", scan_id).execute()
    except Exception as exc:
        logger.warning(f"scan_row_update_failed scan={scan_id} err={type(exc).__name__}")


def _prefetch_batch_context(admin, owner_id: str) -> dict:
    """
    Fetches user vault quota usage, SHA-256 duplicate map, and risk telemetry in parallel
    once per import job instead of repeating Supabase queries across files/policies.
    """
    from datetime import timedelta

    now = datetime.now(timezone.utc)
    cutoff_24h = (now - timedelta(hours=24)).isoformat()
    cutoff_60s = (now - timedelta(seconds=60)).isoformat()
    is_real_sb = type(admin).__module__.startswith("supabase")

    def _db():
        return get_admin_client() if is_real_sb else admin

    def _q_vault_meta():
        try:
            return (
                _db().table("vault_files")
                .select("id,sha256,size_bytes")
                .eq("owner_id", owner_id)
                .eq("status", "ALLOWED")
                .execute()
                .data
                or []
            )
        except Exception:
            return []

    def _q_lockdowns():
        return (
            _db().table("lockdowns")
            .select("status,locked_until,started_at")
            .eq("user_id", owner_id)
            .gte("started_at", cutoff_24h)
            .execute()
            .data
            or []
        )

    def _q_attempts():
        return (
            _db().table("login_attempts")
            .select("success")
            .eq("user_id", owner_id)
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
            .eq("owner_id", owner_id)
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
            .eq("owner_id", owner_id)
            .gte("created_at", cutoff_24h)
            .limit(20)
            .execute()
            .data
            or []
        )

    if is_real_sb:
        f_v = _VAULT_QUERY_POOL.submit(_q_vault_meta)
        f_l = _VAULT_QUERY_POOL.submit(_q_lockdowns)
        f_a = _VAULT_QUERY_POOL.submit(_q_attempts)
        f_j = _VAULT_QUERY_POOL.submit(_q_jobs)
        f_q = _VAULT_QUERY_POOL.submit(_q_quarantines)
        vault_rows = f_v.result()
        telemetry_errors = 0
        lock_rows, attempts, recent_jobs, q_rows = [], [], [], []
        for target, fut in (("lock", f_l), ("att", f_a), ("jobs", f_j), ("q", f_q)):
            try:
                val = fut.result()
                if target == "lock":
                    lock_rows = val
                elif target == "att":
                    attempts = val
                elif target == "jobs":
                    recent_jobs = val
                else:
                    q_rows = val
            except Exception:
                telemetry_errors += 1
    else:
        vault_rows = _q_vault_meta()
        telemetry_errors = 0
        lock_rows, attempts, recent_jobs, q_rows = [], [], [], []
        for target, fn in (("lock", _q_lockdowns), ("att", _q_attempts), ("jobs", _q_jobs), ("q", _q_quarantines)):
            try:
                val = fn()
                if target == "lock":
                    lock_rows = val
                elif target == "att":
                    attempts = val
                elif target == "jobs":
                    recent_jobs = val
                else:
                    q_rows = val
            except Exception:
                telemetry_errors += 1

    used_bytes = sum(int(r.get("size_bytes") or 0) for r in vault_rows)
    sha_map = {}
    for r in vault_rows:
        sh = r.get("sha256")
        if sh and sh not in sha_map:
            sha_map[sh] = r.get("id")

    return {
        "used_bytes": used_bytes,
        "sha_map": sha_map,
        "telemetry": {
            "lock_rows": lock_rows,
            "attempts": attempts,
            "recent_jobs": recent_jobs,
            "q_rows": q_rows,
            "errors": telemetry_errors,
        },
    }


def _evaluate_single_staged_file(
    *,
    admin,
    job_id: str,
    scan_id: str,
    user: dict,
    staged: dict,
    batch_bytes: int,
    projected_extra_bytes: int,
    auth_method: str,
    via_backup: bool,
    device_class: str,
    client_ip: str,
    batch_ctx: dict | None = None,
) -> dict:
    owner_id = user["id"]
    stages = _initial_stages(staged["source"])
    policies: list[dict] = []

    _mark_stage(stages, "abac_start", "DONE", "ABAC Policy Engine started")
    _mark_stage(
        stages,
        "metadata",
        "DONE",
        f"{staged['original_name']} ({staged['size_bytes']} B)",
    )

    # Policy 01: File Type, Extension, Magic Bytes, Double-Ext & SVG Sanitizer
    p1 = evaluate_file_type(
        original_name=staged["original_name"],
        extension=staged["extension"],
        claimed_mime=staged["claimed_mime"],
        staging_path=staged["staging_path"],
    )
    policies.append(p1)
    _mark_stage(stages, "policy_01_file_type", p1["status"], p1["reason_code"])
    detected_mime = p1["details"].get("detected_mime") or staged["claimed_mime"]
    category = p1["details"].get("category") or "files"

    # Policy 03: Size, Quota, Disk & Archive Bomb Limits (reuses prefetched used_bytes when available)
    used_override = batch_ctx.get("used_bytes") if batch_ctx else None
    p3 = evaluate_size_and_quota(
        admin=admin,
        owner_id=owner_id,
        staging_path=staged["staging_path"],
        size_bytes=staged["size_bytes"],
        extension=staged["extension"],
        batch_bytes=batch_bytes,
        projected_extra_bytes=projected_extra_bytes,
        used_bytes_override=used_override,
    )
    policies.append(p3)
    _mark_stage(stages, "policy_03_size_quota", p3["status"], p3["reason_code"])

    # Policy 04: Content Integrity (Pillow/PDF/OOXML/OLE macros/ZIP traversal/duplicates)
    dup_kwargs = {}
    if batch_ctx is not None:
        dup_kwargs["duplicate_override"] = (batch_ctx.get("sha_map") or {}).get(staged["sha256"])
    p4 = evaluate_content_integrity(
        admin=admin,
        owner_id=owner_id,
        staging_path=staged["staging_path"],
        extension=staged["extension"],
        sha256_hex=staged["sha256"],
        **dup_kwargs,
    )
    policies.append(p4)
    _mark_stage(stages, "policy_04_content_integrity", p4["status"], p4["reason_code"])

    # Policy 02: ClamAV INSTREAM Malware Scan (NEVER skipped; scans every file directly via socket)
    p2 = evaluate_malware_scan(staging_path=staged["staging_path"])
    policies.append(p2)
    _mark_stage(stages, "policy_02_malware", p2["status"], p2["reason_code"])

    p2_meta = p2.get("details") or {}
    p2_rc = str(p2.get("reason_code") or "")
    p2_clam_st = str(p2_meta.get("clamav_status") or "").upper()
    if p2_rc == "MALWARE_DETECTED":
        record_clamav_scan_signal(
            admin,
            user,
            scan_id=scan_id,
            outcome="malware",
            threat_name=p2_meta.get("threat"),
            ip=client_ip,
            device_class=device_class,
        )
    elif p2_clam_st == "UNAVAILABLE" or p2_rc in ("SCANNER_UNAVAILABLE", "SCAN_TIMEOUT", "SCAN_ERROR"):
        # Scanner unavailability is a system health event (+0 risk, never penalized as malware)
        record_clamav_scan_signal(
            admin,
            user,
            scan_id=scan_id,
            outcome="unavailable",
            ip=client_ip,
            device_class=device_class,
        )
    else:
        record_clamav_scan_signal(
            admin,
            user,
            scan_id=scan_id,
            outcome="clean",
            ip=client_ip,
            device_class=device_class,
        )

    # Policy 06: Contextual Real Risk Evaluation (reuses parallel batch telemetry when available)
    p4_details = p4.get("details") or {}
    p6 = evaluate_risk_policy(
        admin=admin,
        user=user,
        auth_method=auth_method,
        via_backup=via_backup,
        device_class=device_class,
        content_flags={
            "is_duplicate": p4_details.get("is_duplicate"),
            "embedded_files": p4_details.get("embedded_files"),
            "encrypted_entries": p4_details.get("encrypted_entries"),
        },
        prefetched_telemetry=batch_ctx.get("telemetry") if batch_ctx else None,
    )
    risk_score = int(p6["details"].get("score") or 0) if p6["details"].get("telemetryAvailable") else 50
    risk_level = str(p6["details"].get("level") or "Unknown")

    # Policy 05: Session Ownership & Role ABAC
    p5 = evaluate_authorization(
        {
            "userId": owner_id,
            "role": user.get("role", "USER"),
            "accountType": user.get("account_type", "main"),
            "parentId": user.get("parent_id"),
            "ownerId": owner_id,
            "action": "import",
            "resourceType": "vault_file",
            "activeLockdown": any(
                s.get("signal") == "ACTIVE_LOCKDOWN" for s in (p6["details"].get("signals") or [])
            ),
            "riskScore": risk_score,
        }
    )
    policies.append(p5)
    policies.append(p6)
    _mark_stage(stages, "policy_05_authorization", p5["status"], p5["reason_code"])
    _mark_stage(stages, "policy_06_risk", p6["status"], p6["reason_code"])

    overall = _combine_decisions(policies)
    _mark_stage(stages, "final_decision", "DONE", overall)

    if overall == "ALLOW":
        record_abac_signal(
            admin,
            user,
            source_id=f"scan_allow:{scan_id}",
            decision="ALLOW",
            reason_code="ALL_POLICIES_PASSED",
            action="import",
            ip=client_ip,
            device_class=device_class,
        )
    elif p5.get("decision") == "DENY":
        record_abac_signal(
            admin,
            user,
            source_id=f"scan_p5:{scan_id}",
            decision="DENY",
            reason_code=p5.get("reason_code") or "DENY_ROLE_RULE",
            action="import",
            ip=client_ip,
            device_class=device_class,
        )
    elif p1.get("decision") == "DENY" or p3.get("decision") == "DENY":
        ord_rc = p1.get("reason_code") if p1.get("decision") == "DENY" else p3.get("reason_code")
        record_abac_signal(
            admin,
            user,
            source_id=f"scan_ord:{scan_id}",
            decision="DENY",
            reason_code=ord_rc or "ORDINARY_DENY",
            action="import",
            ip=client_ip,
            device_class=device_class,
        )

    # Phase C: evaluate malware->repeat-upload (+15), repeated-ABAC->suspicious-access (+10), and 0-pt file metadata
    evaluate_vault_context_and_correlations(
        admin,
        user,
        scan_id=scan_id,
        outcome=overall,
        file_size=int(staged.get("size_bytes") or 0),
        category=category,
        is_suspicious_abac=(p5.get("decision") == "DENY"),
        ip=client_ip,
        device_class=device_class,
    )

    p2_details = p2.get("details") or {}
    scan_patch = {
        "mime_type": detected_mime,
        "overall_decision": overall,
        "current_stage": "final_decision",
        "stages": stages,
        "policies": policies,
        "clamav_status": p2_details.get("clamav_status"),
        "clamav_version": p2_details.get("clamav_version"),
        "clamav_db_date": p2_details.get("clamav_db_date"),
        "clamav_threat": p2_details.get("threat"),
        "risk_score": risk_score,
        "risk_level": risk_level,
        "risk_breakdown": p6["details"].get("signals") or [],
    }
    _update_scan_row(admin, scan_id, scan_patch)
    invalidate_user_vault_cache(owner_id)

    # Enforce strict post-decision staging lifecycle
    failing_reasons = [p for p in policies if p["decision"] in ("QUARANTINE", "DENY", "PENDING")]
    primary_fail = failing_reasons[0] if failing_reasons else None

    if overall == "QUARANTINE":
        _persist_quarantine(
            admin,
            owner_id=owner_id,
            scan_result_id=scan_id,
            staged=staged,
            detected_mime=detected_mime,
            reason_code=primary_fail["reason_code"] if primary_fail else "QUARANTINED",
            reason=primary_fail["reason"] if primary_fail else "Quarantined by ABAC policy.",
            threat_name=p2_details.get("threat"),
        )
        remove_staging_file(staged["staging_path"])
        write_vault_audit(
            admin,
            user_id=owner_id,
            action="FILE_QUARANTINED",
            target_type="scan_result",
            target_id=scan_id,
            decision="QUARANTINE",
            reason_code=primary_fail["reason_code"] if primary_fail else "QUARANTINED",
            ip=client_ip,
            device_class=device_class,
            metadata={"filename": staged["original_name"], "threat": p2_details.get("threat")},
        )
    elif overall == "ALLOW":
        with _STAGED_CACHE_LOCK:
            _READY_STAGED_ITEMS[(owner_id, scan_id)] = {
                **staged,
                "detected_mime": detected_mime,
                "category": category,
                "clamav_status": p2_details.get("clamav_status") or "CLEAN",
                "duplicate_of": p4_details.get("duplicate_of"),
                "risk_score": risk_score,
                "risk_level": risk_level,
                "policies": policies,
                "expires_at": time.time() + Config.VAULT_STAGING_TTL_SECONDS,
            }
        write_vault_audit(
            admin,
            user_id=owner_id,
            action="SCAN_ALLOWED",
            target_type="scan_result",
            target_id=scan_id,
            decision="ALLOW",
            reason_code="ALL_POLICIES_PASSED",
            ip=client_ip,
            device_class=device_class,
            metadata={"filename": staged["original_name"], "risk_score": risk_score},
        )
    else:
        # DENY or PENDING -> remove staging file so disallowed/unscanned bytes never persist
        remove_staging_file(staged["staging_path"])
        write_vault_audit(
            admin,
            user_id=owner_id,
            action="FILE_REJECTED" if overall == "DENY" else "FILE_PENDING_REVIEW",
            target_type="scan_result",
            target_id=scan_id,
            decision=overall,
            reason_code=primary_fail["reason_code"] if primary_fail else overall,
            ip=client_ip,
            device_class=device_class,
            metadata={"filename": staged["original_name"]},
        )

    return {
        "scan_id": scan_id,
        "overall_decision": overall,
        "category": category,
        "detected_mime": detected_mime,
        "risk_score": risk_score,
        "risk_level": risk_level,
    }


def _run_import_job_worker(
    *,
    job_id: str,
    scan_ids_and_staged: list[tuple[str, dict]],
    user: dict,
    batch_bytes: int,
    auth_method: str,
    via_backup: bool,
    device_class: str,
    client_ip: str,
    admin_client=None,
) -> None:
    admin = admin_client or get_admin_client()
    total_count = len(scan_ids_and_staged)
    try:
        # Prefetch batch context in parallel cleanly; only update job to 'processing' for multi-file batches
        batch_ctx = _prefetch_batch_context(admin, user["id"])
        if total_count > 1:
            admin.table("import_jobs").update(
                {"job_status": "processing", "current_stage": "scanning", "updated_at": _utc_now_iso()}
            ).eq("id", job_id).execute()

        completed = 0
        allowed_extra_bytes = 0
        for scan_id, staged in scan_ids_and_staged:
            outcome = _evaluate_single_staged_file(
                admin=admin,
                job_id=job_id,
                scan_id=scan_id,
                user=user,
                staged=staged,
                batch_bytes=batch_bytes,
                projected_extra_bytes=allowed_extra_bytes,
                auth_method=auth_method,
                via_backup=via_backup,
                device_class=device_class,
                client_ip=client_ip,
                batch_ctx=batch_ctx,
            )
            if outcome["overall_decision"] == "ALLOW":
                allowed_extra_bytes += int(staged.get("size_bytes") or 0)
            completed += 1
            if total_count > 1 and completed < total_count:
                admin.table("import_jobs").update(
                    {
                        "completed_files": completed,
                        "current_stage": f"scanned_{completed}_of_{total_count}",
                        "updated_at": _utc_now_iso(),
                    }
                ).eq("id", job_id).execute()

        admin.table("import_jobs").update(
            {
                "job_status": "completed",
                "current_stage": "final_decision",
                "completed_files": completed,
                "updated_at": _utc_now_iso(),
            }
        ).eq("id", job_id).execute()
        invalidate_user_vault_cache(user["id"])
    except Exception as exc:
        logger.error(f"vault_import_worker_failed job={job_id} err={type(exc).__name__}")
        for _, staged in scan_ids_and_staged:
            remove_staging_file(staged.get("staging_path"))
        try:
            admin.table("import_jobs").update(
                {"job_status": "failed", "current_stage": "error", "updated_at": _utc_now_iso()}
            ).eq("id", job_id).execute()
        except Exception:
            pass


def enqueue_import_job(
    *,
    admin,
    user: dict,
    staged_items: list[dict],
    source: str,
    auth_method: str,
    via_backup: bool,
    device_class: str,
    client_ip: str,
    run_inline: bool = False,
) -> dict:
    """Persists initial job + per-file rows in Supabase and dispatches 6-policy ThreadPool pipeline."""
    job_id = str(uuid.uuid4())
    owner_id = user["id"]
    batch_bytes = sum(int(item.get("size_bytes") or 0) for item in staged_items)

    scan_pairs: list[tuple[str, dict]] = []
    item_summaries = []
    scan_rows = []
    for idx, staged in enumerate(staged_items):
        scan_id = str(uuid.uuid4())
        item_key = f"item-{idx + 1}"
        staged["item_key"] = item_key
        scan_pairs.append((scan_id, staged))
        item_summaries.append({"scanId": scan_id, "itemKey": item_key, "filename": staged["original_name"], "sizeBytes": staged["size_bytes"]})
        scan_rows.append(
            {
                "id": scan_id,
                "job_id": job_id,
                "item_key": item_key,
                "owner_id": owner_id,
                "filename": staged["original_name"],
                "mime_type": staged["claimed_mime"],
                "size_bytes": staged["size_bytes"],
                "sha256": staged["sha256"],
                "overall_decision": "PENDING",
                "current_stage": "abac_start",
                "stages": _initial_stages(source),
                "policies": [],
            }
        )

    admin.table("import_jobs").insert(
        {
            "id": job_id,
            "owner_id": owner_id,
            "account_id": owner_id,
            "source": source,
            "total_files": len(staged_items),
            "completed_files": 0,
            "job_status": "pending",
            "current_stage": "queued",
            "items": item_summaries,
        }
    ).execute()

    if scan_rows:
        admin.table("file_scan_results").insert(scan_rows).execute()

    kwargs = {
        "job_id": job_id,
        "scan_ids_and_staged": scan_pairs,
        "user": user,
        "batch_bytes": batch_bytes,
        "auth_method": auth_method,
        "via_backup": via_backup,
        "device_class": device_class,
        "client_ip": client_ip,
    }
    if run_inline:
        _run_import_job_worker(**kwargs, admin_client=admin)
    else:
        _PIPELINE_POOL.submit(_run_import_job_worker, **kwargs)

    return {"jobId": job_id, "totalFiles": len(staged_items), "items": item_summaries}
