"""
File Vault & ABAC Policy Engine Routes (Phase A)
All routes enforce authenticated session identity (never trust client owner_id/role/decisions).
"""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import io
import logging
import secrets
from urllib.parse import quote
import uuid

from flask import Blueprint, current_app, g, jsonify, make_response, request, send_file

from config import Config
from extensions import limiter
from middleware.auth_required import auth_required
from services.device import classify_device
from services.import_sources import (
    DeviceImportSource,
    StagingError,
    cleanup_expired_staging_files,
    get_staging_dir,
    remove_staging_file,
)
from services.lockdown import serialize_lockdown_payload
from services.notify import run_mail_health_and_test
from services.risk_ai import explain_risk_posture
from services.risk_context import evaluate_vault_context_and_correlations, get_account_context_posture
from services.risk_engine import (
    get_admin_risk_overview,
    get_managed_sub_accounts_risk,
    get_risk_summary_snapshot,
    query_filtered_risk_events,
    record_abac_signal,
    resolve_active_account_lock,
)
from services.policies import (
    evaluate_authorization,
    format_bytes,
)
from services.policies.policy02_malware import get_scanner_health
from services.policies.policy03_size_quota import get_user_storage_usage
from services.policies.policy06_risk import compute_user_risk_summary
from services.supabase_client import classify_supabase_error, get_admin_client
from services.vault_pipeline import (
    cleanup_ready_staged_item,
    consume_ready_staged_item,
    enqueue_import_job,
    get_cached_policy_defs,
    get_cached_vault_read,
    get_job_commit_lock,
    invalidate_user_vault_cache,
    peek_ready_staged_item,
    set_cached_policy_defs,
    set_cached_vault_read,
    write_vault_audit,
)
from services.vault_storage import get_storage_provider

vault_bp = Blueprint("vault", __name__, url_prefix="/api")
logger = logging.getLogger("mfbas.vault")
_VAULT_ROUTE_POOL = ThreadPoolExecutor(max_workers=8, thread_name_prefix="mfbas-vault-rt")

_VAULT_LIST_COLS = (
    "id,owner_id,original_name,sanitized_name,extension,mime_type,category,"
    "size_bytes,sha256,duplicate_of,source,storage_provider,status,scan_status,"
    "risk_score,risk_level,policy_decision,account_type,created_at"
)
_ABAC_OVERVIEW_SCAN_COLS = (
    "id,job_id,item_key,filename,mime_type,size_bytes,sha256,"
    "overall_decision,current_stage,clamav_status,clamav_version,clamav_db_date,"
    "clamav_threat,risk_score,risk_level,committed,file_id,policies,created_at,updated_at"
)

DEFAULT_POLICY_DEFS = [
    {
        "policy_key": "policy_01_file_type",
        "policy_number": 1,
        "title": "File Type Validation",
        "description": "Validates extension, declared MIME, binary magic bytes, double extensions, and SVG hygiene.",
        "enabled": True,
        "priority": 1,
        "action_on_fail": "DENY",
    },
    {
        "policy_key": "policy_02_malware",
        "policy_number": 2,
        "title": "Malware Scan (ClamAV)",
        "description": "Streams file bytes to clamd INSTREAM; blocks or quarantines unscanned and infected payloads.",
        "enabled": True,
        "priority": 2,
        "action_on_fail": "QUARANTINE",
    },
    {
        "policy_key": "policy_03_size_quota",
        "policy_number": 3,
        "title": "File Size, Storage & Quota",
        "description": "Enforces per-file limits, account quota, free staging disk, and ZIP bomb archive bounds.",
        "enabled": True,
        "priority": 3,
        "action_on_fail": "DENY",
    },
    {
        "policy_key": "policy_04_content_integrity",
        "policy_number": 4,
        "title": "Content & Archive Integrity",
        "description": "Parses images, PDFs, Office documents, and archives for corruption, JS, VBA macros, traversal, and duplicates.",
        "enabled": True,
        "priority": 4,
        "action_on_fail": "QUARANTINE",
    },
    {
        "policy_key": "policy_05_authorization",
        "policy_number": 5,
        "title": "User / Role / Account ABAC",
        "description": "Evaluates authenticated Flask session attributes, role rules, and strict owner isolation.",
        "enabled": True,
        "priority": 5,
        "action_on_fail": "DENY",
    },
    {
        "policy_key": "policy_06_risk",
        "policy_number": 6,
        "title": "Risk & Environment Check",
        "description": "Computes live upload risk from active lockdowns, login failures, gateway, device class, and burst rate.",
        "enabled": True,
        "priority": 6,
        "action_on_fail": "QUARANTINE",
    },
]

_PREVIEWABLE_IMAGE_MIMES = {"image/png", "image/jpeg", "image/webp", "image/gif"}
_PREVIEWABLE_TEXT_MIMES = {"text/plain", "text/csv"}


def _error(status: int, code: str, message: str):
    return jsonify({"code": code, "message": message}), status


def _validate_uuid(raw_id: str) -> str | None:
    try:
        return str(uuid.UUID(str(raw_id)))
    except (ValueError, TypeError):
        return None


def _has_active_lockdown(admin, user_id: str):
    """Avoids redundant lockdowns DB query when @auth_required already verified clean status in parallel."""
    if getattr(g, "active_lockdown_verified", False):
        return None
    return resolve_active_account_lock(admin, user_id)


def _async_audit(admin, **kwargs) -> None:
    if type(admin).__module__.startswith("supabase"):
        _VAULT_ROUTE_POOL.submit(lambda: write_vault_audit(get_admin_client(), **kwargs))
    else:
        write_vault_audit(admin, **kwargs)


def _content_disposition_attachment(original_name: str, fallback_ascii: str) -> str:
    ascii_clean = "".join(ch if 32 <= ord(ch) < 127 and ch not in ('"', "\\", "/", ";") else "_" for ch in fallback_ascii)
    ascii_clean = ascii_clean.strip() or "download.bin"
    utf_name = quote(str(original_name or ascii_clean), safe="")
    return f'attachment; filename="{ascii_clean}"; filename*=UTF-8\'\'{utf_name}'


def _preview_kind(mime_type: str | None, ext: str | None) -> str:
    m = (mime_type or "").lower()
    e = (ext or "").lower()
    if m in _PREVIEWABLE_IMAGE_MIMES:
        return "image"
    if m == "application/pdf" or e == "pdf":
        return "pdf"
    if m in _PREVIEWABLE_TEXT_MIMES or e in ("txt", "csv"):
        return "text"
    return "none"


def _serialize_vault_file(row: dict, owner_username: str) -> dict:
    size_bytes = int(row.get("size_bytes") or 0)
    return {
        "id": row["id"],
        "originalName": row.get("original_name") or row.get("sanitized_name") or "file",
        "sanitizedName": row.get("sanitized_name") or "file",
        "extension": row.get("extension") or "",
        "mimeType": row.get("mime_type") or "application/octet-stream",
        "detectedMime": row.get("detected_mime"),
        "category": row.get("category") or "files",
        "sizeBytes": size_bytes,
        "sizeFormatted": format_bytes(size_bytes),
        "sha256": row.get("sha256"),
        "isDuplicate": bool(row.get("duplicate_of")),
        "duplicateOf": row.get("duplicate_of"),
        "source": row.get("source") or "device",
        "storageProvider": row.get("storage_provider") or Config.STORAGE_PROVIDER,
        "status": row.get("status") or "ALLOWED",
        "scanStatus": row.get("scan_status") or "CLEAN",
        "riskScore": int(row.get("risk_score") or 0),
        "riskLevel": row.get("risk_level") or "Low",
        "policyDecision": row.get("policy_decision") or "ALLOW",
        "accountType": row.get("account_type") or "main",
        "ownerUsername": owner_username,
        "previewType": _preview_kind(row.get("mime_type"), row.get("extension")),
        "createdAt": row.get("created_at"),
    }


def _serialize_scan_row(row: dict) -> dict:
    dec = row.get("overall_decision") or "PENDING"
    pols = row.get("policies") or []
    all_policies_pass = bool(pols) and all(
        p.get("decision") == "ALLOW" and p.get("status") == "PASS" for p in pols
    )
    return {
        "id": row["id"],
        "jobId": row.get("job_id"),
        "itemKey": row.get("item_key"),
        "filename": row.get("filename"),
        "mimeType": row.get("mime_type"),
        "sizeBytes": int(row.get("size_bytes") or 0),
        "sizeFormatted": format_bytes(int(row.get("size_bytes") or 0)),
        "sha256": row.get("sha256"),
        "overallDecision": dec,
        "currentStage": row.get("current_stage"),
        "stages": row.get("stages") or [],
        "policies": row.get("policies") or [],
        "clamavStatus": row.get("clamav_status"),
        "clamavVersion": row.get("clamav_version"),
        "clamavDbDate": row.get("clamav_db_date"),
        "clamavThreat": row.get("clamav_threat"),
        "riskScore": int(row.get("risk_score") or 0),
        "riskLevel": row.get("risk_level") or "Low",
        "riskBreakdown": row.get("risk_breakdown") or [],
        "committed": bool(row.get("committed", False)),
        "fileId": row.get("file_id"),
        "canCommit": dec == "ALLOW" and all_policies_pass and not bool(row.get("committed", False)),
        "createdAt": row.get("created_at"),
        "updatedAt": row.get("updated_at"),
    }


# ---------------------------------------------------------------------------
# Import / Scan Staging Workflow
# ---------------------------------------------------------------------------


@vault_bp.post("/files/import")
@auth_required()
@limiter.limit("30/hour")
def import_files_to_staging():
    """
    Streams multipart device/SSD files to private temporary staging and starts
    background 6-policy verification (never saves directly to File Vault).
    """
    user = g.current_user
    admin = get_admin_client()
    client_ip = (request.remote_addr or "").strip() or "unknown"
    device_class = classify_device(request)

    active_lockdown = _has_active_lockdown(admin, user["id"])
    if active_lockdown:
        return jsonify(serialize_lockdown_payload(active_lockdown)), 423

    files = request.files.getlist("files") or request.files.getlist("file")
    if not files:
        return _error(400, "NO_FILES", "Select at least one file to import into ABAC staging.")
    if len(files) > Config.VAULT_MAX_FILES_PER_IMPORT:
        return _error(
            400,
            "TOO_MANY_FILES",
            f"Select at most {Config.VAULT_MAX_FILES_PER_IMPORT} files per import batch.",
        )

    cleanup_expired_staging_files()
    staging_dir = get_staging_dir()
    source_impl = DeviceImportSource()
    staged_items: list[dict] = []
    running_bytes = 0

    try:
        for file_storage in files:
            staged = source_impl.fetch_stream(
                file_storage,
                staging_dir=staging_dir,
                max_bytes=Config.VAULT_MAX_FILE_BYTES,
            )
            running_bytes += int(staged["size_bytes"])
            if running_bytes > Config.VAULT_MAX_REQUEST_BYTES:
                remove_staging_file(staged.get("staging_path"))
                raise StagingError(
                    413,
                    "BATCH_SIZE_EXCEEDED",
                    f"Combined batch size exceeds {format_bytes(Config.VAULT_MAX_REQUEST_BYTES)}.",
                )
            staged_items.append(staged)
    except StagingError as stage_err:
        for item in staged_items:
            remove_staging_file(item.get("staging_path"))
        return _error(stage_err.status, stage_err.code, stage_err.message)
    except Exception as exc:
        for item in staged_items:
            remove_staging_file(item.get("staging_path"))
        logger.error(f"staging_stream_failed reason={type(exc).__name__}")
        return _error(500, "STAGING_FAILED", "Could not stage uploaded files safely.")

    try:
        job_info = enqueue_import_job(
            admin=admin,
            user=user,
            staged_items=staged_items,
            source="device",
            auth_method=getattr(g, "auth_method", "keystroke"),
            via_backup=bool(getattr(g, "signed_in_via_backup", False)),
            device_class=device_class,
            client_ip=client_ip,
            run_inline=bool(current_app.config.get("VAULT_RUN_INLINE", False)),
        )
        _async_audit(
            admin,
            user_id=user["id"],
            action="IMPORT_STAGED",
            target_type="import_job",
            target_id=job_info["jobId"],
            decision="PENDING",
            reason_code="STAGED_FOR_ABAC",
            ip=client_ip,
            device_class=device_class,
            metadata={"file_count": len(staged_items), "total_bytes": running_bytes},
        )
        invalidate_user_vault_cache(user["id"])
    except Exception as exc:
        for item in staged_items:
            remove_staging_file(item.get("staging_path"))
        status, code, msg = classify_supabase_error(exc, "IMPORT_FAILED", "Failed to start ABAC scan pipeline.")
        return _error(status, code, msg)

    return jsonify(
        {
            "message": f"Staged {len(staged_items)} file(s) for 6-policy ABAC & ClamAV verification.",
            "jobId": job_info["jobId"],
            "totalFiles": job_info["totalFiles"],
            "items": job_info["items"],
            "scannerHealth": get_scanner_health(),
        }
    ), 202


@vault_bp.get("/files/import/<job_id>/status")
@auth_required(require_csrf=False)
def get_import_job_status(job_id: str):
    valid_id = _validate_uuid(job_id)
    if not valid_id:
        return _error(404, "JOB_NOT_FOUND", "Import job not found.")

    user = g.current_user
    admin = get_admin_client()
    try:
        job_rows = (
            admin.table("import_jobs")
            .select("*")
            .eq("id", valid_id)
            .limit(1)
            .execute()
            .data
            or []
        )
    except Exception as exc:
        status, code, msg = classify_supabase_error(exc, "JOB_QUERY_FAILED", "Could not query import job.")
        return _error(status, code, msg)

    if not job_rows:
        return _error(404, "JOB_NOT_FOUND", "Import job not found.")

    job = job_rows[0]
    if job.get("owner_id") != user["id"]:
        return _error(404, "JOB_NOT_FOUND", "Import job not found.")

    scan_rows = (
        admin.table("file_scan_results")
        .select("*")
        .eq("job_id", valid_id)
        .eq("owner_id", user["id"])
        .order("item_key")
        .execute()
        .data
        or []
    )

    scans = [_serialize_scan_row(r) for r in scan_rows]
    return jsonify(
        {
            "jobId": job["id"],
            "source": job.get("source") or "device",
            "jobStatus": job.get("job_status") or "pending",
            "currentStage": job.get("current_stage") or "queued",
            "totalFiles": int(job.get("total_files") or len(scans)),
            "completedFiles": int(job.get("completed_files") or 0),
            "scans": scans,
            "scannerHealth": get_scanner_health(),
        }
    ), 200


@vault_bp.post("/files/import/<job_id>/commit")
@auth_required()
@limiter.limit("60/hour")
def commit_allowed_scans_to_vault(job_id: str):
    """
    Commits verified ALLOW scan items from staging into private Vault Storage.
    Strictly blocks QUARANTINE, DENY, or PENDING items from ever entering File Vault.
    """
    valid_id = _validate_uuid(job_id)
    if not valid_id:
        return _error(404, "JOB_NOT_FOUND", "Import job not found.")

    user = g.current_user
    admin = get_admin_client()
    client_ip = (request.remote_addr or "").strip() or "unknown"
    device_class = classify_device(request)
    body = request.get_json(silent=True) or {}
    requested_scan_ids = set(str(x) for x in (body.get("scanIds") or []) if _validate_uuid(x))

    try:
        with get_job_commit_lock(valid_id):
            job_rows = (
                admin.table("import_jobs")
                .select("*")
                .eq("id", valid_id)
                .limit(1)
                .execute()
                .data
                or []
            )
            if not job_rows or job_rows[0].get("owner_id") != user["id"]:
                return _error(404, "JOB_NOT_FOUND", "Import job not found.")

            scan_rows = (
                admin.table("file_scan_results")
                .select("*")
                .eq("job_id", valid_id)
                .eq("owner_id", user["id"])
                .execute()
                .data
                or []
            )
            if not scan_rows:
                return _error(404, "NO_SCANS", "No scan records found for this import job.")

            scoped_rows = [
                r for r in scan_rows
                if not requested_scan_ids or r["id"] in requested_scan_ids
            ]
            if not scoped_rows:
                return _error(400, "NOTHING_TO_COMMIT", "No matching scan items found in this import job.")

            already_committed_rows = [
                r for r in scoped_rows
                if r.get("overall_decision") == "ALLOW" and r.get("committed")
            ]
            candidates = [r for r in scoped_rows if not r.get("committed")]

            # Idempotent return if duplicate/retry request hits after ALLOW files were already saved
            if not candidates and already_committed_rows:
                existing_files = []
                for cr in already_committed_rows:
                    fid = cr.get("file_id")
                    if fid:
                        vrows = (
                            admin.table("vault_files")
                            .select("*")
                            .eq("id", fid)
                            .eq("owner_id", user["id"])
                            .limit(1)
                            .execute()
                            .data
                            or []
                        )
                        if vrows:
                            existing_files.append(_serialize_vault_file(vrows[0], user["username"]))
                return jsonify(
                    {
                        "message": "Verified files are already saved in your File Vault.",
                        "alreadyCommitted": True,
                        "files": existing_files,
                        "skipped": [],
                    }
                ), 200

            if not candidates:
                return _error(400, "NOTHING_TO_COMMIT", "All selected files were already committed or unavailable.")

            # Require overall ALLOW AND every evaluated policy PASS/ALLOW (never bypass failed/pending policies)
            def _is_fully_approved(scan_row: dict) -> bool:
                if scan_row.get("overall_decision") != "ALLOW":
                    return False
                pols = scan_row.get("policies") or []
                return bool(pols) and all(
                    p.get("decision") == "ALLOW" and p.get("status") == "PASS" for p in pols
                )

            allowed = [r for r in candidates if _is_fully_approved(r)]
            blocked = [r for r in candidates if not _is_fully_approved(r)]
            if requested_scan_ids and blocked and not allowed:
                return _error(
                    403,
                    "VAULT_NOT_ALLOWED",
                    "Only ALLOW files that pass all 6 ABAC & ClamAV policies can enter the File Vault.",
                )

            if not allowed:
                return _error(
                    403,
                    "VAULT_NOT_ALLOWED",
                    "No files passed all 6 ABAC & ClamAV verification policies.",
                )

            # Policy 05 double-check at commit time
            auth_check = evaluate_authorization(
                {
                    "userId": user["id"],
                    "role": user.get("role", "USER"),
                    "accountType": user.get("account_type", "main"),
                    "ownerId": user["id"],
                    "action": "import",
                    "resourceType": "vault_file",
                    "activeLockdown": bool(_has_active_lockdown(admin, user["id"])),
                }
            )
            if auth_check["decision"] != "ALLOW":
                return _error(403, auth_check["reason_code"], auth_check["reason"])

            provider = get_storage_provider(admin)
            committed_files = []
            skipped = []

            for row in allowed:
                scan_id = row["id"]
                staged = peek_ready_staged_item(user["id"], scan_id)
                if not staged:
                    skipped.append({"scanId": scan_id, "reason": "STAGING_EXPIRED"})
                    continue

                file_id = str(uuid.uuid4())
                object_key = f"{user['id']}/{file_id}_{staged['sanitized_name'][:64]}"
                saved_meta = None
                try:
                    saved_meta = provider.save_file(
                        Config.VAULT_BUCKET,
                        object_key,
                        staged["staging_path"],
                        staged["detected_mime"] or staged["claimed_mime"],
                    )
                    now_iso = datetime.now(timezone.utc).isoformat()
                    vault_row = {
                        "id": file_id,
                        "owner_id": user["id"],
                        "account_id": user["id"],
                        "account_type": user.get("account_type") or "main",
                        "original_name": staged["original_name"],
                        "sanitized_name": staged["sanitized_name"],
                        "extension": staged["extension"],
                        "mime_type": staged["detected_mime"] or staged["claimed_mime"],
                        "detected_mime": staged["detected_mime"],
                        "category": staged["category"],
                        "size_bytes": staged["size_bytes"],
                        "sha256": staged["sha256"],
                        "duplicate_of": staged.get("duplicate_of"),
                        "source": staged.get("source") or "device",
                        "storage_provider": saved_meta["provider"],
                        "storage_bucket": saved_meta["bucket"],
                        "storage_path": saved_meta["path"],
                        "status": "ALLOWED",
                        "scan_status": staged.get("clamav_status") or "CLEAN",
                        "risk_score": int(staged.get("risk_score") or 0),
                        "risk_level": staged.get("risk_level") or "Low",
                        "policy_decision": "ALLOW",
                        "policy_summary": {
                            p["policy_key"]: {"status": p["status"], "code": p["reason_code"]}
                            for p in (staged.get("policies") or [])
                        },
                        "created_at": now_iso,
                        "updated_at": now_iso,
                    }
                    admin.table("vault_files").insert(vault_row).execute()
                    admin.table("file_scan_results").update(
                        {"committed": True, "file_id": file_id, "updated_at": now_iso}
                    ).eq("id", scan_id).execute()

                    write_vault_audit(
                        admin,
                        user_id=user["id"],
                        action="VAULT_FILE_IMPORTED",
                        target_type="vault_file",
                        target_id=file_id,
                        decision="ALLOW",
                        reason_code="COMMITTED_TO_VAULT",
                        ip=client_ip,
                        device_class=device_class,
                        metadata={"filename": staged["original_name"], "sizeBytes": staged["size_bytes"]},
                    )
                    # Only remove temp staging file AFTER Storage + DB metadata commit succeed cleanly
                    consume_ready_staged_item(user["id"], scan_id)
                    committed_files.append(_serialize_vault_file(vault_row, user["username"]))
                except Exception as exc:
                    # Roll back Storage object if upload succeeded before DB insert/update failed (prevents orphans on retry)
                    if saved_meta is not None:
                        try:
                            provider.delete_files(saved_meta["bucket"], [saved_meta["path"]])
                        except Exception:
                            pass
                    logger.error(f"vault_commit_file_failed scan={scan_id} err={type(exc).__name__}")
                    skipped.append({"scanId": scan_id, "reason": type(exc).__name__})

            if not committed_files:
                only_expired = bool(skipped) and all(s["reason"] == "STAGING_EXPIRED" for s in skipped)
                if only_expired:
                    return _error(410, "STAGING_EXPIRED", "Staged files expired before commit. Please re-import.")
                return _error(
                    502,
                    "COMMIT_FAILED",
                    "Failed to save verified file(s) into private Vault storage. Safe to retry.",
                )

            invalidate_user_vault_cache(user["id"])
            return jsonify(
                {
                    "message": f"Imported {len(committed_files)} verified file(s) to File Vault.",
                    "alreadyCommitted": False,
                    "files": committed_files,
                    "skipped": skipped,
                }
            ), 201
    except Exception as exc:
        status, code, msg = classify_supabase_error(exc, "COMMIT_FAILED", "Could not verify or commit import job.")
        return _error(status, code, msg)


# ---------------------------------------------------------------------------
# File Vault Endpoints (List, Stats, Safe View/Preview, Download, Delete)
# ---------------------------------------------------------------------------


def _compute_vault_stats_payload(admin, owner_id: str, *, force_health: bool = False) -> dict:
    is_real_sb = type(admin).__module__.startswith("supabase")

    def _db():
        return get_admin_client() if is_real_sb else admin

    def _q_files():
        return (
            _db().table("vault_files")
            .select("category,size_bytes")
            .eq("owner_id", owner_id)
            .eq("status", "ALLOWED")
            .execute()
            .data
            or []
        )

    def _q_quarantined():
        return (
            _db().table("quarantine_files")
            .select("id")
            .eq("owner_id", owner_id)
            .eq("status", "quarantined")
            .execute()
            .data
            or []
        )

    if is_real_sb:
        f_files = _VAULT_ROUTE_POOL.submit(_q_files)
        f_quar = _VAULT_ROUTE_POOL.submit(_q_quarantined)
        f_health = _VAULT_ROUTE_POOL.submit(get_scanner_health, force_health)
        rows = f_files.result()
        q_rows = f_quar.result()
        health = f_health.result()
    else:
        rows = _q_files()
        q_rows = _q_quarantined()
        health = get_scanner_health(force=force_health)

    counts = {"images": 0, "pdf": 0, "docs": 0, "video": 0, "audio": 0, "files": 0}
    used_bytes = 0
    for r in rows:
        cat = str(r.get("category") or "files").lower()
        if cat in counts:
            counts[cat] += 1
        else:
            counts["files"] += 1
        used_bytes += int(r.get("size_bytes") or 0)

    quota = Config.VAULT_DEFAULT_QUOTA_BYTES
    remaining = max(0, quota - used_bytes)
    return {
        "totalFiles": len(rows),
        "images": counts["images"],
        "pdf": counts["pdf"],
        "docs": counts["docs"],
        "documents": counts["pdf"] + counts["docs"],
        "video": counts["video"],
        "audio": counts["audio"],
        "files": counts["files"],
        "storageUsedBytes": used_bytes,
        "storageUsedFormatted": format_bytes(used_bytes),
        "quotaBytes": quota,
        "quotaFormatted": format_bytes(quota),
        "quotaRemainingBytes": remaining,
        "quotaRemainingFormatted": format_bytes(remaining),
        "quarantinedCount": len(q_rows),
        "scannerHealth": health,
    }


@vault_bp.get("/files/stats")
@auth_required(require_csrf=False)
def get_vault_stats():
    user = g.current_user
    force_refresh = request.args.get("refresh") == "1"
    if not force_refresh:
        cached = get_cached_vault_read(user["id"], "stats")
        if cached is not None:
            return jsonify(cached), 200

    admin = get_admin_client()
    try:
        payload = _compute_vault_stats_payload(admin, user["id"], force_health=force_refresh)
    except Exception as exc:
        status, code, msg = classify_supabase_error(exc, "VAULT_STATS_FAILED", "Could not load vault statistics.")
        return _error(status, code, msg)

    set_cached_vault_read(user["id"], "stats", payload)
    return jsonify(payload), 200


def _query_vault_files_page(
    admin,
    user: dict,
    *,
    category: str = "all",
    search: str = "",
    sort_by: str = "date_desc",
    page: int = 1,
    limit: int = 20,
) -> dict:
    rows = (
        admin.table("vault_files")
        .select(_VAULT_LIST_COLS)
        .eq("owner_id", user["id"])
        .eq("status", "ALLOWED")
        .order("created_at", desc=True)
        .execute()
        .data
        or []
    )

    filtered = []
    for r in rows:
        if r.get("status") != "ALLOWED":
            continue
        if category != "all" and str(r.get("category") or "").lower() != category:
            continue
        if search:
            name_l = str(r.get("original_name") or "").lower()
            ext_l = str(r.get("extension") or "").lower()
            if search not in name_l and search not in ext_l:
                continue
        filtered.append(r)

    if sort_by == "date_asc":
        filtered.sort(key=lambda r: r.get("created_at") or "")
    elif sort_by == "name_asc":
        filtered.sort(key=lambda r: str(r.get("original_name") or "").lower())
    elif sort_by == "size_desc":
        filtered.sort(key=lambda r: int(r.get("size_bytes") or 0), reverse=True)
    elif sort_by == "risk_desc":
        filtered.sort(key=lambda r: int(r.get("risk_score") or 0), reverse=True)
    else:
        filtered.sort(key=lambda r: r.get("created_at") or "", reverse=True)

    total = len(filtered)
    start = (page - 1) * limit
    paged = filtered[start : start + limit]
    return {
        "files": [_serialize_vault_file(r, user["username"]) for r in paged],
        "total": total,
        "page": page,
        "limit": limit,
        "totalPages": max(1, (total + limit - 1) // limit),
    }


@vault_bp.get("/files")
@auth_required(require_csrf=False)
def list_vault_files():
    user = g.current_user
    admin = get_admin_client()

    category = (request.args.get("category") or "all").strip().lower()
    search = (request.args.get("q") or "").strip().lower()
    sort_by = (request.args.get("sort") or "date_desc").strip().lower()
    force_refresh = request.args.get("refresh") == "1"
    try:
        page = max(1, int(request.args.get("page") or 1))
    except ValueError:
        page = 1
    try:
        limit = min(50, max(1, int(request.args.get("limit") or Config.VAULT_PAGE_LIMIT_DEFAULT)))
    except ValueError:
        limit = Config.VAULT_PAGE_LIMIT_DEFAULT

    cache_key = f"files:{category}:{search}:{sort_by}:{page}:{limit}"
    if not force_refresh:
        cached = get_cached_vault_read(user["id"], cache_key)
        if cached is not None:
            return jsonify(cached), 200

    try:
        payload = _query_vault_files_page(
            admin,
            user,
            category=category,
            search=search,
            sort_by=sort_by,
            page=page,
            limit=limit,
        )
    except Exception as exc:
        status, code, msg = classify_supabase_error(exc, "VAULT_LIST_FAILED", "Could not load vault files.")
        return _error(status, code, msg)

    set_cached_vault_read(user["id"], cache_key, payload)
    return jsonify(payload), 200


def _load_authorized_vault_file(admin, user: dict, file_id: str, action: str):
    valid_id = _validate_uuid(file_id)
    if not valid_id:
        return None, _error(404, "FILE_NOT_FOUND", "File not found in your vault.")

    rows = (
        admin.table("vault_files")
        .select("*")
        .eq("id", valid_id)
        .eq("status", "ALLOWED")
        .limit(1)
        .execute()
        .data
        or []
    )
    if not rows:
        return None, _error(404, "FILE_NOT_FOUND", "File not found in your vault.")

    file_row = rows[0]
    auth_eval = evaluate_authorization(
        {
            "userId": user["id"],
            "role": user.get("role", "USER"),
            "accountType": user.get("account_type", "main"),
            "ownerId": file_row.get("owner_id"),
            "action": action,
            "resourceType": "vault_file",
            "activeLockdown": bool(_has_active_lockdown(admin, user["id"])),
        }
    )
    if auth_eval["decision"] != "ALLOW":
        client_ip = (request.remote_addr or "").strip() or "unknown"
        device_class = classify_device(request)
        is_foreign = auth_eval["reason_code"] == "OWNER_MISMATCH"
        record_abac_signal(
            admin,
            user,
            source_id=f"vault_{action}:{user['id']}:{valid_id}:{secrets.token_hex(6)}",
            decision="DENY",
            reason_code=auth_eval["reason_code"],
            action=action,
            is_foreign_target=is_foreign,
            ip=client_ip,
            device_class=device_class,
        )
        evaluate_vault_context_and_correlations(
            admin,
            user,
            scan_id=f"vault_{action}_{valid_id}_{secrets.token_hex(4)}",
            outcome="DENY",
            is_suspicious_abac=True,
            ip=client_ip,
            device_class=device_class,
        )
        # Return 404 on cross-user access so unauthorized IDs are never enumerable
        if is_foreign:
            return None, _error(404, "FILE_NOT_FOUND", "File not found in your vault.")
        return None, _error(403, auth_eval["reason_code"], auth_eval["reason"])

    return file_row, None


@vault_bp.get("/files/<file_id>")
@auth_required(require_csrf=False)
def get_vault_file_detail_or_preview(file_id: str):
    user = g.current_user
    admin = get_admin_client()
    client_ip = (request.remote_addr or "").strip() or "unknown"
    device_class = classify_device(request)

    try:
        file_row, err_resp = _load_authorized_vault_file(admin, user, file_id, "view")
        if err_resp:
            return err_resp
    except Exception as exc:
        status, code, msg = classify_supabase_error(exc, "FILE_QUERY_FAILED", "Could not read file record.")
        return _error(status, code, msg)

    if request.args.get("preview") == "1":
        p_kind = _preview_kind(file_row.get("mime_type"), file_row.get("extension"))
        if p_kind == "none":
            return _error(
                403,
                "PREVIEW_UNSAFE_OR_UNSUPPORTED",
                "Inline preview is disabled for this format (SVG scripts/archives cannot execute inline). Use Download.",
            )
        provider = get_storage_provider(admin, provider_name=file_row.get("storage_provider"))
        raw = provider.read_bytes(file_row["storage_bucket"], file_row["storage_path"])
        mime = file_row.get("mime_type") or "application/octet-stream"
        # Serve text strictly as text/plain UTF-8, never HTML/SVG executable markup
        if p_kind == "text":
            mime = "text/plain; charset=utf-8"

        resp = make_response(
            send_file(
                io.BytesIO(raw),
                mimetype=mime,
                as_attachment=False,
                download_name=file_row.get("sanitized_name") or "preview",
            )
        )
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Content-Security-Policy"] = "default-src 'none'; sandbox"
        resp.headers["Cache-Control"] = "no-store"
        return resp

    _async_audit(
        admin,
        user_id=user["id"],
        action="VAULT_FILE_VIEWED",
        target_type="vault_file",
        target_id=file_row["id"],
        decision="ALLOW",
        reason_code="VIEW_AUTHORIZED",
        ip=client_ip,
        device_class=device_class,
        metadata={"filename": file_row.get("original_name")},
    )

    try:
        audit_rows = (
            admin.table("vault_audit")
            .select("action,decision,reason_code,created_at,device_class")
            .eq("user_id", user["id"])
            .eq("target_id", file_row["id"])
            .order("created_at", desc=True)
            .limit(8)
            .execute()
            .data
            or []
        )
    except Exception:
        audit_rows = []

    return jsonify(
        {
            "file": {
                **_serialize_vault_file(file_row, user["username"]),
                "policySummary": file_row.get("policy_summary") or {},
            },
            "audit": audit_rows,
        }
    ), 200


@vault_bp.get("/files/<file_id>/download")
@auth_required(require_csrf=False)
def download_vault_file(file_id: str):
    user = g.current_user
    admin = get_admin_client()
    client_ip = (request.remote_addr or "").strip() or "unknown"
    device_class = classify_device(request)

    try:
        file_row, err_resp = _load_authorized_vault_file(admin, user, file_id, "download")
        if err_resp:
            return err_resp
    except Exception as exc:
        status, code, msg = classify_supabase_error(exc, "DOWNLOAD_FAILED", "Could not authorize file download.")
        return _error(status, code, msg)

    _async_audit(
        admin,
        user_id=user["id"],
        action="VAULT_FILE_DOWNLOADED",
        target_type="vault_file",
        target_id=file_row["id"],
        decision="ALLOW",
        reason_code="DOWNLOAD_AUTHORIZED",
        ip=client_ip,
        device_class=device_class,
        metadata={"filename": file_row.get("original_name")},
    )
    record_abac_signal(
        admin,
        user,
        source_id=f"vault_dl:{file_row['id']}:{secrets.token_hex(6)}",
        decision="ALLOW",
        reason_code="DOWNLOAD_AUTHORIZED",
        action="download",
        ip=client_ip,
        device_class=device_class,
    )

    provider = get_storage_provider(admin, provider_name=file_row.get("storage_provider"))
    orig_name = file_row.get("original_name") or file_row.get("sanitized_name") or "download.bin"
    safe_dl_name = file_row.get("sanitized_name") or orig_name

    if request.args.get("mode") == "url":
        signed = provider.create_signed_url(
            file_row["storage_bucket"],
            file_row["storage_path"],
            expires_in=Config.VAULT_SIGNED_URL_TTL_SECONDS,
            download_filename=orig_name,
        )
        if signed:
            return jsonify(
                {
                    "downloadUrl": signed,
                    "expiresIn": Config.VAULT_SIGNED_URL_TTL_SECONDS,
                    "filename": orig_name,
                    "mimeType": file_row.get("mime_type") or "application/octet-stream",
                }
            ), 200

    raw = provider.read_bytes(file_row["storage_bucket"], file_row["storage_path"])
    resp = make_response(
        send_file(
            io.BytesIO(raw),
            mimetype=file_row.get("mime_type") or "application/octet-stream",
            as_attachment=True,
            download_name=safe_dl_name,
        )
    )
    resp.headers["Content-Disposition"] = _content_disposition_attachment(orig_name, safe_dl_name)
    resp.headers["Content-Length"] = str(len(raw))
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Content-Security-Policy"] = "default-src 'none'; sandbox"
    resp.headers["Cache-Control"] = "no-store"
    return resp


@vault_bp.delete("/files/<file_id>")
@auth_required()
def delete_vault_file(file_id: str):
    user = g.current_user
    admin = get_admin_client()
    client_ip = (request.remote_addr or "").strip() or "unknown"
    device_class = classify_device(request)

    try:
        file_row, err_resp = _load_authorized_vault_file(admin, user, file_id, "delete")
        if err_resp:
            return err_resp

        provider = get_storage_provider(admin, provider_name=file_row.get("storage_provider"))
        provider.delete_files(file_row["storage_bucket"], [file_row["storage_path"]])

        admin.table("file_scan_results").update({"file_id": None}).eq("file_id", file_row["id"]).execute()
        admin.table("vault_files").delete().eq("id", file_row["id"]).eq("owner_id", user["id"]).execute()

        _async_audit(
            admin,
            user_id=user["id"],
            action="VAULT_FILE_DELETED",
            target_type="vault_file",
            target_id=file_row["id"],
            decision="ALLOW",
            reason_code="USER_DELETED_FILE",
            ip=client_ip,
            device_class=device_class,
            metadata={"filename": file_row.get("original_name")},
        )
        invalidate_user_vault_cache(user["id"])
    except Exception as exc:
        status, code, msg = classify_supabase_error(exc, "DELETE_FAILED", "Could not delete file from vault.")
        return _error(status, code, msg)

    return jsonify({"message": "File permanently removed from secure File Vault.", "deletedId": file_id}), 200


# ---------------------------------------------------------------------------
# ABAC Policy Engine, Scan Trace & Live Risk Endpoints
# ---------------------------------------------------------------------------


@vault_bp.get("/abac/policies")
@auth_required(require_csrf=False)
def list_abac_policies():
    user = g.current_user
    admin = get_admin_client()
    user_id = user["id"]
    include_overview = request.args.get("include") == "overview"
    force_refresh = request.args.get("refresh") == "1"
    cache_key = "abac_overview" if include_overview else "abac_policies"

    if not force_refresh:
        cached = get_cached_vault_read(user_id, cache_key)
        if cached is not None:
            return jsonify(cached), 200

    is_real_sb = type(admin).__module__.startswith("supabase")

    def _db():
        return get_admin_client() if is_real_sb else admin

    def _load_defs():
        cached_defs = None if force_refresh else get_cached_policy_defs()
        if cached_defs is not None:
            return cached_defs, True
        try:
            rows = _db().table("abac_policies").select("*").order("policy_number").execute().data or []
        except Exception:
            rows = []
        if rows:
            set_cached_policy_defs(rows)
            return rows, True
        return DEFAULT_POLICY_DEFS, False

    def _load_scans():
        try:
            return (
                _db().table("file_scan_results")
                .select(_ABAC_OVERVIEW_SCAN_COLS)
                .eq("owner_id", user_id)
                .order("created_at", desc=True)
                .limit(40)
                .execute()
                .data
                or []
            )
        except Exception:
            return []

    if is_real_sb:
        f_defs = _VAULT_ROUTE_POOL.submit(_load_defs)
        f_scans = _VAULT_ROUTE_POOL.submit(_load_scans)
        f_health = _VAULT_ROUTE_POOL.submit(get_scanner_health, force_refresh)
        if include_overview:
            f_risk = _VAULT_ROUTE_POOL.submit(
                compute_user_risk_summary,
                admin=_db(),
                user=user,
                auth_method=getattr(g, "auth_method", "keystroke"),
                via_backup=bool(getattr(g, "signed_in_via_backup", False)),
                device_class=classify_device(request),
            )
            f_vstats = _VAULT_ROUTE_POOL.submit(
                _compute_vault_stats_payload, _db(), user_id, force_health=force_refresh
            )
            f_vfiles = _VAULT_ROUTE_POOL.submit(
                _query_vault_files_page, _db(), user, category="all", sort_by="date_desc", page=1, limit=6
            )
            risk_payload = f_risk.result()
            vault_stats_payload = f_vstats.result()
            vault_files_payload = f_vfiles.result()
        defs, schema_seeded = f_defs.result()
        scan_rows = f_scans.result()
        health = f_health.result()
    else:
        defs, schema_seeded = _load_defs()
        scan_rows = _load_scans()
        health = get_scanner_health(force=force_refresh)
        if include_overview:
            risk_payload = compute_user_risk_summary(
                admin=admin,
                user=user,
                auth_method=getattr(g, "auth_method", "keystroke"),
                via_backup=bool(getattr(g, "signed_in_via_backup", False)),
                device_class=classify_device(request),
            )
            vault_stats_payload = _compute_vault_stats_payload(admin, user_id, force_health=force_refresh)
            vault_files_payload = _query_vault_files_page(
                admin, user, category="all", sort_by="date_desc", page=1, limit=6
            )

    stats_by_key: dict[str, dict] = {
        d["policy_key"]: {"pass": 0, "fail": 0, "pending": 0}
        for d in defs
    }
    for s in scan_rows:
        for p in (s.get("policies") or []):
            pkey = p.get("policy_key")
            if pkey not in stats_by_key:
                continue
            st = str(p.get("status") or "").upper()
            if st == "PASS":
                stats_by_key[pkey]["pass"] += 1
            elif st == "PENDING":
                stats_by_key[pkey]["pending"] += 1
            else:
                stats_by_key[pkey]["fail"] += 1

    enriched = [
        {
            "policyKey": d["policy_key"],
            "policyNumber": d["policy_number"],
            "title": d["title"],
            "description": d["description"],
            "enabled": bool(d.get("enabled", True)),
            "priority": int(d.get("priority", d["policy_number"])),
            "actionOnFail": d.get("action_on_fail") or "DENY",
            "stats": stats_by_key.get(d["policy_key"], {"pass": 0, "fail": 0, "pending": 0}),
        }
        for d in defs
    ]

    resp_payload = {
        "policies": enriched,
        "recentScans": [_serialize_scan_row(s) for s in scan_rows[:10]],
        "scannerHealth": health,
        "storageProvider": Config.STORAGE_PROVIDER,
        "schemaSeeded": schema_seeded,
    }
    if include_overview:
        resp_payload["risk"] = risk_payload
        resp_payload["vaultStats"] = vault_stats_payload
        resp_payload["vaultFiles"] = vault_files_payload.get("files") or []

    set_cached_vault_read(user_id, cache_key, resp_payload)
    return jsonify(resp_payload), 200


@vault_bp.get("/abac/policies/<policy_key>")
@auth_required(require_csrf=False)
def get_abac_policy_detail(policy_key: str):
    key = policy_key.strip()
    admin = get_admin_client()
    user = g.current_user

    defs = {d["policy_key"]: d for d in DEFAULT_POLICY_DEFS}
    try:
        rows = admin.table("abac_policies").select("*").eq("policy_key", key).limit(1).execute().data or []
        target = rows[0] if rows else defs.get(key)
    except Exception:
        target = defs.get(key)

    if not target:
        return _error(404, "POLICY_NOT_FOUND", "Unknown ABAC policy identifier.")

    recent = []
    try:
        scans = (
            admin.table("file_scan_results")
            .select("id,filename,overall_decision,policies,created_at")
            .eq("owner_id", user["id"])
            .order("created_at", desc=True)
            .limit(15)
            .execute()
            .data
            or []
        )
        for s in scans:
            for p in (s.get("policies") or []):
                if p.get("policy_key") == key:
                    recent.append(
                        {
                            "scanId": s["id"],
                            "filename": s.get("filename"),
                            "status": p.get("status"),
                            "decision": p.get("decision"),
                            "reasonCode": p.get("reason_code"),
                            "reason": p.get("reason"),
                            "createdAt": s.get("created_at"),
                        }
                    )
    except Exception:
        pass

    return jsonify({"policy": target, "recentEvaluations": recent}), 200


@vault_bp.post("/abac/evaluate")
@auth_required()
def evaluate_abac_decision():
    """
    Evaluates ABAC policy against the authenticated user's REAL session identity and role
    (client-supplied role/userId are ignored cleanly for authorization).
    """
    user = g.current_user
    admin = get_admin_client()
    body = request.get_json(silent=True) or {}
    action = str(body.get("action") or "view").lower()
    if action not in ("import", "list", "view", "download", "delete", "quarantine_view"):
        action = "view"

    owner_id = _validate_uuid(body.get("ownerId")) or user["id"]
    risk_summary = compute_user_risk_summary(
        admin=admin,
        user=user,
        auth_method=getattr(g, "auth_method", "keystroke"),
        via_backup=bool(getattr(g, "signed_in_via_backup", False)),
        device_class=classify_device(request),
    )

    result = evaluate_authorization(
        {
            "userId": user["id"],
            "role": user.get("role", "USER"),
            "accountType": user.get("account_type", "main"),
            "ownerId": owner_id,
            "action": action,
            "resourceType": str(body.get("resourceType") or "vault_file"),
            "activeLockdown": bool(_has_active_lockdown(admin, user["id"])),
            "riskScore": int(risk_summary.get("score") or 0),
        }
    )

    if result.get("decision") != "ALLOW":
        record_abac_signal(
            admin,
            user,
            source_id=f"abac_eval:{user['id']}:{secrets.token_hex(6)}",
            decision=result.get("decision") or "DENY",
            reason_code=result.get("reason_code") or "DENY_ROLE_RULE",
            action=action,
            is_foreign_target=(owner_id != user["id"]),
            ip=(request.remote_addr or "").strip() or "unknown",
            device_class=classify_device(request),
        )

    return jsonify({"evaluation": result, "riskSummary": risk_summary}), 200


@vault_bp.get("/security/scans/<scan_id>")
@auth_required(require_csrf=False)
def get_scan_detail(scan_id: str):
    valid_id = _validate_uuid(scan_id)
    if not valid_id:
        return _error(404, "SCAN_NOT_FOUND", "Scan result not found.")

    user = g.current_user
    admin = get_admin_client()
    rows = (
        admin.table("file_scan_results")
        .select("*")
        .eq("id", valid_id)
        .limit(1)
        .execute()
        .data
        or []
    )
    if not rows:
        return _error(404, "SCAN_NOT_FOUND", "Scan result not found.")

    row = rows[0]
    auth_eval = evaluate_authorization(
        {
            "userId": user["id"],
            "role": user.get("role", "USER"),
            "accountType": user.get("account_type", "main"),
            "ownerId": row.get("owner_id"),
            "action": "quarantine_view" if row.get("overall_decision") == "QUARANTINE" else "view",
            "resourceType": "scan_result",
        }
    )
    if auth_eval["decision"] != "ALLOW":
        return _error(404, "SCAN_NOT_FOUND", "Scan result not found.")

    return jsonify({"scan": _serialize_scan_row(row)}), 200


@vault_bp.delete("/security/scans/<scan_id>")
@auth_required()
@limiter.limit("30 per minute")
def delete_scan_record(scan_id: str):
    """
    Deletes ONLY the targeted evaluation history record from file_scan_results.
    NEVER touches File Vault records, Storage objects, quarantine blobs, policies, or accounts.
    """
    valid_id = _validate_uuid(scan_id)
    if not valid_id:
        return _error(404, "SCAN_NOT_FOUND", "Evaluation record not found.")

    user = g.current_user
    admin = get_admin_client()
    client_ip = (request.remote_addr or "").strip() or "unknown"
    device_class = classify_device(request)

    try:
        rows = (
            admin.table("file_scan_results")
            .select("id,owner_id,filename,file_id,overall_decision")
            .eq("id", valid_id)
            .limit(1)
            .execute()
            .data
            or []
        )
        if not rows or rows[0].get("owner_id") != user["id"]:
            return _error(404, "SCAN_NOT_FOUND", "Evaluation record not found.")

        target_row = rows[0]
        # Clear any temporary uncommitted staging entry cleanly, never deleting committed vault objects
        staged_path = cleanup_ready_staged_item(user["id"], valid_id)
        remove_staging_file(staged_path)

        # Ensure linked quarantine metadata keeps row intact without dangling scan FK
        try:
            admin.table("quarantine_files").update({"scan_result_id": None}).eq("scan_result_id", valid_id).eq(
                "owner_id", user["id"]
            ).execute()
        except Exception:
            pass

        admin.table("file_scan_results").delete().eq("id", valid_id).eq("owner_id", user["id"]).execute()

        _async_audit(
            admin,
            user_id=user["id"],
            action="PIPELINE_SCAN_DELETED",
            target_type="scan_result",
            target_id=valid_id,
            decision="ALLOW",
            reason_code="USER_DELETED_SCAN_RECORD",
            ip=client_ip,
            device_class=device_class,
            metadata={"filename": target_row.get("filename"), "hadVaultFile": bool(target_row.get("file_id"))},
        )
        invalidate_user_vault_cache(user["id"])
    except Exception as exc:
        status, code, msg = classify_supabase_error(
            exc, "SCAN_DELETE_FAILED", "Could not delete pipeline evaluation record."
        )
        return _error(status, code, msg)

    return jsonify(
        {
            "message": "Pipeline evaluation record permanently deleted.",
            "deletedScanId": valid_id,
            "preservedVaultFileId": target_row.get("file_id"),
        }
    ), 200


@vault_bp.delete("/security/scans")
@auth_required()
@limiter.limit("20 per hour")
def delete_all_scan_records():
    """
    Permanently deletes ALL pipeline evaluation history records (file_scan_results)
    belonging ONLY to the authenticated user.
    NEVER touches File Vault files, Storage objects, quarantine blobs, policies, or accounts.
    """
    user = g.current_user
    admin = get_admin_client()
    user_id = user["id"]
    client_ip = (request.remote_addr or "").strip() or "unknown"
    device_class = classify_device(request)

    try:
        scan_rows = (
            admin.table("file_scan_results")
            .select("id,file_id")
            .eq("owner_id", user_id)
            .execute()
            .data
            or []
        )
        deleted_count = len(scan_rows)

        # Clean only uncommitted staging payloads; never touch committed vault storage objects
        for row in scan_rows:
            sid = row.get("id")
            if sid and not row.get("file_id"):
                staged_path = cleanup_ready_staged_item(user_id, str(sid))
                remove_staging_file(staged_path)

        # Unlink quarantine_files.scan_result_id cleanly while preserving quarantine blobs/metadata
        try:
            admin.table("quarantine_files").update({"scan_result_id": None}).eq("owner_id", user_id).execute()
        except Exception:
            pass

        if deleted_count > 0:
            admin.table("file_scan_results").delete().eq("owner_id", user_id).execute()

        _async_audit(
            admin,
            user_id=user_id,
            action="PIPELINE_SCANS_CLEARED",
            target_type="scan_result",
            target_id=user_id,
            decision="ALLOW",
            reason_code="USER_DELETED_ALL_SCAN_RECORDS",
            ip=client_ip,
            device_class=device_class,
            metadata={"deletedCount": deleted_count},
        )
        invalidate_user_vault_cache(user_id)
    except Exception as exc:
        status, code, msg = classify_supabase_error(
            exc, "SCAN_DELETE_ALL_FAILED", "Could not delete pipeline evaluation records."
        )
        return _error(status, code, msg)

    return jsonify(
        {
            "message": "All pipeline evaluation records deleted permanently.",
            "deletedCount": deleted_count,
        }
    ), 200


@vault_bp.get("/risk/summary")
@auth_required(require_csrf=False)
@limiter.limit("90 per minute")
def get_risk_summary():
    user = g.current_user
    admin = get_admin_client()
    force_refresh = request.args.get("refresh") == "1"
    since_ver = request.args.get("sinceVersion", "").strip()
    if_none_match = (request.headers.get("If-None-Match") or "").strip()

    source_f = (request.args.get("source") or "").strip()
    severity_f = (request.args.get("severity") or "").strip()
    range_f = (request.args.get("range") or "").strip()
    query_f = (request.args.get("q") or "").strip()
    page_raw = (request.args.get("page") or "1").strip()
    limit_raw = (request.args.get("limit") or "15").strip()
    page_num = int(page_raw) if page_raw.isdigit() else 1
    limit_num = int(limit_raw) if limit_raw.isdigit() else 15
    has_filters = any(
        [
            source_f and source_f.lower() != "all",
            severity_f and severity_f.lower() != "all",
            range_f and range_f.lower() != "all",
            bool(query_f),
            page_num > 1,
        ]
    )

    snapshot = get_risk_summary_snapshot(
        admin,
        user["id"],
        force_refresh=force_refresh,
    )
    cur_ver = int(snapshot.get("version") or 1)
    etag = f'"risk-{user["id"]}-v{cur_ver}"'

    # Fast 304 / minimal unchanged payload when version matches client cache (unfiltered polls only)
    if not force_refresh and not has_filters and snapshot.get("initialized"):
        if if_none_match and if_none_match == etag:
            resp = make_response("", 304)
            resp.headers["ETag"] = etag
            resp.headers["Cache-Control"] = "private, max-age=0, must-revalidate"
            return resp
        if since_ver.isdigit() and int(since_ver) == cur_ver:
            resp = make_response(
                jsonify(
                    {
                        "unchanged": True,
                        "version": cur_ver,
                        "score": snapshot.get("score"),
                        "band": snapshot.get("band"),
                        "axes": snapshot.get("axes"),
                        "lockdown": snapshot.get("lockdown"),
                    }
                ),
                200,
            )
            resp.headers["ETag"] = etag
            return resp

    if not snapshot.get("initialized"):
        # Preserve contextual summary signals even before any ledger event exists
        summary = compute_user_risk_summary(
            admin=admin,
            user=user,
            auth_method=getattr(g, "auth_method", "keystroke"),
            via_backup=bool(getattr(g, "signed_in_via_backup", False)),
            device_class=classify_device(request),
        )
        merged = {
            **snapshot,
            "score": summary.get("score", 0),
            "scoreInt": int(round(float(summary.get("score") or 0))),
            "level": summary.get("level", "Low"),
            "decision": summary.get("decision", "ALLOW"),
            "signals": summary.get("signals") or [],
        }
    else:
        merged = snapshot

    filtered_ledger = None
    if has_filters or request.args.get("filtered") == "1":
        filtered_ledger = query_filtered_risk_events(
            admin,
            user["id"],
            source=source_f or None,
            severity=severity_f or None,
            date_range=range_f or None,
            query_text=query_f or None,
            page=page_num,
            limit=limit_num,
        )

    sub_accounts = (
        get_managed_sub_accounts_risk(admin, user["id"])
        if str(user.get("account_type") or "main").lower() != "sub" and request.args.get("includeSubs", "1") != "0"
        else []
    )

    payload = {
        "risk": merged,
        "recentEvents": (filtered_ledger or {}).get("events") if filtered_ledger else (merged.get("recentEvents") or []),
        "filteredLedger": filtered_ledger,
        "subAccounts": sub_accounts,
        "version": cur_ver,
    }
    resp = make_response(jsonify(payload), 200)
    resp.headers["ETag"] = etag
    resp.headers["Cache-Control"] = "private, max-age=0, must-revalidate"
    return resp


@vault_bp.get("/risk/context")
@auth_required(require_csrf=False)
@limiter.limit("60 per minute")
def get_risk_context():
    """Returns masked privacy-safe device memory, IPinfo country/region baseline, and correlations posture."""
    user = g.current_user
    admin = get_admin_client()
    posture = get_account_context_posture(admin, user["id"])
    return jsonify({"context": posture}), 200


@vault_bp.post("/risk/explain")
@auth_required(require_csrf=True)
@limiter.limit("20 per hour")
def explain_risk_endpoint():
    """Generates PII-redacted Gemini AI risk explanation (cached per version, deterministic fallback offline)."""
    user = g.current_user
    admin = get_admin_client()
    body = request.get_json(silent=True) or {}
    force_refresh = bool(body.get("refresh"))

    snapshot = get_risk_summary_snapshot(admin, user["id"], force_refresh=False)
    posture = get_account_context_posture(admin, user["id"])
    scope = f"role:{str(user.get('role') or 'USER').upper()}"
    explanation = explain_risk_posture(
        user["id"],
        snapshot,
        posture,
        scope=scope,
        force_refresh=force_refresh,
    )
    return jsonify({"explanation": explanation}), 200


@vault_bp.get("/risk/admin/overview")
@auth_required(require_csrf=False, roles=["ADMIN"])
@limiter.limit("40 per minute")
def admin_risk_overview():
    """Strict ADMIN-only aggregate risk telemetry (returns 403 for USER, zero PII exposed)."""
    admin = get_admin_client()
    overview = get_admin_risk_overview(admin)
    return jsonify({"overview": overview}), 200


@vault_bp.post("/risk/mail-test")
@auth_required(require_csrf=True)
@limiter.limit("6 per hour")
def risk_mail_test():
    """Checks live Gmail SMTP/OAuth connectivity and sends a verification security report to the user's own inbox."""
    user = g.current_user
    body = request.get_json(silent=True) or {}
    send_test = bool(body.get("sendTest", True))
    diag = run_mail_health_and_test(user, send_test=send_test)
    status = 200 if diag.get("smtpAuthOk") and (not send_test or diag.get("testDelivered")) else 502
    return jsonify({"mail": diag}), status
