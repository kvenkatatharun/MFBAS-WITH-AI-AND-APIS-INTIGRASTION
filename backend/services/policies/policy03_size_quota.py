"""
Policy 03: File Size, Storage Quota, Free Disk & Archive Limits
- Blocks empty (0-byte) files, oversized single files, and batch overflows
- Queries real per-account storage usage from Supabase vault_files
- Verifies free staging disk capacity before persisting
- Inspects ZIP archive headers (never extracting) for entry count, uncompressed total,
  compression ratio (ZIP bomb protection), and nested archive depth
"""
import os
import shutil
import time
import zipfile

from config import Config

NESTED_ARCHIVE_EXTS = (".zip", ".rar", ".7z", ".tar", ".gz", ".bz2")


def format_bytes(size_bytes: int | float) -> str:
    val = float(max(0, size_bytes or 0))
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if val < 1024.0 or unit == "TB":
            return f"{int(val)} B" if unit == "B" else f"{val:.2f} {unit}"
        val /= 1024.0
    return f"{val:.2f} TB"


def get_user_storage_usage(admin, owner_id: str) -> int:
    """Sums real non-deleted vault storage bytes owned by owner_id."""
    try:
        res = (
            admin.table("vault_files")
            .select("size_bytes")
            .eq("owner_id", owner_id)
            .eq("status", "ALLOWED")
            .execute()
        )
        rows = res.data or []
        return sum(int(r.get("size_bytes") or 0) for r in rows)
    except Exception:
        return 0


def _inspect_zip_limits(staging_path: str) -> tuple[bool, str, str, dict]:
    try:
        with zipfile.ZipFile(staging_path, "r") as zf:
            infos = zf.infolist()
    except zipfile.BadZipFile:
        return False, "CORRUPT_ARCHIVE", "ZIP archive central directory is corrupt.", {}
    except Exception as exc:
        return False, "ARCHIVE_INSPECT_FAILED", f"Could not read archive metadata ({type(exc).__name__}).", {}

    entry_count = len(infos)
    total_uncompressed = sum(max(0, i.file_size) for i in infos)
    total_compressed = sum(max(1, i.compress_size) for i in infos if i.file_size > 0)
    worst_ratio = max(
        ((i.file_size / max(1, i.compress_size)) for i in infos if i.file_size > 1024),
        default=1.0,
    )
    overall_ratio = (total_uncompressed / max(1, total_compressed)) if total_uncompressed > 0 else 1.0
    nested_count = sum(
        1 for i in infos if os.path.splitext(i.filename.lower())[1] in NESTED_ARCHIVE_EXTS
    )

    stats = {
        "entry_count": entry_count,
        "total_uncompressed_bytes": total_uncompressed,
        "worst_compression_ratio": round(worst_ratio, 2),
        "overall_compression_ratio": round(overall_ratio, 2),
        "nested_archives": nested_count,
    }

    if entry_count > Config.ARCHIVE_MAX_FILES:
        return (
            False,
            "ARCHIVE_TOO_MANY_FILES",
            f"Archive contains {entry_count} entries (limit {Config.ARCHIVE_MAX_FILES}).",
            stats,
        )

    if total_uncompressed > Config.ARCHIVE_MAX_UNCOMPRESSED_BYTES:
        return (
            False,
            "ARCHIVE_UNCOMPRESSED_LIMIT",
            f"Archive expands to {format_bytes(total_uncompressed)} (limit {format_bytes(Config.ARCHIVE_MAX_UNCOMPRESSED_BYTES)}).",
            stats,
        )

    if worst_ratio > Config.ARCHIVE_MAX_COMPRESSION_RATIO or overall_ratio > Config.ARCHIVE_MAX_COMPRESSION_RATIO:
        return (
            False,
            "ZIP_BOMB_SUSPECTED",
            f"Extreme compression ratio ({max(worst_ratio, overall_ratio):.1f}x) exceeds safety cap.",
            stats,
        )

    if nested_count > Config.ARCHIVE_MAX_NESTED_DEPTH:
        return (
            False,
            "NESTED_ARCHIVE_LIMIT",
            f"Archive contains {nested_count} nested archives (limit {Config.ARCHIVE_MAX_NESTED_DEPTH}).",
            stats,
        )

    return True, "ARCHIVE_LIMITS_OK", "Archive size and compression ratio within limits.", stats


def evaluate_size_and_quota(
    *,
    admin,
    owner_id: str,
    staging_path: str,
    size_bytes: int,
    extension: str,
    batch_bytes: int | None = None,
    projected_extra_bytes: int = 0,
    used_bytes_override: int | None = None,
) -> dict:
    """Evaluates Policy 03: non-empty, per-file limit, batch limit, real quota, free disk, and archive bomb limits."""
    t0 = time.perf_counter()
    base_used = (
        int(used_bytes_override)
        if used_bytes_override is not None
        else get_user_storage_usage(admin, owner_id)
    )
    used_bytes = base_used + max(0, projected_extra_bytes)
    quota_bytes = Config.VAULT_DEFAULT_QUOTA_BYTES
    staging_dir = os.path.dirname(staging_path) or "."

    def _result(status: str, decision: str, code: str, reason: str, extra: dict | None = None):
        details = {
            "size_bytes": size_bytes,
            "size_formatted": format_bytes(size_bytes),
            "used_bytes": used_bytes,
            "quota_bytes": quota_bytes,
            "remaining_bytes": max(0, quota_bytes - used_bytes),
        }
        if extra:
            details.update(extra)
        return {
            "policy_key": "policy_03_size_quota",
            "policy_number": 3,
            "title": "File Size, Storage & Quota",
            "status": status,
            "decision": decision,
            "reason_code": code,
            "reason": reason,
            "details": details,
            "duration_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        }

    if size_bytes <= 0:
        return _result("FAIL", "DENY", "EMPTY_FILE", "Empty (0-byte) files are not accepted into the Vault.")

    if size_bytes > Config.VAULT_MAX_FILE_BYTES:
        return _result(
            "FAIL",
            "DENY",
            "FILE_SIZE_EXCEEDED",
            f"File size ({format_bytes(size_bytes)}) exceeds single-file cap ({format_bytes(Config.VAULT_MAX_FILE_BYTES)}).",
        )

    if batch_bytes is not None and batch_bytes > Config.VAULT_MAX_REQUEST_BYTES:
        return _result(
            "FAIL",
            "DENY",
            "BATCH_SIZE_EXCEEDED",
            f"Total import batch ({format_bytes(batch_bytes)}) exceeds {format_bytes(Config.VAULT_MAX_REQUEST_BYTES)}.",
        )

    if (used_bytes + size_bytes) > quota_bytes:
        return _result(
            "FAIL",
            "DENY",
            "QUOTA_EXCEEDED",
            f"Account quota exceeded ({format_bytes(used_bytes)} used of {format_bytes(quota_bytes)}).",
        )

    try:
        disk = shutil.disk_usage(staging_dir)
        if disk.free < Config.VAULT_MIN_FREE_DISK_BYTES:
            return _result(
                "FAIL",
                "DENY",
                "LOW_STAGING_DISK",
                "Server staging disk free space is below minimum safety threshold.",
                extra={"free_disk_bytes": disk.free},
            )
    except OSError:
        pass

    ext = (extension or "").lower().lstrip(".")
    if ext == "zip":
        arch_ok, arch_code, arch_reason, arch_stats = _inspect_zip_limits(staging_path)
        if not arch_ok:
            decision = "QUARANTINE" if arch_code == "ZIP_BOMB_SUSPECTED" else "DENY"
            return _result("FAIL", decision, arch_code, arch_reason, extra=arch_stats)
        return _result(
            "PASS",
            "ALLOW",
            "SIZE_QUOTA_ARCHIVE_VERIFIED",
            f"{format_bytes(size_bytes)} verified within quota and archive limits.",
            extra=arch_stats,
        )

    return _result(
        "PASS",
        "ALLOW",
        "SIZE_AND_QUOTA_OK",
        f"{format_bytes(size_bytes)} verified within account quota ({format_bytes(quota_bytes - used_bytes)} free).",
    )
