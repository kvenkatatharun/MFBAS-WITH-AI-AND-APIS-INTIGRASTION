"""
Pluggable Storage Provider Abstraction for MFBAS File Vault & Quarantine
- Supports SupabaseStorageProvider (private 'vault' and 'quarantine' buckets, zero public access)
- Includes LocalStorageProvider base controlled via Config.STORAGE_PROVIDER (phase-ready)
- Never exposes bucket/file paths without session + Policy 05 authorization checks
"""
from abc import ABC, abstractmethod
import logging
import os
from pathlib import Path
import shutil
import tempfile
import threading

from config import Config
from services.avatar import extract_signed_url

logger = logging.getLogger("mfbas.vault_storage")

_VAULT_BUCKETS_LOCK = threading.Lock()
_VAULT_BUCKETS_READY = False


class VaultStorageError(Exception):
    def __init__(self, status: int, code: str, message: str, detail: str = ""):
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message
        self.detail = detail


def reset_vault_bucket_cache_for_tests() -> None:
    global _VAULT_BUCKETS_READY
    with _VAULT_BUCKETS_LOCK:
        _VAULT_BUCKETS_READY = False


class StorageProvider(ABC):
    """Abstract storage provider contract (Supabase Storage or Local secure directory)."""

    name: str = "base"

    @abstractmethod
    def ensure_ready(self, force_check: bool = False) -> bool:
        """Verifies backing private buckets/directories exist."""

    @abstractmethod
    def save_file(
        self, bucket: str, object_path: str, local_file_path: str, content_type: str
    ) -> dict:
        """Persists staged file cleanly into private bucket/object_path."""

    @abstractmethod
    def read_bytes(self, bucket: str, object_path: str) -> bytes:
        """Reads stored file bytes for server-side authorized inline/stream proxy."""

    @abstractmethod
    def create_signed_url(
        self,
        bucket: str,
        object_path: str,
        expires_in: int = 60,
        download_filename: str | None = None,
    ) -> str | None:
        """Mints short-lived download URL when supported by provider."""

    @abstractmethod
    def delete_files(self, bucket: str, object_paths: list[str]) -> None:
        """Deletes objects cleanly (idempotent if already removed)."""


class SupabaseStorageProvider(StorageProvider):
    name = "supabase"

    def __init__(self, admin_client):
        self.admin = admin_client

    def ensure_ready(self, force_check: bool = False) -> bool:
        return ensure_private_vault_buckets(self.admin, force_check=force_check)

    def save_file(
        self, bucket: str, object_path: str, local_file_path: str, content_type: str
    ) -> dict:
        self.ensure_ready()
        safe_mime = (content_type or "application/octet-stream").split(";")[0].strip()

        def _upload_once():
            with open(local_file_path, "rb") as fp:
                self.admin.storage.from_(bucket).upload(
                    path=object_path,
                    file=fp,
                    file_options={"content-type": safe_mime, "upsert": "false"},
                )

        try:
            _upload_once()
        except Exception as exc:
            err_lower = str(exc).lower()
            if "bucket" in err_lower and "not found" in err_lower:
                try:
                    self.ensure_ready(force_check=True)
                    _upload_once()
                except Exception as retry_exc:
                    logger.error(f"vault_storage_upload_failed reason={type(retry_exc).__name__}")
                    raise VaultStorageError(
                        500,
                        "STORAGE_ERROR",
                        "Failed to store file in private vault storage.",
                        detail=type(retry_exc).__name__,
                    ) from retry_exc
            else:
                logger.error(f"vault_storage_upload_failed reason={type(exc).__name__}")
                raise VaultStorageError(
                    500,
                    "STORAGE_ERROR",
                    "Failed to store file in private vault storage.",
                    detail=type(exc).__name__,
                ) from exc

        return {"provider": self.name, "bucket": bucket, "path": object_path}

    def read_bytes(self, bucket: str, object_path: str) -> bytes:
        try:
            data = self.admin.storage.from_(bucket).download(object_path)
            if isinstance(data, (bytes, bytearray)):
                return bytes(data)
            raise VaultStorageError(500, "STORAGE_ERROR", "Unexpected file stream format.")
        except VaultStorageError:
            raise
        except Exception as exc:
            logger.warning(f"vault_storage_download_failed reason={type(exc).__name__}")
            raise VaultStorageError(
                404,
                "FILE_NOT_FOUND",
                "Stored file is unavailable in private vault storage.",
                detail=type(exc).__name__,
            ) from exc

    def create_signed_url(
        self,
        bucket: str,
        object_path: str,
        expires_in: int = 60,
        download_filename: str | None = None,
    ) -> str | None:
        try:
            bucket_proxy = self.admin.storage.from_(bucket)
            if download_filename:
                try:
                    res = bucket_proxy.create_signed_url(
                        object_path,
                        int(expires_in),
                        options={"download": download_filename},
                    )
                    return extract_signed_url(res)
                except TypeError:
                    # Compatible fallback for storage test doubles without `options` kwarg
                    pass
            res = bucket_proxy.create_signed_url(object_path, int(expires_in))
            return extract_signed_url(res)
        except Exception as exc:
            logger.warning(f"vault_signed_url_failed reason={type(exc).__name__}")
            return None

    def delete_files(self, bucket: str, object_paths: list[str]) -> None:
        cleaned = [p for p in object_paths if p]
        if not cleaned:
            return
        try:
            self.admin.storage.from_(bucket).remove(cleaned)
        except Exception as exc:
            logger.warning(f"vault_storage_delete_skipped reason={type(exc).__name__}")


class LocalStorageProvider(StorageProvider):
    """Filesystem storage fallback outside web root using strict UUID path confinement."""

    name = "local"

    def __init__(self, root_dir: str | None = None):
        base = root_dir or Config.LOCAL_VAULT_ROOT or os.path.join(
            tempfile.gettempdir(), "mfbas_vault_local"
        )
        self.root = Path(base).resolve()

    def _safe_target(self, bucket: str, object_path: str) -> Path:
        bucket_clean = "".join(ch for ch in str(bucket) if ch.isalnum() or ch in ("-", "_"))
        rel_parts = [p for p in str(object_path).replace("\\", "/").split("/") if p and p not in (".", "..")]
        candidate = (self.root / bucket_clean / Path(*rel_parts)).resolve()
        if not str(candidate).startswith(str(self.root)):
            raise VaultStorageError(400, "BAD_PATH", "Invalid vault storage path.")
        return candidate

    def ensure_ready(self, force_check: bool = False) -> bool:
        (self.root / Config.VAULT_BUCKET).mkdir(parents=True, exist_ok=True)
        (self.root / Config.QUARANTINE_BUCKET).mkdir(parents=True, exist_ok=True)
        return True

    def save_file(
        self, bucket: str, object_path: str, local_file_path: str, content_type: str
    ) -> dict:
        self.ensure_ready()
        target = self._safe_target(bucket, object_path)
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(local_file_path, target)
        return {"provider": self.name, "bucket": bucket, "path": object_path}

    def read_bytes(self, bucket: str, object_path: str) -> bytes:
        target = self._safe_target(bucket, object_path)
        if not target.is_file():
            raise VaultStorageError(404, "FILE_NOT_FOUND", "Stored file not found.")
        return target.read_bytes()

    def create_signed_url(
        self,
        bucket: str,
        object_path: str,
        expires_in: int = 60,
        download_filename: str | None = None,
    ) -> str | None:
        return None  # Flask streams local files directly with Content-Disposition + nosniff

    def delete_files(self, bucket: str, object_paths: list[str]) -> None:
        for obj_path in object_paths:
            if not obj_path:
                continue
            try:
                target = self._safe_target(bucket, obj_path)
                if target.is_file():
                    target.unlink()
            except Exception as exc:
                logger.warning(f"local_vault_delete_skipped reason={type(exc).__name__}")


def ensure_private_vault_buckets(admin, force_check: bool = False) -> bool:
    """Verifies private 'vault' and 'quarantine' buckets exist with public=False."""
    global _VAULT_BUCKETS_READY
    if _VAULT_BUCKETS_READY and not force_check:
        return True

    storage = getattr(admin, "storage", None)
    if not storage or not hasattr(storage, "get_bucket"):
        return True

    with _VAULT_BUCKETS_LOCK:
        if _VAULT_BUCKETS_READY and not force_check:
            return True
        all_ok = True
        for bucket_id in (Config.VAULT_BUCKET, Config.QUARANTINE_BUCKET):
            try:
                bucket = storage.get_bucket(bucket_id)
                is_public = (
                    bucket.get("public", False)
                    if isinstance(bucket, dict)
                    else getattr(bucket, "public", False)
                )
                if is_public and hasattr(storage, "update_bucket"):
                    try:
                        storage.update_bucket(bucket_id, {"public": False})
                    except Exception:
                        pass
            except Exception as exc:
                err_msg = str(exc).lower()
                if "not found" in err_msg or "404" in err_msg or "does not exist" in err_msg:
                    try:
                        storage.create_bucket(
                            bucket_id,
                            bucket_id,
                            {
                                "public": False,
                                "file_size_limit": Config.VAULT_MAX_FILE_BYTES,
                            },
                        )
                        logger.info(f"vault_bucket_created_private bucket={bucket_id}")
                    except Exception as create_exc:
                        c_msg = str(create_exc).lower()
                        if "already exists" not in c_msg and "409" not in c_msg and "duplicate" not in c_msg:
                            logger.warning(f"vault_bucket_create_failed bucket={bucket_id} err={type(create_exc).__name__}")
                            all_ok = False
                else:
                    logger.warning(f"vault_bucket_check_failed bucket={bucket_id} err={type(exc).__name__}")
                    all_ok = False

        _VAULT_BUCKETS_READY = all_ok
        return all_ok


def get_storage_provider(admin=None, provider_name: str | None = None) -> StorageProvider:
    chosen = (provider_name or Config.STORAGE_PROVIDER or "supabase").lower()
    if chosen == "local":
        return LocalStorageProvider()
    return SupabaseStorageProvider(admin)


def delete_user_vault_objects_best_effort(admin, user_id: str) -> None:
    """
    Removes all Vault and Quarantine files owned by user_id from Storage BEFORE DB rows cascade/delete.
    Safe when tables do not yet exist in legacy environments.
    """
    try:
        v_rows = (
            admin.table("vault_files")
            .select("storage_provider,storage_bucket,storage_path")
            .eq("owner_id", user_id)
            .execute()
            .data
            or []
        )
    except Exception:
        v_rows = []

    try:
        q_rows = (
            admin.table("quarantine_files")
            .select("quarantine_bucket,quarantine_path")
            .eq("owner_id", user_id)
            .execute()
            .data
            or []
        )
    except Exception:
        q_rows = []

    by_provider_bucket: dict[tuple[str, str], list[str]] = {}
    for row in v_rows:
        prov = str(row.get("storage_provider") or Config.STORAGE_PROVIDER or "supabase").lower()
        bucket = row.get("storage_bucket") or Config.VAULT_BUCKET
        path = row.get("storage_path")
        if path:
            by_provider_bucket.setdefault((prov, bucket), []).append(path)

    for row in q_rows:
        bucket = row.get("quarantine_bucket") or Config.QUARANTINE_BUCKET
        path = row.get("quarantine_path")
        if path:
            by_provider_bucket.setdefault((Config.STORAGE_PROVIDER, bucket), []).append(path)

    for (prov_name, bucket), paths in by_provider_bucket.items():
        try:
            provider = get_storage_provider(admin, provider_name=prov_name)
            provider.delete_files(bucket, paths)
        except Exception as exc:
            logger.warning(f"vault_user_cleanup_storage_skipped bucket={bucket} err={type(exc).__name__}")
