"""
Pluggable ImportSource Contract & Private Staging Stream Manager
- Abstract ImportSource exposes list() and fetch_stream() so Device/SSD, Google Drive,
  and future providers share the exact same downstream 6-policy scan pipeline.
- DeviceImportSource streams incoming multipart uploads directly to a non-public staging
  directory on disk in 64 KB chunks while hashing SHA-256 and enforcing byte/timeout limits.
"""
from abc import ABC, abstractmethod
import hashlib
import logging
import os
from pathlib import Path
import re
import tempfile
import time
import unicodedata
import uuid

from config import Config

logger = logging.getLogger("mfbas.import_sources")

CHUNK_BYTES = 64 * 1024
_FILENAME_UNSAFE_RE = re.compile(r"[^A-Za-z0-9._-]+")


class StagingError(Exception):
    def __init__(self, status: int, code: str, message: str):
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message


def get_staging_dir() -> str:
    """Returns a non-public filesystem staging folder outside the web root."""
    base = Config.VAULT_STAGING_DIR or os.path.join(
        tempfile.gettempdir(), "mfbas_vault_staging"
    )
    os.makedirs(base, exist_ok=True)
    try:
        os.chmod(base, 0o700)
    except OSError:
        pass
    return base


def sanitize_filename(raw_name: str | None) -> tuple[str, str, str]:
    """
    Strips directory paths (POSIX/Windows), NULL bytes, and control characters.
    Returns (safe_original_display_name, sanitized_slug_name, lower_extension).
    """
    text = unicodedata.normalize("NFKC", str(raw_name or "unnamed_file"))
    text = text.replace("\x00", "")
    # Drop any client-supplied directory hierarchy
    base = text.replace("\\", "/").split("/")[-1].strip()
    base = "".join(ch for ch in base if ord(ch) >= 32)
    base = base.lstrip(".")
    if not base or base in (".", ".."):
        base = "unnamed_file"
    if len(base) > 180:
        stem, dot, ext = base.rpartition(".")
        base = f"{stem[:150]}.{ext[:20]}" if dot else base[:180]

    slug = _FILENAME_UNSAFE_RE.sub("_", base).strip("_") or "file"
    ext = base.rsplit(".", 1)[-1].lower() if "." in base else ""
    return base, slug, ext


def cleanup_expired_staging_files(max_age_seconds: int | None = None) -> int:
    """Removes abandoned staging files older than VAULT_STAGING_TTL_SECONDS."""
    ttl = max_age_seconds if max_age_seconds is not None else Config.VAULT_STAGING_TTL_SECONDS
    staging_dir = get_staging_dir()
    now = time.time()
    removed = 0
    try:
        for entry in os.scandir(staging_dir):
            if not entry.is_file():
                continue
            try:
                if (now - entry.stat().st_mtime) > ttl:
                    os.unlink(entry.path)
                    removed += 1
            except OSError:
                continue
    except OSError:
        pass
    return removed


def remove_staging_file(path: str | None) -> None:
    if not path:
        return
    try:
        if os.path.isfile(path):
            os.unlink(path)
    except OSError as exc:
        logger.warning(f"staging_cleanup_failed reason={type(exc).__name__}")


class ImportSource(ABC):
    """Unified interface implemented by Device/SSD and remote storage import providers."""

    source_name: str = "unknown"

    @abstractmethod
    def list(self, **kwargs) -> list[dict]:
        """Lists selectable items exposed by this source."""

    @abstractmethod
    def fetch_stream(self, item_ref, staging_dir: str, max_bytes: int) -> dict:
        """
        Streams the referenced item to staging_dir on disk, returning staging metadata:
        { original_name, sanitized_name, extension, staging_path, size_bytes, sha256, claimed_mime }
        """


class DeviceImportSource(ImportSource):
    """Streams browser-uploaded FileStorage objects directly into secure temp staging."""

    source_name = "device"

    def list(self, **kwargs) -> list[dict]:
        # Device files are chosen directly on client picker/dropzone
        return []

    def fetch_stream(
        self,
        file_storage,
        staging_dir: str | None = None,
        max_bytes: int | None = None,
        timeout_seconds: int | None = None,
    ) -> dict:
        target_dir = staging_dir or get_staging_dir()
        cap_bytes = max_bytes if max_bytes is not None else Config.VAULT_MAX_FILE_BYTES
        timeout = timeout_seconds if timeout_seconds is not None else Config.VAULT_UPLOAD_TIMEOUT_SECONDS

        raw_name = getattr(file_storage, "filename", "") or "unnamed_file"
        original_name, sanitized_name, ext = sanitize_filename(raw_name)
        claimed_mime = (
            getattr(file_storage, "mimetype", None)
            or getattr(file_storage, "content_type", None)
            or "application/octet-stream"
        ).split(";")[0].strip().lower()

        stage_name = f"stage_{uuid.uuid4().hex}_{sanitized_name[:48]}"
        stage_path = os.path.join(target_dir, stage_name)

        hasher = hashlib.sha256()
        total_bytes = 0
        started = time.monotonic()

        stream = getattr(file_storage, "stream", None) or file_storage
        if hasattr(stream, "seek"):
            try:
                stream.seek(0)
            except Exception:
                pass

        try:
            with open(stage_path, "wb") as out_fp:
                while True:
                    if (time.monotonic() - started) > timeout:
                        raise StagingError(
                            408,
                            "UPLOAD_TIMEOUT",
                            f"Upload timed out while staging {original_name}.",
                        )
                    chunk = stream.read(CHUNK_BYTES)
                    if not chunk:
                        break
                    total_bytes += len(chunk)
                    if total_bytes > cap_bytes:
                        raise StagingError(
                            413,
                            "FILE_TOO_LARGE",
                            f"{original_name} exceeds the maximum single-file limit.",
                        )
                    hasher.update(chunk)
                    out_fp.write(chunk)
        except Exception:
            remove_staging_file(stage_path)
            raise

        return {
            "source": self.source_name,
            "original_name": original_name,
            "sanitized_name": sanitized_name,
            "extension": ext,
            "staging_path": str(Path(stage_path).resolve()),
            "size_bytes": total_bytes,
            "sha256": hasher.hexdigest(),
            "claimed_mime": claimed_mime,
        }
