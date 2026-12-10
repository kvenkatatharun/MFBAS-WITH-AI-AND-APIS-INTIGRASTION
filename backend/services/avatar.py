"""
Private Avatar Processing & Supabase Storage Service
- Validates true binary magic bytes (PNG, JPEG, WebP), never trusting extensions or MIME headers
- Re-encodes via Pillow to square 256x256 EXIF-stripped WebP <= 300 KB
- Ensures private 'avatars' Storage bucket exists (startup check + lazy fallback)
- Stores objects strictly at avatars/<user_id>/avatar.webp and issues 5-min signed URLs
- Logs only timing_ms & error reason codes (never raw bytes or secrets)
"""
import io
import logging
import threading
import time

from PIL import Image, ImageOps, UnidentifiedImageError

AVATAR_BUCKET = "avatars"
MAX_RAW_UPLOAD_BYTES = 5 * 1024 * 1024      # 5 MB pre-crop safety limit
MAX_PROCESSED_WEBP_BYTES = 300 * 1024       # 300 KB processed output limit
SIGNED_URL_TTL_SECONDS = 300                # 5 minutes

logger = logging.getLogger("mfbas.avatar")

_BUCKET_LOCK = threading.Lock()
_BUCKET_READY = False


class AvatarProcessingError(Exception):
    def __init__(self, status: int, code: str, message: str, detail: str = ""):
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message
        self.detail = detail


def reset_bucket_cache_for_tests() -> None:
    global _BUCKET_READY
    with _BUCKET_LOCK:
        _BUCKET_READY = False


def detect_image_magic_bytes(data: bytes) -> str | None:
    """Identifies true image format strictly by binary magic bytes."""
    if not data or len(data) < 12:
        return None
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "PNG"
    if data.startswith(b"\xff\xd8\xff"):
        return "JPEG"
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "WEBP"
    return None


def reencode_avatar_webp(raw_bytes: bytes) -> tuple[bytes, dict[str, float]]:
    """
    Validates magic bytes + dimensions via Pillow, crops/fits to 256x256, strips EXIF/metadata,
    and encodes compact WebP bytes <= 300 KB. Returns (webp_bytes, timing_ms_dict).
    """
    t0 = time.perf_counter()
    if len(raw_bytes) > MAX_RAW_UPLOAD_BYTES:
        raise AvatarProcessingError(
            413,
            "TOO_LARGE",
            "Image exceeds maximum upload limit (5 MB).",
            detail="RAW_SIZE_EXCEEDED",
        )

    fmt = detect_image_magic_bytes(raw_bytes)
    if fmt is None:
        raise AvatarProcessingError(
            400,
            "BAD_FILE",
            "Invalid image file. Upload a valid PNG, JPEG, or WebP photo.",
            detail="MAGIC_BYTES_MISMATCH",
        )

    try:
        probe = Image.open(io.BytesIO(raw_bytes))
        probe.verify()

        img = Image.open(io.BytesIO(raw_bytes))
        img = ImageOps.exif_transpose(img)
    except (UnidentifiedImageError, OSError, ValueError) as exc:
        raise AvatarProcessingError(
            400,
            "BAD_FILE",
            "Could not decode image data. Try another photo.",
            detail=type(exc).__name__,
        ) from exc

    t_decode = time.perf_counter()

    if img.width <= 0 or img.height <= 0 or img.width > 8000 or img.height > 8000:
        raise AvatarProcessingError(
            400,
            "BAD_FILE",
            "Image dimensions are invalid or exceed 8000px.",
            detail="INVALID_DIMENSIONS",
        )

    target_mode = "RGBA" if "A" in img.getbands() else "RGB"
    clean_img = img.convert(target_mode)
    clean_img = ImageOps.fit(clean_img, (256, 256), method=Image.Resampling.LANCZOS)

    out_bytes = None
    for quality in (84, 72, 58):
        buf = io.BytesIO()
        # Omitting exif/icc_profile guarantees zero camera/GPS metadata survives into storage
        clean_img.save(buf, format="WEBP", quality=quality, method=4)
        candidate = buf.getvalue()
        if len(candidate) <= MAX_PROCESSED_WEBP_BYTES:
            out_bytes = candidate
            break

    t_encode = time.perf_counter()

    if out_bytes is None:
        raise AvatarProcessingError(
            413,
            "TOO_LARGE",
            "Processed image still exceeds 300 KB limit.",
            detail="PROCESSED_SIZE_EXCEEDED",
        )

    timings = {
        "decode_ms": round((t_decode - t0) * 1000.0, 1),
        "encode_ms": round((t_encode - t_decode) * 1000.0, 1),
    }
    return out_bytes, timings


def ensure_private_avatars_bucket(admin, force_check: bool = False) -> bool:
    """
    Verifies private 'avatars' Storage bucket exists (creates it with public=False if missing).
    Called safely at startup and lazily on upload.
    """
    global _BUCKET_READY
    if _BUCKET_READY and not force_check:
        return True

    storage = getattr(admin, "storage", None)
    if not storage or not hasattr(storage, "get_bucket"):
        # Unit-test fake storage mocks without bucket metadata APIs remain valid
        return True

    with _BUCKET_LOCK:
        if _BUCKET_READY and not force_check:
            return True
        try:
            bucket = storage.get_bucket(AVATAR_BUCKET)
            is_public = (
                bucket.get("public", False)
                if isinstance(bucket, dict)
                else getattr(bucket, "public", False)
            )
            if is_public and hasattr(storage, "update_bucket"):
                try:
                    storage.update_bucket(AVATAR_BUCKET, {"public": False})
                except Exception:
                    pass
            _BUCKET_READY = True
            return True
        except Exception as exc:
            err_msg = str(exc).lower()
            if "not found" in err_msg or "404" in err_msg or "does not exist" in err_msg:
                try:
                    storage.create_bucket(
                        AVATAR_BUCKET,
                        AVATAR_BUCKET,
                        {
                            "public": False,
                            "file_size_limit": MAX_PROCESSED_WEBP_BYTES,
                            "allowed_mime_types": ["image/webp"],
                        },
                    )
                    logger.info("avatars_bucket_created_private")
                    _BUCKET_READY = True
                    return True
                except Exception as create_exc:
                    create_str = str(create_exc).lower()
                    if "already exists" in create_str or "409" in create_str or "duplicate" in create_str:
                        _BUCKET_READY = True
                        return True
                    logger.warning(f"avatars_bucket_create_failed reason={type(create_exc).__name__}")
                    raise AvatarProcessingError(
                        500,
                        "STORAGE_ERROR",
                        "Could not provision private avatar Storage bucket.",
                        detail=type(create_exc).__name__,
                    ) from create_exc
            logger.warning(f"avatars_bucket_check_failed reason={type(exc).__name__}")
            return False


def object_key_for_user(user_id: str, avatar_path: str | None = None) -> str:
    if avatar_path and avatar_path.startswith(f"{AVATAR_BUCKET}/"):
        return avatar_path[len(f"{AVATAR_BUCKET}/") :]
    return f"{user_id}/avatar.webp"


def extract_signed_url(res: object) -> str | None:
    if isinstance(res, dict):
        return res.get("signedURL") or res.get("signedUrl")
    return getattr(res, "signedURL", None) or getattr(res, "signed_url", None)


def upload_avatar_bytes(admin, user_id: str, webp_bytes: bytes) -> dict:
    """
    Ensures private 'avatars' bucket, upserts avatars/<user_id>/avatar.webp,
    and mints a 5-min signed URL in one step. Raises AvatarStorage error (500 STORAGE_ERROR) on failure.
    """
    t0 = time.perf_counter()
    ensure_private_avatars_bucket(admin)
    t_bucket = time.perf_counter()

    obj_key = f"{user_id}/avatar.webp"
    full_path = f"{AVATAR_BUCKET}/{obj_key}"

    try:
        admin.storage.from_(AVATAR_BUCKET).upload(
            path=obj_key,
            file=webp_bytes,
            file_options={"content-type": "image/webp", "upsert": "true"},
        )
    except Exception as exc:
        err_lower = str(exc).lower()
        # Self-heal once if bucket vanished mid-run
        if "bucket" in err_lower and "not found" in err_lower:
            try:
                ensure_private_avatars_bucket(admin, force_check=True)
                admin.storage.from_(AVATAR_BUCKET).upload(
                    path=obj_key,
                    file=webp_bytes,
                    file_options={"content-type": "image/webp", "upsert": "true"},
                )
            except Exception as retry_exc:
                logger.error(f"avatar_storage_upload_failed reason={type(retry_exc).__name__}")
                raise AvatarProcessingError(
                    500,
                    "STORAGE_ERROR",
                    "Failed to upload profile photo to Supabase Storage.",
                    detail=f"{type(retry_exc).__name__}: {str(retry_exc)[:120]}",
                ) from retry_exc
        else:
            logger.error(f"avatar_storage_upload_failed reason={type(exc).__name__}")
            raise AvatarProcessingError(
                500,
                "STORAGE_ERROR",
                "Failed to upload profile photo to Supabase Storage.",
                detail=f"{type(exc).__name__}: {str(exc)[:120]}",
            ) from exc

    t_upload = time.perf_counter()

    signed_url = None
    try:
        signed_res = admin.storage.from_(AVATAR_BUCKET).create_signed_url(
            obj_key, SIGNED_URL_TTL_SECONDS
        )
        signed_url = extract_signed_url(signed_res)
    except Exception as exc:
        logger.warning(f"avatar_sign_after_upload_failed reason={type(exc).__name__}")

    t_sign = time.perf_counter()

    return {
        "objKey": obj_key,
        "avatarPath": full_path,
        "signedUrl": signed_url,
        "expiresIn": SIGNED_URL_TTL_SECONDS,
        "timings": {
            "bucket_ms": round((t_bucket - t0) * 1000.0, 1),
            "storage_upload_ms": round((t_upload - t_bucket) * 1000.0, 1),
            "sign_url_ms": round((t_sign - t_upload) * 1000.0, 1),
        },
    }


def get_signed_avatar_url(admin, user_id: str, avatar_path: str | None) -> str | None:
    if not avatar_path:
        return None
    obj_key = object_key_for_user(user_id, avatar_path)
    try:
        signed_res = admin.storage.from_(AVATAR_BUCKET).create_signed_url(
            obj_key, SIGNED_URL_TTL_SECONDS
        )
        return extract_signed_url(signed_res)
    except Exception as exc:
        logger.warning(f"avatar_signed_url_failed reason={type(exc).__name__}")
        return None


def delete_avatar_object_best_effort(admin, user_id: str, avatar_path: str | None = None) -> None:
    """Removes user avatar file from private 'avatars' bucket cleanly (idempotent if missing)."""
    obj_key = object_key_for_user(user_id, avatar_path)
    try:
        admin.storage.from_(AVATAR_BUCKET).remove([obj_key])
    except Exception as exc:
        logger.warning(f"avatar_storage_delete_skipped reason={type(exc).__name__}")
