"""
Policy 01: Strict File Type Validation (Extension + Claimed MIME + Magic Bytes)
- Enforces approved vault extension allow-list grouped into UI categories
- Rejects double extensions (e.g. invoice.pdf.exe) and executables/scripts by extension & magic bytes
- Detects binary file signatures using filetype + explicit magic byte verification
- Inspects SVG uploads cleanly for embedded <script>, event handlers, or external references
"""
import os
import re
import time
import xml.etree.ElementTree as ET

import filetype

from config import Config

CATEGORY_EXTENSIONS: dict[str, set[str]] = {
    "images": {"jpeg", "jpg", "png", "webp", "gif", "svg"},
    "pdf": {"pdf"},
    "docs": {"doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "csv"},
    "video": {"mp4", "mkv", "avi", "mov"},
    "audio": {"mp3", "wav", "aac"},
    "files": {"zip", "rar", "7z"},
}

DANGEROUS_EXTENSIONS: set[str] = {
    "exe", "dll", "bat", "cmd", "ps1", "psm1", "sh", "bash", "zsh",
    "js", "mjs", "cjs", "jsx", "ts", "vbs", "vbe", "jse", "wsf", "wsh",
    "msi", "msp", "jar", "war", "apk", "ipa", "com", "scr", "pif", "hta",
    "cpl", "sys", "drv", "ocx", "elf", "bin", "run", "appimage", "deb", "rpm",
    "py", "pyc", "rb", "pl", "php", "asp", "aspx", "jsp", "reg", "lnk", "iso", "img",
}

ALLOWED_EXTENSION_MIMES: dict[str, tuple[str, set[str]]] = {
    "jpg": ("images", {"image/jpeg", "image/pjpeg"}),
    "jpeg": ("images", {"image/jpeg", "image/pjpeg"}),
    "png": ("images", {"image/png"}),
    "webp": ("images", {"image/webp"}),
    "gif": ("images", {"image/gif"}),
    "svg": ("images", {"image/svg+xml"}),
    "pdf": ("pdf", {"application/pdf", "application/x-pdf"}),
    "doc": ("docs", {"application/msword", "application/x-ole-storage"}),
    "xls": ("docs", {"application/vnd.ms-excel", "application/x-ole-storage"}),
    "ppt": ("docs", {"application/vnd.ms-powerpoint", "application/x-ole-storage"}),
    "docx": ("docs", {"application/vnd.openxmlformats-officedocument.wordprocessingml.document", "application/zip"}),
    "xlsx": ("docs", {"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", "application/zip"}),
    "pptx": ("docs", {"application/vnd.openxmlformats-officedocument.presentationml.presentation", "application/zip"}),
    "txt": ("docs", {"text/plain"}),
    "csv": ("docs", {"text/csv", "application/csv", "text/plain", "application/vnd.ms-excel"}),
    "mp4": ("video", {"video/mp4"}),
    "mkv": ("video", {"video/x-matroska", "video/webm"}),
    "avi": ("video", {"video/x-msvideo", "video/avi", "video/msvideo"}),
    "mov": ("video", {"video/quicktime", "video/mp4"}),
    "mp3": ("audio", {"audio/mpeg", "audio/mp3"}),
    "wav": ("audio", {"audio/wav", "audio/x-wav", "audio/wave"}),
    "aac": ("audio", {"audio/aac", "audio/x-aac", "audio/mp4"}),
    "zip": ("files", {"application/zip", "application/x-zip-compressed"}),
    "rar": ("files", {"application/x-rar-compressed", "application/vnd.rar", "application/rar"}),
    "7z": ("files", {"application/x-7z-compressed"}),
}

_SVG_DANGEROUS_PATTERN = re.compile(
    r"(?is)(<\s*script\b|<\s*foreignobject\b|<\s*iframe\b|<\s*object\b|<\s*embed\b|"
    r"\bon[a-z]+\s*=|javascript\s*:|vbscript\s*:|data\s*:\s*text/html|"
    r"(?:href|xlink:href|src)\s*=\s*['\"]?\s*https?://)"
)


def _get_allowed_extensions() -> set[str]:
    allowed: set[str] = set()
    for exts in CATEGORY_EXTENSIONS.values():
        allowed.update(exts)
    for extra in Config.EXTRA_ALLOWED_EXTENSIONS:
        if extra and extra not in DANGEROUS_EXTENSIONS:
            allowed.add(extra)
    return allowed


def _detect_executable_magic(head: bytes) -> str | None:
    if head.startswith(b"MZ"):
        return "application/x-dosexec"
    if head.startswith(b"\x7fELF"):
        return "application/x-elf"
    if head[:4] in (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe"):
        return "application/x-mach-binary"
    if head.startswith(b"#!"):
        return "text/x-shellscript"
    return None


def _is_likely_plain_text(sample: bytes) -> bool:
    if not sample:
        return False
    # Reject NUL-heavy binaries masquerading as .txt/.csv
    if b"\x00" in sample[:4096]:
        return False
    if sample.startswith((b"%PDF-", b"PK\x03\x04", b"\x89PNG", b"\xff\xd8\xff", b"GIF8", b"\xd0\xcf\x11\xe0")):
        return False
    try:
        decoded = sample.decode("utf-8")
    except UnicodeDecodeError:
        try:
            decoded = sample.decode("latin-1")
        except UnicodeDecodeError:
            return False
    ctrl = sum(1 for ch in decoded if ord(ch) < 32 and ch not in ("\n", "\r", "\t"))
    return (ctrl / max(1, len(decoded))) < 0.02


def _inspect_svg(file_path: str) -> tuple[bool, str]:
    size = os.path.getsize(file_path)
    if size > 5 * 1024 * 1024:
        return False, "SVG exceeds maximum safe structural limit (5 MB)."
    with open(file_path, "rb") as fp:
        raw = fp.read()
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return False, "SVG file is not valid UTF-8 XML."
    if "<!DOCTYPE" in text.upper() or "<!ENTITY" in text.upper():
        return False, "SVG contains disallowed DOCTYPE/ENTITY declarations."
    if _SVG_DANGEROUS_PATTERN.search(text):
        return False, "SVG contains unsafe script, event handler, or external reference."
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        return False, "Malformed SVG XML markup."
    tag_name = root.tag.split("}")[-1].lower()
    if tag_name != "svg":
        return False, "Root XML element is not <svg>."
    for elem in root.iter():
        local_tag = elem.tag.split("}")[-1].lower()
        if local_tag in {"script", "foreignobject", "iframe", "object", "embed"}:
            return False, f"Disallowed SVG element <{local_tag}> detected."
        for attr_k, attr_v in elem.attrib.items():
            attr_name = attr_k.split("}")[-1].lower()
            val_lower = str(attr_v).strip().lower()
            if attr_name.startswith("on"):
                return False, f"Disallowed SVG event handler '{attr_name}' detected."
            if "javascript:" in val_lower or "vbscript:" in val_lower:
                return False, "Disallowed script URI detected in SVG."
            if attr_name in {"href", "src"} and (
                val_lower.startswith("http://") or val_lower.startswith("https://") or val_lower.startswith("//")
            ):
                return False, "External HTTP reference disallowed inside vault SVG."
    return True, "SVG sanitized and structurally verified."


def _detect_signature(file_path: str, ext: str) -> str | None:
    with open(file_path, "rb") as fp:
        head = fp.read(8192)

    exec_mime = _detect_executable_magic(head)
    if exec_mime:
        return exec_mime

    kind = filetype.guess(file_path)
    if kind is not None:
        return kind.mime.lower()

    if head.startswith(b"%PDF-"):
        return "application/pdf"
    if head.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        return "application/x-ole-storage"
    if head.startswith((b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")):
        return "application/zip"
    if head.startswith(b"Rar!\x1a\x07"):
        return "application/x-rar-compressed"
    if head.startswith(b"7z\xbc\xaf\x27\x1c"):
        return "application/x-7z-compressed"
    if len(head) >= 12 and head[:4] == b"RIFF" and head[8:12] == b"AVI ":
        return "video/x-msvideo"
    if len(head) >= 12 and head[:4] == b"RIFF" and head[8:12] == b"WAVE":
        return "audio/wav"
    if head.startswith(b"ID3") or (len(head) >= 2 and head[0] == 0xFF and (head[1] & 0xF6) in (0xF0, 0xF2, 0xE2)):
        return "audio/aac" if ext == "aac" else "audio/mpeg"
    if ext == "svg":
        stripped = head.lstrip()
        if stripped.startswith((b"<svg", b"<?xml")):
            return "image/svg+xml"
    if ext in ("txt", "csv") and _is_likely_plain_text(head):
        return "text/csv" if ext == "csv" else "text/plain"

    return None


def _has_double_extension_hazard(filename: str) -> str | None:
    parts = [p.lower() for p in filename.split(".") if p]
    if len(parts) <= 2:
        return None
    # Check intermediate tokens + terminal token for executable/script extensions
    for token in parts[1:]:
        if token in DANGEROUS_EXTENSIONS:
            return token
    return None


def evaluate_file_type(
    *,
    original_name: str,
    extension: str,
    claimed_mime: str,
    staging_path: str,
) -> dict:
    """Evaluates Policy 01 against extension allow-list, double-extension check, claimed MIME, and magic bytes."""
    t0 = time.perf_counter()
    ext = (extension or "").lower().lstrip(".")
    unknown_action = "QUARANTINE" if Config.UNKNOWN_FILE_ACTION == "quarantine" else "DENY"

    def _result(status: str, decision: str, code: str, reason: str, detected_mime: str | None = None, category: str = "files"):
        return {
            "policy_key": "policy_01_file_type",
            "policy_number": 1,
            "title": "File Type Validation",
            "status": status,
            "decision": decision,
            "reason_code": code,
            "reason": reason,
            "details": {
                "extension": ext,
                "claimed_mime": claimed_mime,
                "detected_mime": detected_mime,
                "category": category,
            },
            "duration_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        }

    bad_double = _has_double_extension_hazard(original_name)
    if bad_double:
        return _result(
            "FAIL",
            "QUARANTINE",
            "DOUBLE_EXTENSION_BLOCKED",
            f"Suspicious double extension (.{bad_double}) blocked by security policy.",
        )

    if not ext or ext in DANGEROUS_EXTENSIONS:
        return _result(
            "FAIL",
            "DENY",
            "EXECUTABLE_OR_SCRIPT_BLOCKED",
            f"Extension '.{ext or 'none'}' is an executable or disallowed script type.",
        )

    allowed_exts = _get_allowed_extensions()
    if ext not in allowed_exts:
        return _result(
            "FAIL",
            unknown_action,
            "UNSUPPORTED_FILE_TYPE",
            f"Extension '.{ext}' is outside the approved MFBAS vault allow-list.",
        )

    detected_mime = _detect_signature(staging_path, ext)
    if detected_mime in ("application/x-dosexec", "application/x-elf", "application/x-mach-binary", "text/x-shellscript"):
        return _result(
            "FAIL",
            "QUARANTINE",
            "DISGUISED_EXECUTABLE",
            f"File binary signature ({detected_mime}) indicates an executable disguised as .{ext}.",
            detected_mime=detected_mime,
        )

    spec = ALLOWED_EXTENSION_MIMES.get(ext)
    if spec is None:
        # Custom extension added explicitly in Config.EXTRA_ALLOWED_EXTENSIONS
        return _result("PASS", "ALLOW", "EXTRA_EXTENSION_ALLOWED", f"Approved custom type '.{ext}'.", detected_mime=detected_mime, category="files")

    category, expected_mimes = spec
    if not detected_mime:
        return _result(
            "FAIL",
            unknown_action,
            "UNKNOWN_MAGIC_SIGNATURE",
            f"Could not verify binary magic bytes for .{ext}.",
            detected_mime=None,
            category=category,
        )

    # Allow container overlaps cleanly (e.g., ZIP-backed OOXML docx/xlsx/pptx or quicktime/mp4)
    magic_matches = detected_mime in expected_mimes or (
        ext in ("docx", "xlsx", "pptx") and detected_mime in ("application/zip", "application/octet-stream")
    )
    if not magic_matches:
        return _result(
            "FAIL",
            "QUARANTINE",
            "MIME_MAGIC_MISMATCH",
            f"File extension '.{ext}' does not match detected binary signature ({detected_mime}).",
            detected_mime=detected_mime,
            category=category,
        )

    # Reject browser claimed MIME spoofing if explicit non-generic MIME contradicts detected category
    claimed_clean = (claimed_mime or "").lower().split(";")[0].strip()
    if claimed_clean and claimed_clean not in ("application/octet-stream", "binary/octet-stream"):
        expected_prefixes = {m.split("/")[0] for m in expected_mimes}
        claimed_prefix = claimed_clean.split("/")[0]
        if (
            claimed_clean not in expected_mimes
            and claimed_prefix not in expected_prefixes
            and not (ext in ("docx", "xlsx", "pptx", "csv") and claimed_clean in ("application/zip", "application/vnd.ms-excel", "text/plain"))
        ):
            return _result(
                "FAIL",
                "QUARANTINE",
                "CLAIMED_MIME_MISMATCH",
                f"Declared MIME ({claimed_clean}) conflicts with verified signature ({detected_mime}).",
                detected_mime=detected_mime,
                category=category,
            )

    if ext == "svg":
        if not Config.SVG_ALLOW_SANITIZED:
            return _result("FAIL", "DENY", "SVG_DISABLED", "SVG uploads are disabled in configuration.", detected_mime=detected_mime, category=category)
        svg_ok, svg_reason = _inspect_svg(staging_path)
        if not svg_ok:
            return _result("FAIL", "QUARANTINE", "UNSAFE_SVG_CONTENT", svg_reason, detected_mime=detected_mime, category=category)

    canonical_mime = detected_mime
    if ext in ("docx", "xlsx", "pptx"):
        canonical_mime = next(iter(expected_mimes - {"application/zip"}), detected_mime)

    return _result(
        "PASS",
        "ALLOW",
        "FILE_TYPE_VERIFIED",
        f"Verified .{ext} matches {canonical_mime} signature.",
        detected_mime=canonical_mime,
        category=category,
    )
