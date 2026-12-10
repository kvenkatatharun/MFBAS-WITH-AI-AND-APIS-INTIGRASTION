"""
Server-Side Device Classification & Keystroke Capability Enforcement
- Never trusts client alone: parses server HTTP User-Agent + Client Hints
- Also consumes optional X-Device-Class header to catch iPadOS (reports Macintosh UA)
- Enforces Desktop/Laptop-only keystroke dynamics while keeping Windows touch laptops and real Macs eligible
"""
import re

MOBILE_UA_RE = re.compile(
    r"(iphone|ipod|windows phone|iemobile|blackberry|opera mini|mobile.*android|android.*mobile)",
    re.IGNORECASE,
)
TABLET_UA_RE = re.compile(
    r"(ipad|tablet|silk|kindle|playbook|sm-t|gt-p|Surface.*Duo)",
    re.IGNORECASE,
)
ANDROID_ANY_RE = re.compile(r"android", re.IGNORECASE)


def classify_device_from_headers(user_agent: str | None, hint: str | None = None, sec_ch_mobile: str | None = None) -> str:
    """
    Classifies incoming request device as 'mobile', 'tablet', or 'desktop'.
    Server User-Agent mobile/tablet signatures always win over any spoofed desktop hint.
    """
    ua = (user_agent or "").strip()
    normalized_hint = (hint or "").strip().lower()
    ch_mobile = (sec_ch_mobile or "").strip()

    # 1. Authoritative mobile User-Agent / Sec-CH-UA-Mobile signal
    if MOBILE_UA_RE.search(ua) or ch_mobile == "?1":
        return "mobile"

    # 2. Authoritative tablet User-Agent (or Android without Mobile token)
    if TABLET_UA_RE.search(ua) or (ANDROID_ANY_RE.search(ua) and "mobile" not in ua.lower()):
        return "tablet"

    # 3. Client hint catches iPadOS desktop-mode Safari & touch-first tablets reporting Macintosh/Linux
    if normalized_hint == "mobile":
        return "mobile"
    if normalized_hint == "tablet":
        return "tablet"

    return "desktop"


def classify_device(req) -> str:
    """Extracts and classifies device class from a Flask request object."""
    return classify_device_from_headers(
        user_agent=req.headers.get("User-Agent"),
        hint=req.headers.get("X-Device-Class"),
        sec_ch_mobile=req.headers.get("Sec-CH-UA-Mobile"),
    )


def is_keystroke_capable(req) -> bool:
    """Returns True strictly when the caller is classified as desktop or laptop."""
    return classify_device(req) == "desktop"


def device_display_label(device_class: str | None) -> str:
    """Human-readable label ('Mobile', 'Tablet', or 'Desktop')."""
    cls = (device_class or "desktop").strip().lower()
    if cls == "mobile":
        return "Mobile"
    if cls == "tablet":
        return "Tablet"
    return "Desktop"


def format_attempt_reason(base_reason: str, device_class: str | None) -> str:
    """
    Encodes device class inside login_attempts.reason cleanly without altering schema
    (e.g. 'VERIFIED_OTP_ZEN__MOBILE', 'INVALID_CREDENTIALS__DESKTOP').
    """
    clean_base = re.sub(r"__+(DESKTOP|TABLET|MOBILE)$", "", str(base_reason or "").strip().upper())
    suffix = (device_class or "desktop").strip().upper()
    if suffix not in ("DESKTOP", "TABLET", "MOBILE"):
        suffix = "DESKTOP"
    return f"{clean_base}__{suffix}"
