"""
MFBAS Backend Configuration
Single source of truth for all speed, band, enrollment, matching, and lockout values.
Mirrored by frontend/src/config/rules.js.
"""
import math
import os
from dotenv import load_dotenv

load_dotenv()


class Config:
    # Core Supabase & Encryption Secrets (backend only)
    SUPABASE_URL: str = os.getenv("SUPABASE_URL", "").strip()
    SUPABASE_SECRET_KEY: str = os.getenv("SUPABASE_SECRET_KEY", "").strip()
    KEYSTROKE_ENC_KEY: str = os.getenv("KEYSTROKE_ENC_KEY", "").strip()
    JWT_SECRET: str = os.getenv("JWT_SECRET", "").strip()

    # App & CORS
    FRONTEND_URL: str = os.getenv("FRONTEND_URL", "http://localhost:5173").rstrip("/")
    DEBUG: bool = os.getenv("FLASK_DEBUG", "0") == "1"
    ENV: str = os.getenv("FLASK_ENV", "production")

    # Cookie & Session Security
    SESSION_COOKIE_NAME: str = "mfbas_session"
    CSRF_COOKIE_NAME: str = "mfbas_csrf"
    LOCKDOWN_COOKIE_NAME: str = "mfbas_lockdown"
    COOKIE_SECURE: bool = os.getenv("COOKIE_SECURE", "0") == "1" or (
        FRONTEND_URL.startswith("https://") and not DEBUG
    )
    SESSION_TTL_SECONDS: int = int(os.getenv("SESSION_TTL_SECONDS", str(60 * 60 * 8)))
    CHALLENGE_TTL_SECONDS: int = 300
    RESET_TOKEN_TTL_MINUTES: int = 15

    # Gmail Delivery & Security Notifications (SMTP App Password or Gmail API OAuth2)
    MAIL_TRANSPORT: str = os.getenv("MAIL_TRANSPORT", "smtp").lower()
    GMAIL_EMAIL: str = (os.getenv("GMAIL_EMAIL") or os.getenv("GMAIL_USER") or "").strip()
    GMAIL_APP_PASSWORD: str = (
        os.getenv("GMAIL_APP_PASSWORD") or os.getenv("GMAIL_PASS") or ""
    ).strip()
    SMTP_SERVER: str = os.getenv("SMTP_SERVER", "smtp.gmail.com").strip()
    SMTP_PORT: int = int(os.getenv("SMTP_PORT", "587"))
    GMAIL_CLIENT_ID: str = os.getenv("GMAIL_CLIENT_ID", "").strip()
    GMAIL_CLIENT_SECRET: str = os.getenv("GMAIL_CLIENT_SECRET", "").strip()
    GMAIL_OAUTH_REFRESH_TOKEN: str = (
        os.getenv("GMAIL_REFRESH_TOKEN") or os.getenv("GMAIL_OAUTH_REFRESH_TOKEN") or ""
    ).strip()
    MAIL_FROM_NAME: str = os.getenv("MAIL_FROM_NAME", "MFBAS Security").strip()
    MAIL_TZ: str = os.getenv("MAIL_TZ", "Asia/Kolkata").strip()
    LOGIN_EMAIL_COOLDOWN_SECONDS: int = int(os.getenv("LOGIN_EMAIL_COOLDOWN_SECONDS", "60"))
    NOTIFY_ON_ACCOUNT_DELETED: bool = os.getenv("NOTIFY_ON_ACCOUNT_DELETED", "1") == "1"
    NOTIFY_ON_KEYSTROKE_RESET: bool = os.getenv("NOTIFY_ON_KEYSTROKE_RESET", "1") == "1"
    NOTIFY_ON_PASSWORD_CHANGED: bool = os.getenv("NOTIFY_ON_PASSWORD_CHANGED", "1") == "1"
    # Email confirmation toggle for Edit Profile metadata changes
    NOTIFY_ON_PROFILE_UPDATE: bool = os.getenv("NOTIFY_ON_PROFILE_UPDATE", "1") == "1"

    # OTP ZEN & Mobile Device Policy Constants
    OTP_PEPPER: str = (os.getenv("OTP_PEPPER") or "").strip()
    OTP_LENGTH: int = int(os.getenv("OTP_LENGTH", "5"))
    OTP_TTL_SECONDS: int = int(os.getenv("OTP_TTL_SECONDS", "300"))
    # One wrong OTP code (after password passed and code issued) triggers lockdown immediately
    OTP_MAX_ATTEMPTS: int = 1
    # Signed-in Edit Profile email-change OTP retains multi-try allowance (never locks login)
    EMAIL_CHANGE_OTP_MAX_ATTEMPTS: int = int(os.getenv("EMAIL_CHANGE_OTP_MAX_ATTEMPTS", "5"))
    OTP_RESEND_COOLDOWN_SECONDS: int = int(os.getenv("OTP_RESEND_COOLDOWN_SECONDS", "30"))
    OTP_MAX_RESENDS_PER_15M: int = int(os.getenv("OTP_MAX_RESENDS_PER_15M", "3"))
    OTP_LOCKOUT_MINUTES: int = int(os.getenv("OTP_LOCKOUT_MINUTES", "15"))
    OTP_REQUESTS_PER_HOUR: int = int(os.getenv("OTP_REQUESTS_PER_HOUR", "10"))
    ALLOW_MOBILE_REGISTER: bool = os.getenv("ALLOW_MOBILE_REGISTER", "1") == "1"

    # Security Lockdown Triggers & Timings
    LOCKDOWN_KEYSTROKE_FAILS: int = 8      # Post-password keystroke failures triggering lockdown
    LOCKDOWN_SECONDS: int = 120            # Initial red-screen lockdown duration (2 minutes)
    LOCKDOWN_EXTENDED_SECONDS: int = 300   # Extended duration when user taps NO, NOT ME (5 minutes)
    LOCKDOWN_EMAIL_TOKEN_TTL: int = 900    # Single-use email decision token lifetime (15 minutes)

    # Multi-Account / Sub-Account Policy (Main can manage up to MAX_SUB_ACCOUNTS children)
    MAX_SUB_ACCOUNTS: int = int(os.getenv("MAX_SUB_ACCOUNTS", "2"))
    # Strict role inheritance: sub accounts strictly inherit their primary account's role (ADMIN->ADMIN, USER->USER)
    ENFORCE_SAME_ROLE_FOR_SUB: bool = os.getenv("ENFORCE_SAME_ROLE_FOR_SUB", "1") == "1"
    # Security note: when ENFORCE_SAME_ROLE_FOR_SUB is False and this is True, a USER main could
    # create an ADMIN sub account (privilege escalation risk). Default False safely prevents escalation.
    ALLOW_SUB_ROLE_ESCALATION: bool = os.getenv("ALLOW_SUB_ROLE_ESCALATION", "0") == "1"
    REQUIRE_PASSWORD_CONFIRM_ON_ADD: bool = os.getenv("REQUIRE_PASSWORD_CONFIRM_ON_ADD", "0") == "1"
    SUB_ACCOUNT_CASCADE_ON_MAIN_DELETE: bool = os.getenv("SUB_ACCOUNT_CASCADE_ON_MAIN_DELETE", "1") == "1"
    ALLOW_MAIN_TO_REMOVE_SUB: bool = os.getenv("ALLOW_MAIN_TO_REMOVE_SUB", "1") == "1"

    # Recovery Email (Backup Access) Settings
    BACKUP_CODE_LENGTH: int = int(os.getenv("BACKUP_CODE_LENGTH", "5"))
    BACKUP_CODE_TTL_SECONDS: int = int(os.getenv("BACKUP_CODE_TTL_SECONDS", "600"))
    BACKUP_MAX_ATTEMPTS: int = int(os.getenv("BACKUP_MAX_ATTEMPTS", "5"))
    BACKUP_RESEND_COOLDOWN_SECONDS: int = int(os.getenv("BACKUP_RESEND_COOLDOWN_SECONDS", "30"))
    BACKUP_MAX_RESENDS_PER_15M: int = int(os.getenv("BACKUP_MAX_RESENDS_PER_15M", "3"))
    BACKUP_MAX_CHANGES_PER_DAY: int = int(os.getenv("BACKUP_MAX_CHANGES_PER_DAY", "5"))
    BACKUP_ACTIVATION_DELAY_HOURS: int = int(os.getenv("BACKUP_ACTIVATION_DELAY_HOURS", "0"))

    # Enrollment & Phrase Settings
    ENROLLMENT_PHRASE: str = "The quick neon fox jumps over the secure dog."
    ENROLL_SAMPLES: int = 3              # Number of enrollment rounds (3 rounds)
    ENROLL_METHOD: str = "best2"         # "best2" | "median" | "mean"
    ALLOW_PENDING_ACCOUNT: bool = False  # Reject 65-74.9 enrolled speed cleanly (no half-working account)

    # Speed Gates & 5-WPM Band Formula Constants
    MIN_ELIGIBLE_WPM: int = 65           # Per-round minimum WPM during enrollment
    MIN_MFBAS_WPM: int = 75              # Overall enrolled / login minimum MFBAS speed
    MIN_PHRASE_TOTAL_MS: float = 1500.0  # Reject impossible sub-1.5s payloads
    BAND_WIDTH: int = 5
    BAND_GRACE: int = 2                  # Login allowed range: max(75, band_start - 2) .. band_end + 2
    ENFORCE_BAND_MATCH: bool = os.getenv("ENFORCE_BAND_MATCH", "1") == "1"

    # Light Scale-Invariant Rhythm Matching & EMA Adaptation Constants
    KEYSTROKE_MATCH_THRESHOLD: float = 50.0  # Pass when >= 50% of normalized key steps match
    KEYSTROKE_REL_TOLERANCE: float = 0.50    # |ref - cur| <= max(0.50 * ref, 0.35)
    KEYSTROKE_ABS_TOLERANCE: float = 0.35
    TEMPLATE_EMA_ALPHA: float = 0.15         # 15% learning weight after successful login

    # Lockout Policy
    MAX_FAILED_ATTEMPTS: int = 8
    LOCKOUT_WINDOW_MINUTES: int = 15

    # Five 5-WPM Bands (75-80 Initiate, 80-85 Sentinel, 85-90 Guardian, 90-95 Vanguard, 95+ Phantom)
    BANDS = [
        {"min_wpm": 75, "max_wpm": 80, "name": "Initiate"},
        {"min_wpm": 80, "max_wpm": 85, "name": "Sentinel"},
        {"min_wpm": 85, "max_wpm": 90, "name": "Guardian"},
        {"min_wpm": 90, "max_wpm": 95, "name": "Vanguard"},
        {"min_wpm": 95, "max_wpm": float("inf"), "name": "Phantom"},
    ]
    TIERS = BANDS
    BASIC_TIER_NAME: str = "Initiate (Below 75 WPM)"


def compute_enrolled_wpm(round_wpms: list[float], method: str | None = None) -> float:
    """
    Computes enrolled_wpm from round WPMs using ENROLL_METHOD:
    - 'best2': (best + second_best) / 2
    - 'median': statistical median
    - 'mean': arithmetic mean
    """
    if not round_wpms:
        return 0.0
    chosen = (method or Config.ENROLL_METHOD).lower()
    if chosen == "best2" and len(round_wpms) >= 2:
        top_two = sorted((float(w) for w in round_wpms), reverse=True)[:2]
        return round((top_two[0] + top_two[1]) / 2.0, 2)
    if chosen == "mean":
        return round(sum(float(w) for w in round_wpms) / len(round_wpms), 2)
    sorted_vals = sorted(float(w) for w in round_wpms)
    mid = len(sorted_vals) // 2
    if len(sorted_vals) % 2 == 1:
        return round(sorted_vals[mid], 2)
    return round((sorted_vals[mid - 1] + sorted_vals[mid]) / 2.0, 2)


def get_band_for_wpm(enrolled_wpm: float) -> dict:
    """
    Applies exact formula:
      band_start = min(75 + 5 * floor((enrolled_wpm - 75) / 5), 95)
    Lower bound inclusive; top band (95+) has no upper limit.
    """
    if enrolled_wpm < Config.MIN_MFBAS_WPM:
        return {"min_wpm": 65, "max_wpm": 75, "name": Config.BASIC_TIER_NAME}

    band_start = min(
        75 + Config.BAND_WIDTH * math.floor((enrolled_wpm - 75.0) / Config.BAND_WIDTH),
        95,
    )
    for band in Config.BANDS:
        if band["min_wpm"] == band_start:
            return band
    return Config.BANDS[-1]


def assign_tier_for_wpm(wpm: float) -> str:
    """Returns locked band/tier name for an enrolled speed."""
    return get_band_for_wpm(wpm)["name"]


def get_band_bounds_by_name(band_name: str) -> tuple[float, float]:
    """Returns raw (band_start, band_end) for a named band."""
    for band in Config.BANDS:
        if band["name"] == band_name:
            return float(band["min_wpm"]), float(band["max_wpm"])
    return float(Config.MIN_MFBAS_WPM), float("inf")


def get_allowed_login_range(band_name: str) -> tuple[float, float]:
    """
    Applies Formula 4 (BAND_GRACE = 2):
      min_allowed = max(75, band_start - 2)
      max_allowed = band_end + 2 (or inf for top Phantom band)
    """
    band_start, band_end = get_band_bounds_by_name(band_name)
    low = float(max(Config.MIN_MFBAS_WPM, band_start - Config.BAND_GRACE))
    high = float("inf") if math.isinf(band_end) else float(band_end + Config.BAND_GRACE)
    return low, high


def is_wpm_in_tier(wpm: float, tier_name: str) -> bool:
    """Checks Formula 4: max(75, band_start - 2) <= login_wpm <= band_end + 2."""
    low, high = get_allowed_login_range(tier_name)
    return low <= wpm <= high
