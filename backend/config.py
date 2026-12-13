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
    # Friendly Risk Security Report emails when risk score increases meaningfully
    NOTIFY_ON_RISK_INCREASE: bool = os.getenv("NOTIFY_ON_RISK_INCREASE", "1") == "1"
    RISK_ALERT_MIN_DELTA: float = float(os.getenv("RISK_ALERT_MIN_DELTA", "4.0"))
    RISK_ALERT_EMAIL_COOLDOWN_SECONDS: int = int(os.getenv("RISK_ALERT_EMAIL_COOLDOWN_SECONDS", "180"))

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

    # Server-Authoritative Advanced Risk Analysis Engine (Phase A)
    RISK_LOCKDOWN_SECONDS: int = int(os.getenv("RISK_LOCKDOWN_SECONDS", "10800"))  # Exact 3-hour critical risk lockdown
    RISK_CRITICAL_THRESHOLD: float = float(os.getenv("RISK_CRITICAL_THRESHOLD", "80"))
    RISK_POST_LOCKDOWN_SCORE: float = float(os.getenv("RISK_POST_LOCKDOWN_SCORE", "60"))
    ADMIN_CAN_RELEASE_RISK_LOCKDOWN: bool = os.getenv("ADMIN_CAN_RELEASE_RISK_LOCKDOWN", "0") == "1"

    RISK_BANDS: list[dict] = [
        {"name": "LOW", "min": 0, "max": 19},
        {"name": "MODERATE", "min": 20, "max": 39},
        {"name": "ELEVATED", "min": 40, "max": 59},
        {"name": "HIGH", "min": 60, "max": 79},
        {"name": "CRITICAL", "min": 80, "max": 100},
    ]

    # Risk Scoring Weights & Caps (Section B)
    RISK_KEYSTROKE_FAIL_POINTS: float = 4.0
    RISK_KEYSTROKE_BURST_5_TO_8_POINTS: float = 6.0
    RISK_KEYSTROKE_8TH_BONUS: float = 10.0
    RISK_OTP_WRONG_POINTS: float = 15.0
    RISK_OTP_EXPIRED_POINTS: float = 0.0
    RISK_CLAMAV_MALWARE_POINTS: float = 30.0
    RISK_CLAMAV_REPEAT_24H_POINTS: float = 40.0
    RISK_CLAMAV_UNAVAILABLE_POINTS: float = 0.0
    RISK_ABAC_ORDINARY_DENY_POINTS: float = 0.0
    RISK_ABAC_SUSPICIOUS_BASE_POINTS: float = 5.0
    RISK_ABAC_REPEATED_DENY_POINTS: float = 8.0
    RISK_ABAC_FOREIGN_FILE_POINTS: float = 12.0
    RISK_ABAC_BURST_BONUS: float = 10.0
    RISK_WRONG_PASSWORD_POINTS: float = 1.0
    RISK_WRONG_PASSWORD_CAP_PER_HOUR: float = 10.0

    # Recovery & Decay Constants (Section B)
    RISK_RECOVERY_KEYSTROKE_VERIFIED: float = -2.0
    RISK_RECOVERY_OTP_VERIFIED: float = -3.0
    RISK_RECOVERY_LOGIN_COMPLETE: float = -5.0
    RISK_RECOVERY_CLEAN_SCAN: float = -0.5
    RISK_RECOVERY_CLEAN_SCAN_DAILY_CAP: float = 3.0
    RISK_RECOVERY_NORMAL_ACCESS: float = -0.5
    RISK_RECOVERY_NORMAL_ACCESS_DAILY_CAP: float = 3.0
    RISK_RECOVERY_TRUSTED_DEVICE: float = -1.0
    RISK_TIME_DECAY_PER_24H: float = 3.0
    RISK_RECOVERY_CAP_24H: float = 15.0
    RISK_SERIOUS_HALF_LIFE_DAYS: float = 7.0
    RISK_SUMMARY_CACHE_TTL_SECONDS: float = 8.0

    # Risk Engine Phase B (Gemini AI Explanations — server-only key, PII redacted)
    GEMINI_API_KEY: str = os.getenv("GEMINI_API_KEY", "").strip()
    GEMINI_MODEL: str = os.getenv("GEMINI_MODEL", "gemini-2.5-flash").strip() or "gemini-2.5-flash"
    GEMINI_TIMEOUT_SECONDS: float = float(os.getenv("GEMINI_TIMEOUT_SECONDS", "4.5"))
    GEMINI_EXPLAIN_CACHE_TTL_SECONDS: float = 300.0

    # Risk Engine Phase C (IPinfo Geolocation, Device Memory & Multi-Signal Correlations)
    IPINFO_TOKEN: str = os.getenv("IPINFO_TOKEN", "").strip()
    IPINFO_TIMEOUT_SECONDS: float = float(os.getenv("IPINFO_TIMEOUT_SECONDS", "2.2"))
    IPINFO_CACHE_TTL_SECONDS: float = 1800.0
    RISK_TRUSTED_DEVICE_MIN_LOGINS: int = 1
    RISK_CORRELATION_WINDOW_SECONDS: int = 1800
    RISK_CONTEXT_UNKNOWN_DEVICE_SOLO_POINTS: float = 0.0
    RISK_CONTEXT_UNUSUAL_LOCATION_SOLO_POINTS: float = 0.0
    RISK_CONTEXT_FILE_ATTR_SOLO_POINTS: float = 0.0
    RISK_CORR_KS8_THEN_OTP_POINTS: float = 15.0
    RISK_CORR_UNKNOWN_DEV_UNUSUAL_LOC_POINTS: float = 8.0
    RISK_CORR_MALWARE_THEN_UPLOAD_POINTS: float = 15.0
    RISK_CORR_REPEATED_ABAC_SUSPICIOUS_POINTS: float = 10.0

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

    # File Vault & ABAC Policy Engine Settings
    STORAGE_PROVIDER: str = os.getenv("STORAGE_PROVIDER", "supabase").strip().lower()
    VAULT_BUCKET: str = os.getenv("VAULT_BUCKET", "vault").strip()
    QUARANTINE_BUCKET: str = os.getenv("QUARANTINE_BUCKET", "quarantine").strip()
    VAULT_STAGING_DIR: str = os.getenv("VAULT_STAGING_DIR", "").strip()
    LOCAL_VAULT_ROOT: str = os.getenv("LOCAL_VAULT_ROOT", "").strip()
    VAULT_UPLOAD_TIMEOUT_SECONDS: int = int(os.getenv("VAULT_UPLOAD_TIMEOUT_SECONDS", "300"))
    VAULT_STAGING_TTL_SECONDS: int = int(os.getenv("VAULT_STAGING_TTL_SECONDS", "1800"))
    # Note: Supabase Free Plan defaults to 50 MB max single file size; increase on Pro or local storage
    VAULT_MAX_FILE_BYTES: int = int(os.getenv("VAULT_MAX_FILE_BYTES", str(50 * 1024 * 1024)))
    VAULT_MAX_REQUEST_BYTES: int = int(os.getenv("VAULT_MAX_REQUEST_BYTES", str(100 * 1024 * 1024)))
    VAULT_DEFAULT_QUOTA_BYTES: int = int(os.getenv("VAULT_DEFAULT_QUOTA_BYTES", str(500 * 1024 * 1024)))
    VAULT_MIN_FREE_DISK_BYTES: int = int(os.getenv("VAULT_MIN_FREE_DISK_BYTES", str(250 * 1024 * 1024)))
    VAULT_SIGNED_URL_TTL_SECONDS: int = int(os.getenv("VAULT_SIGNED_URL_TTL_SECONDS", "60"))
    VAULT_MAX_FILES_PER_IMPORT: int = int(os.getenv("VAULT_MAX_FILES_PER_IMPORT", "10"))
    VAULT_PAGE_LIMIT_DEFAULT: int = 20

    # Policy 01: File Type Allow-list & Executable/Script Denylist
    EXTRA_ALLOWED_EXTENSIONS: tuple[str, ...] = tuple(
        ext.strip().lower().lstrip(".")
        for ext in os.getenv("EXTRA_ALLOWED_EXTENSIONS", "").split(",")
        if ext.strip()
    )
    UNKNOWN_FILE_ACTION: str = os.getenv("UNKNOWN_FILE_ACTION", "deny").strip().lower()
    SVG_ALLOW_SANITIZED: bool = os.getenv("SVG_ALLOW_SANITIZED", "1") == "1"

    # Policy 02: ClamAV Malware Scanning (clamd INSTREAM)
    CLAMAV_ENABLED: bool = os.getenv("CLAMAV_ENABLED", "1") == "1"
    CLAMAV_HOST: str = os.getenv("CLAMAV_HOST", "127.0.0.1").strip()
    CLAMAV_PORT: int = int(os.getenv("CLAMAV_PORT", "3310"))
    CLAMAV_SOCKET: str = os.getenv("CLAMAV_SOCKET", "").strip()
    CLAMAV_TIMEOUT_SECONDS: float = float(os.getenv("CLAMAV_TIMEOUT_SECONDS", "15"))
    # Never allow on scanner outage: valid choices are "quarantine" or "pending"
    CLAMAV_DOWN_ACTION: str = os.getenv("CLAMAV_DOWN_ACTION", "quarantine").strip().lower()
    VIRUSTOTAL_API_KEY: str = os.getenv("VIRUSTOTAL_API_KEY", "").strip()

    # Policy 03: Archive Limits & ZIP Bomb Protection
    ARCHIVE_MAX_FILES: int = int(os.getenv("ARCHIVE_MAX_FILES", "200"))
    ARCHIVE_MAX_UNCOMPRESSED_BYTES: int = int(
        os.getenv("ARCHIVE_MAX_UNCOMPRESSED_BYTES", str(150 * 1024 * 1024))
    )
    ARCHIVE_MAX_COMPRESSION_RATIO: float = float(os.getenv("ARCHIVE_MAX_COMPRESSION_RATIO", "50.0"))
    ARCHIVE_MAX_NESTED_DEPTH: int = int(os.getenv("ARCHIVE_MAX_NESTED_DEPTH", "3"))

    # Policy 04: Content Integrity & Security Hygiene
    OFFICE_MACRO_ACTION: str = os.getenv("OFFICE_MACRO_ACTION", "quarantine").strip().lower()
    PDF_ACTIVE_JS_ACTION: str = os.getenv("PDF_ACTIVE_JS_ACTION", "quarantine").strip().lower()
    DUPLICATE_HASH_ACTION: str = os.getenv("DUPLICATE_HASH_ACTION", "allow_with_flag").strip().lower()

    # Policy 05: User / Role / Ownership ABAC Defaults
    PRIMARY_CAN_VIEW_SUB_FILES: bool = os.getenv("PRIMARY_CAN_VIEW_SUB_FILES", "0") == "1"
    ADMIN_CAN_VIEW_QUARANTINE: bool = os.getenv("ADMIN_CAN_VIEW_QUARANTINE", "1") == "1"
    ADMIN_CAN_DOWNLOAD_ANY: bool = os.getenv("ADMIN_CAN_DOWNLOAD_ANY", "0") == "1"
    SUB_ALLOWED_MAX_RISK: int = int(os.getenv("SUB_ALLOWED_MAX_RISK", "59"))

    # Policy 06: Risk & Environment Scoring
    RISK_LOW_MAX: int = 34
    RISK_MEDIUM_MAX: int = 64
    RISK_QUARANTINE_MIN: int = 65
    RISK_DENY_MIN: int = 80
    RISK_MISSING_DATA_ACTION: str = os.getenv("RISK_MISSING_DATA_ACTION", "pending_review").strip().lower()
    RISK_UPLOAD_BURST_PER_MIN: int = int(os.getenv("RISK_UPLOAD_BURST_PER_MIN", "15"))

    # Phase B OAuth Integration Config (Google Drive)
    GOOGLE_DRIVE_CLIENT_ID: str = os.getenv("GOOGLE_DRIVE_CLIENT_ID", "").strip()
    GOOGLE_DRIVE_CLIENT_SECRET: str = os.getenv("GOOGLE_DRIVE_CLIENT_SECRET", "").strip()
    GOOGLE_DRIVE_REDIRECT_URI: str = os.getenv(
        "GOOGLE_DRIVE_REDIRECT_URI",
        "http://localhost:5001/api/google-drive/callback",
    ).strip()
    OAUTH_TOKEN_ENC_KEY: str = (os.getenv("OAUTH_TOKEN_ENC_KEY") or KEYSTROKE_ENC_KEY).strip()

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
