"""
MFBAS Backend Configuration
Single source of truth on the backend (mirrored by frontend/src/config/rules.js).
"""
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
    COOKIE_SECURE: bool = os.getenv("COOKIE_SECURE", "0") == "1" or (
        FRONTEND_URL.startswith("https://") and not DEBUG
    )
    SESSION_TTL_SECONDS: int = int(os.getenv("SESSION_TTL_SECONDS", str(60 * 60 * 8)))
    CHALLENGE_TTL_SECONDS: int = 300
    RESET_TOKEN_TTL_MINUTES: int = 15

    # Gmail Delivery (SMTP App Password or Gmail API OAuth2)
    MAIL_TRANSPORT: str = os.getenv("MAIL_TRANSPORT", "smtp").lower()
    GMAIL_EMAIL: str = (os.getenv("GMAIL_EMAIL") or os.getenv("GMAIL_USER") or "").strip()
    GMAIL_APP_PASSWORD: str = (
        os.getenv("GMAIL_APP_PASSWORD") or os.getenv("GMAIL_PASS") or ""
    ).strip()
    SMTP_SERVER: str = os.getenv("SMTP_SERVER", "smtp.gmail.com").strip()
    SMTP_PORT: int = int(os.getenv("SMTP_PORT", "465"))
    GMAIL_CLIENT_ID: str = os.getenv("GMAIL_CLIENT_ID", "").strip()
    GMAIL_CLIENT_SECRET: str = os.getenv("GMAIL_CLIENT_SECRET", "").strip()
    GMAIL_OAUTH_REFRESH_TOKEN: str = os.getenv("GMAIL_OAUTH_REFRESH_TOKEN", "").strip()

    # Keystroke & Authentication Policy Rules (configurable)
    ENROLLMENT_PHRASE: str = "The quick neon fox jumps over the secure dog."
    MIN_ELIGIBLE_WPM: int = 65
    MIN_MFBAS_WPM: int = 75
    MIN_PHRASE_TOTAL_MS: float = 1500.0
    KEYSTROKE_MATCH_THRESHOLD: float = 80.0
    STRICT_TIER_MATCH: bool = os.getenv("STRICT_TIER_MATCH", "0") == "1"
    MAX_FAILED_ATTEMPTS: int = 5
    LOCKOUT_WINDOW_MINUTES: int = 15

    # Tier Boundaries (inclusive lower bound, evaluated top-down)
    TIERS = [
        {"min_wpm": 95, "max_wpm": float("inf"), "name": "Phantom"},
        {"min_wpm": 90, "max_wpm": 94.99, "name": "Guardian"},
        {"min_wpm": 80, "max_wpm": 89.99, "name": "Sentinel"},
        {"min_wpm": 75, "max_wpm": 79.99, "name": "Initiate"},
    ]
    BASIC_TIER_NAME: str = "Initiate (Pending 75+ WPM)"


def assign_tier_for_wpm(wpm: float) -> str:
    """Assigns biometric tier from recomputed enrollment WPM (inclusive lower bound)."""
    for tier in Config.TIERS:
        if wpm >= tier["min_wpm"]:
            return tier["name"]
    return Config.BASIC_TIER_NAME


def is_wpm_in_tier(wpm: float, tier_name: str) -> bool:
    """Checks whether a login speed falls within the user's locked tier boundaries."""
    for tier in Config.TIERS:
        if tier["name"] == tier_name:
            return tier["min_wpm"] <= wpm <= tier["max_wpm"]
    # Pending basic-tier accounts still only require >= MIN_MFBAS_WPM on login
    return wpm >= Config.MIN_MFBAS_WPM
