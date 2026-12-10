"""
Supabase Service Client Helpers
Uses SUPABASE_SECRET_KEY strictly on the backend.
Maintains warm singleton clients + pooled keepalive httpx connection for password checks
to eliminate per-request create_client() TLS/client construction overhead.
"""
from functools import lru_cache
import logging

import httpx
from supabase import Client, ClientOptions, create_client

from config import Config
from services.avatar import ensure_private_avatars_bucket

logger = logging.getLogger("mfbas.supabase")

_AUTH_HTTP_CLIENT: httpx.Client | None = None


def _get_auth_http_client() -> httpx.Client:
    """Returns pooled persistent httpx.Client shared across password checks."""
    global _AUTH_HTTP_CLIENT
    if _AUTH_HTTP_CLIENT is None:
        _AUTH_HTTP_CLIENT = httpx.Client(
            timeout=httpx.Timeout(10.0, connect=5.0),
            limits=httpx.Limits(max_connections=20, max_keepalive_connections=10),
        )
    return _AUTH_HTTP_CLIENT


@lru_cache(maxsize=1)
def get_admin_client() -> Client:
    """Returns singleton service-role Supabase client for privileged DB & Auth Admin ops."""
    if not Config.SUPABASE_URL or not Config.SUPABASE_SECRET_KEY:
        raise RuntimeError("SUPABASE_URL and SUPABASE_SECRET_KEY must be configured.")

    options = ClientOptions(auto_refresh_token=False, persist_session=False)
    return create_client(Config.SUPABASE_URL, Config.SUPABASE_SECRET_KEY, options=options)


def warm_supabase_clients() -> None:
    """Pre-initializes admin client, opens keepalive sockets, and ensures private avatars bucket at startup."""
    if not Config.SUPABASE_URL or not Config.SUPABASE_SECRET_KEY:
        return
    try:
        admin = get_admin_client()
        admin.table("profiles").select("id").limit(1).execute()
        _get_auth_http_client().get(
            f"{Config.SUPABASE_URL.rstrip('/')}/auth/v1/health",
            headers={"apikey": Config.SUPABASE_SECRET_KEY},
        )
        # Ensure private Storage bucket 'avatars' exists on startup
        ensure_private_avatars_bucket(admin)
    except Exception as exc:
        logger.warning(f"supabase_warmup_skipped reason={type(exc).__name__}")


def verify_user_password(email: str, password: str) -> bool:
    """
    Verifies user email & password via pooled keepalive GoTrue request without
    creating a brand-new Supabase client on every request.
    """
    if not email or not password or not Config.SUPABASE_URL or not Config.SUPABASE_SECRET_KEY:
        return False
    try:
        resp = _get_auth_http_client().post(
            f"{Config.SUPABASE_URL.rstrip('/')}/auth/v1/token?grant_type=password",
            headers={
                "apikey": Config.SUPABASE_SECRET_KEY,
                "Content-Type": "application/json",
            },
            json={"email": email, "password": password},
        )
        if resp.status_code != 200:
            return False
        data = resp.json()
        return bool(data.get("user") or data.get("access_token"))
    except Exception:
        return False


def classify_supabase_error(exc: Exception, default_code: str = "DATABASE_ERROR", default_message: str = "Unable to access Supabase database.") -> tuple[int, str, str]:
    """Maps PostgREST / transport failures to actionable HTTP status, code, and user message."""
    err_str = str(exc)
    err_type = type(exc).__name__

    if "PGRST205" in err_str or "Could not find the table" in err_str:
        if "otp_codes" in err_str:
            return (
                503,
                "SCHEMA_NOT_READY",
                "OTP table 'otp_codes' is missing. Run the otp_codes SQL block from backend/supabase_migration.sql in your Supabase SQL Editor.",
            )
        if "keystroke_sessions" in err_str:
            return (
                503,
                "SCHEMA_NOT_READY",
                "Analytics table 'keystroke_sessions' is missing. Run the updated backend/supabase_migration.sql in your Supabase SQL Editor.",
            )
        return (
            503,
            "SCHEMA_NOT_READY",
            "Supabase tables are missing. Run backend/supabase_migration.sql in your Supabase SQL Editor first.",
        )

    if any(col in err_str for col in ("42703", "enrollment_status", "avatar_path", "display_name", "avatar_updated_at", "target_email")):
        return (
            503,
            "SCHEMA_NOT_READY",
            "Required profile/OTP columns are missing. Run the updated backend/supabase_migration.sql in your Supabase SQL Editor.",
        )

    if "42501" in err_str or "permission denied for table" in err_str:
        return (
            503,
            "DB_PERMISSION_DENIED",
            "Supabase service_role lacks table privileges. Run the GRANT statements in backend/supabase_migration.sql in your Supabase SQL Editor.",
        )

    if "ConnectError" in err_type or "Timeout" in err_type or "getaddrinfo" in err_str:
        return (
            503,
            "SUPABASE_UNREACHABLE",
            "Cannot reach Supabase database. Check internet access and SUPABASE_URL.",
        )

    return 500, default_code, default_message
