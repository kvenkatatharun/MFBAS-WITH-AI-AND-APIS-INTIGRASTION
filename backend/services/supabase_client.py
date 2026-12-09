"""
Supabase Service Client Helpers
Uses SUPABASE_SECRET_KEY strictly on the backend. Password verification uses an
isolated ephemeral client so the shared admin client authorization never mutates.
"""
from functools import lru_cache
from supabase import Client, ClientOptions, create_client

from config import Config


@lru_cache(maxsize=1)
def get_admin_client() -> Client:
    """Returns singleton service-role Supabase client for privileged DB & Auth Admin ops."""
    if not Config.SUPABASE_URL or not Config.SUPABASE_SECRET_KEY:
        raise RuntimeError("SUPABASE_URL and SUPABASE_SECRET_KEY must be configured.")

    options = ClientOptions(auto_refresh_token=False, persist_session=False)
    return create_client(Config.SUPABASE_URL, Config.SUPABASE_SECRET_KEY, options=options)


def verify_user_password(email: str, password: str) -> bool:
    """
    Verifies a user's email & password against Supabase Auth using an isolated
    ephemeral client so service-role state is never altered.
    """
    if not email or not password:
        return False
    try:
        options = ClientOptions(auto_refresh_token=False, persist_session=False)
        ephemeral = create_client(Config.SUPABASE_URL, Config.SUPABASE_SECRET_KEY, options=options)
        res = ephemeral.auth.sign_in_with_password({"email": email, "password": password})
        return bool(res and res.user)
    except Exception:
        return False


def classify_supabase_error(exc: Exception, default_code: str = "DATABASE_ERROR", default_message: str = "Unable to access Supabase database.") -> tuple[int, str, str]:
    """Maps PostgREST / transport failures to actionable HTTP status, code, and user message."""
    err_str = str(exc)
    err_type = type(exc).__name__

    if "PGRST205" in err_str or "Could not find the table" in err_str:
        return (
            503,
            "SCHEMA_NOT_READY",
            "Supabase tables are missing. Run backend/supabase_migration.sql in your Supabase SQL Editor first.",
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
