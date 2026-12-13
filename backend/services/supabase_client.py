"""
Supabase Service Client Helpers
Uses SUPABASE_SECRET_KEY strictly on the backend.
Maintains warm singleton clients + pooled keepalive httpx connection for password checks
to eliminate per-request create_client() TLS/client construction overhead.
"""
import logging
import threading

import httpx
from supabase import Client, ClientOptions, create_client

from config import Config
from services.avatar import ensure_private_avatars_bucket
from services.vault_storage import ensure_private_vault_buckets

logger = logging.getLogger("mfbas.supabase")

_THREAD_LOCAL = threading.local()


def _get_thread_httpx_client() -> httpx.Client:
    """Returns per-thread HTTP/1.1 keepalive httpx.Client so concurrent threads never collide on HTTP/2."""
    client = getattr(_THREAD_LOCAL, "http_client", None)
    if client is None or client.is_closed:
        client = httpx.Client(
            http2=False,
            timeout=httpx.Timeout(10.0, connect=4.0),
            limits=httpx.Limits(max_connections=20, max_keepalive_connections=10),
        )
        _THREAD_LOCAL.http_client = client
    return client


def get_admin_client() -> Client:
    """Returns thread-local warm service-role Supabase client using HTTP/1.1 keepalive."""
    if not Config.SUPABASE_URL or not Config.SUPABASE_SECRET_KEY:
        raise RuntimeError("SUPABASE_URL and SUPABASE_SECRET_KEY must be configured.")

    cached = getattr(_THREAD_LOCAL, "admin_client", None)
    if cached is not None:
        return cached

    options = ClientOptions(
        auto_refresh_token=False,
        persist_session=False,
        httpx_client=_get_thread_httpx_client(),
    )
    client = create_client(Config.SUPABASE_URL, Config.SUPABASE_SECRET_KEY, options=options)
    _THREAD_LOCAL.admin_client = client
    return client


def warm_supabase_clients() -> None:
    """Pre-initializes admin client, opens keepalive sockets, and ensures private avatars bucket at startup."""
    if not Config.SUPABASE_URL or not Config.SUPABASE_SECRET_KEY:
        return
    try:
        admin = get_admin_client()
        admin.table("profiles").select("id").limit(1).execute()
        _get_thread_httpx_client().get(
            f"{Config.SUPABASE_URL.rstrip('/')}/auth/v1/health",
            headers={"apikey": Config.SUPABASE_SECRET_KEY},
        )
        # Ensure private Storage bucket 'avatars' exists on startup
        ensure_private_avatars_bucket(admin)
        # Ensure private Vault/Quarantine Storage buckets exist when using Supabase Storage
        if Config.STORAGE_PROVIDER == "supabase":
            ensure_private_vault_buckets(admin)
    except Exception as exc:
        logger.warning(f"supabase_warmup_skipped reason={type(exc).__name__}")


def verify_user_password(email: str, password: str) -> bool:
    """
    Verifies user email & password via thread-local HTTP/1.1 keepalive GoTrue request without
    creating a brand-new Supabase client on every request.
    """
    if not email or not password or not Config.SUPABASE_URL or not Config.SUPABASE_SECRET_KEY:
        return False
    url = f"{Config.SUPABASE_URL.rstrip('/')}/auth/v1/token?grant_type=password"
    headers = {
        "apikey": Config.SUPABASE_SECRET_KEY,
        "Content-Type": "application/json",
    }
    payload = {"email": email, "password": password}
    for attempt in range(2):
        try:
            resp = _get_thread_httpx_client().post(url, headers=headers, json=payload)
            if resp.status_code != 200:
                return False
            data = resp.json()
            return bool(data.get("user") or data.get("access_token"))
        except Exception:
            # Recycle dropped keepalive socket once on stale connection before failing
            if attempt == 0:
                try:
                    old = getattr(_THREAD_LOCAL, "http_client", None)
                    if old is not None and not old.is_closed:
                        old.close()
                except Exception:
                    pass
                _THREAD_LOCAL.http_client = None
                _THREAD_LOCAL.admin_client = None
                continue
            return False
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
        if "lockdowns" in err_str or "lockdown_tokens" in err_str:
            return (
                503,
                "SCHEMA_NOT_READY",
                "Security lockdown tables are missing. Run the updated backend/supabase_migration.sql in your Supabase SQL Editor.",
            )
        if any(
            t in err_str
            for t in ("vault_files", "import_jobs", "file_scan_results", "quarantine_files", "abac_policies", "vault_audit")
        ):
            return (
                503,
                "SCHEMA_NOT_READY",
                "File Vault / ABAC tables are missing. Run Section 13 of backend/supabase_migration.sql in your Supabase SQL Editor.",
            )
        return (
            503,
            "SCHEMA_NOT_READY",
            "Supabase tables are missing. Run backend/supabase_migration.sql in your Supabase SQL Editor first.",
        )

    if "SUB_ACCOUNT_LIMIT_REACHED" in err_str:
        return (409, "SUB_ACCOUNT_LIMIT", "You already have 2 sub accounts.")

    if "SUB_ACCOUNT_NESTING_FORBIDDEN" in err_str:
        return (403, "SUB_ACCOUNT_CANNOT_ADD", "Sub accounts cannot create nested sub accounts.")

    if "SUB_ROLE_MISMATCH" in err_str:
        return (403, "SUB_ROLE_MISMATCH", "Sub accounts must match your primary account role.")

    if any(
        col in err_str
        for col in (
            "42703",
            "enrollment_status",
            "avatar_path",
            "display_name",
            "avatar_updated_at",
            "target_email",
            "parent_id",
            "account_type",
            "created_by",
        )
    ):
        return (
            503,
            "SCHEMA_NOT_READY",
            "Required profile/sub-account columns are missing. Run the updated backend/supabase_migration.sql in your Supabase SQL Editor.",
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
