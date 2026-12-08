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
