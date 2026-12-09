r"""
Section D Account Deletion Verification Script
1. Can verify an already-deleted user_id:
     .\.venv\Scripts\python.exe scripts\verify_delete_cleanup.py --user-id <uuid>
2. Or run a full live end-to-end cleanup check (creates temporary user, deletes via
   ordered cleanup, asserts 0 rows in all 4 tables + auth.admin.get_user_by_id fails).

SQL Queries (run in Supabase Dashboard -> SQL Editor for any <USER_UUID>):
  select count(*) as profiles_count from public.profiles where id = '<USER_UUID>';
  select count(*) as templates_count from public.keystroke_templates where user_id = '<USER_UUID>';
  select count(*) as attempts_count from public.login_attempts where user_id = '<USER_UUID>';
  select count(*) as resets_count from public.password_resets where user_id = '<USER_UUID>';
  select count(*) as auth_users_count from auth.users where id = '<USER_UUID>';
"""
import argparse
import sys
import uuid
from pathlib import Path

BACKEND_ROOT = Path(__file__).resolve().parents[1]
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from config import Config  # noqa: E402
from services.crypto import encode_pg_bytea, encrypt_template  # noqa: E402
from services.keystroke import build_median_template  # noqa: E402
from services.supabase_client import get_admin_client  # noqa: E402


def verify_zero_remnants(admin, user_id: str) -> None:
    checks = [
        ("keystroke_templates", "user_id"),
        ("login_attempts", "user_id"),
        ("password_resets", "user_id"),
        ("profiles", "id"),
    ]
    for table, col in checks:
        rows = admin.table(table).select("*").eq(col, user_id).execute().data or []
        print(f"  {table:<22} remaining rows: {len(rows)}")
        assert len(rows) == 0, f"Found {len(rows)} leftover row(s) in {table}!"

    auth_gone = False
    try:
        res = admin.auth.admin.get_user_by_id(user_id)
        if not getattr(res, "user", None):
            auth_gone = True
    except Exception:
        auth_gone = True

    print(f"  {'auth.users':<22} removed: {auth_gone}")
    assert auth_gone, "Supabase Auth user still exists!"


def main():
    parser = argparse.ArgumentParser(description="Verify complete Supabase deletion cleanup.")
    parser.add_argument("--user-id", help="Check an existing deleted user UUID across all tables & auth.")
    args = parser.parse_args()

    admin = get_admin_client()

    if args.user_id:
        print(f"Verifying zero remnants for user_id={args.user_id}:")
        verify_zero_remnants(admin, args.user_id)
        print("OK: All tables and auth.users are clean.")
        return

    # Full automated create -> delete -> assert zero remnants
    suffix = uuid.uuid4().hex[:8]
    email = f"verify_del_{suffix}@example.com"
    username = f"vdel_{suffix}"
    created = admin.auth.admin.create_user(
        {"email": email, "password": "VerifyDelete9!", "email_confirm": True}
    )
    uid = created.user.id
    print(f"Created temporary test user {uid} ({email})")

    tpl = build_median_template(
        [
            [
                {
                    "key": ch,
                    "code": f"K{i}",
                    "dwell": 70.0 + (i % 7) * 4,
                    "flight": 0.0 if i == 0 else 55.0 + (i % 5) * 6,
                    "t": i * 130.0,
                }
                for i, ch in enumerate(Config.ENROLLMENT_PHRASE)
            ]
        ],
        85.0,
    )
    nonce_b, cipher_b = encrypt_template(tpl, Config.KEYSTROKE_ENC_KEY)

    admin.table("profiles").insert(
        {"id": uid, "username": username, "email": email, "role": "USER", "tier": "Guardian", "tier_locked": True}
    ).execute()
    admin.table("keystroke_templates").insert(
        {"user_id": uid, "nonce": encode_pg_bytea(nonce_b), "ciphertext": encode_pg_bytea(cipher_b), "enrolled_wpm": 85.0}
    ).execute()
    admin.table("login_attempts").insert(
        {"user_id": uid, "ip": "127.0.0.1", "success": True, "reason": "VERIFIED"}
    ).execute()
    admin.table("password_resets").insert(
        {"user_id": uid, "token_hash": uuid.uuid4().hex * 2, "expires_at": "2030-01-01T00:00:00Z"}
    ).execute()

    print("Running ordered full cleanup...")
    admin.table("keystroke_templates").delete().eq("user_id", uid).execute()
    admin.table("login_attempts").delete().eq("user_id", uid).execute()
    admin.table("password_resets").delete().eq("user_id", uid).execute()
    admin.table("profiles").delete().eq("id", uid).execute()
    admin.auth.admin.delete_user(uid)

    verify_zero_remnants(admin, uid)
    print("OK: Verified zero rows in all tables and auth.users cleared.")


if __name__ == "__main__":
    main()
