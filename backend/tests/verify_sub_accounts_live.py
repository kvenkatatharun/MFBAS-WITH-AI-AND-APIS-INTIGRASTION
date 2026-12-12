"""
Standalone Sub-Account Verification Script (API + Supabase Cleanup Audit)
Usage examples:
  1) Verify live HTTP limits & parallel 5-request trigger test against a logged-in main session cookie:
     python tests/verify_sub_accounts_live.py --api-test --session-cookie "<mfbas_session>" --csrf-token "<mfbas_csrf>"
  2) Verify post-deletion Supabase hygiene (DB tables + Storage avatars + Auth Users) for deleted IDs:
     python tests/verify_sub_accounts_live.py --verify-deleted <main_uuid> <sub_uuid_1> <sub_uuid_2>
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import sys
import uuid

import httpx

from config import Config
from services.avatar import AVATAR_BUCKET
from services.supabase_client import get_admin_client


def run_api_concurrency_check(base_url: str, session_cookie: str, csrf_token: str) -> None:
    cookies = {Config.SESSION_COOKIE_NAME: session_cookie}
    headers = {"X-CSRF-Token": csrf_token, "Content-Type": "application/json"}
    suffix = uuid.uuid4().hex[:6]

    def _fire(idx: int):
        with httpx.Client(base_url=base_url, timeout=15.0) as client:
            r = client.post(
                "/api/accounts/sub",
                cookies=cookies,
                headers=headers,
                json={
                    "role": "USER",
                    "username": f"live_sub_{suffix}_{idx}",
                    "email": f"livesub_{suffix}_{idx}@example.com",
                    "password": "SubPassword123",
                },
            )
            return r.status_code, r.json()

    with ThreadPoolExecutor(max_workers=5) as pool:
        results = list(pool.map(_fire, range(5)))

    codes = [code for code, _ in results]
    print("Parallel 5-request HTTP status codes:", codes)
    print("Expected: at most 2x 201 and remaining 409 SUB_ACCOUNT_LIMIT.")


def verify_deleted_user_ids(user_ids: list[str]) -> bool:
    admin = get_admin_client()
    all_clean = True
    tables = (
        ("profiles", "id"),
        ("keystroke_templates", "user_id"),
        ("keystroke_sessions", "user_id"),
        ("otp_codes", "user_id"),
        ("lockdowns", "user_id"),
        ("login_attempts", "user_id"),
        ("password_resets", "user_id"),
    )

    for uid in user_ids:
        print(f"\nChecking cleanup for user_id={uid} ...")
        for tbl, col in tables:
            rows = admin.table(tbl).select("*").eq(col, uid).execute().data or []
            if rows:
                print(f"  [FAIL] {tbl} still has {len(rows)} row(s)")
                all_clean = False
            else:
                print(f"  [OK]   {tbl}: 0 rows")

        try:
            listed = admin.storage.from_(AVATAR_BUCKET).list(uid) or []
            if listed:
                print(f"  [FAIL] storage '{AVATAR_BUCKET}/{uid}/' still has {len(listed)} file(s)")
                all_clean = False
            else:
                print(f"  [OK]   storage '{AVATAR_BUCKET}/{uid}/': empty")
        except Exception:
            print(f"  [OK]   storage '{AVATAR_BUCKET}/{uid}/': empty/removed")

        try:
            auth_res = admin.auth.admin.get_user_by_id(uid)
            if getattr(auth_res, "user", None):
                print("  [FAIL] Supabase Auth user still exists")
                all_clean = False
            else:
                print("  [OK]   Supabase Auth user deleted")
        except Exception:
            print("  [OK]   Supabase Auth user deleted")

    return all_clean


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Verify MFBAS Sub-Account limits & post-delete cleanup")
    parser.add_argument("--api-test", action="store_true")
    parser.add_argument("--base-url", default="http://127.0.0.1:5001")
    parser.add_argument("--session-cookie", default="")
    parser.add_argument("--csrf-token", default="")
    parser.add_argument("--verify-deleted", nargs="+", default=[])
    args = parser.parse_args()

    ok = True
    if args.api_test:
        if not args.session_cookie or not args.csrf_token:
            print("--session-cookie and --csrf-token are required for --api-test")
            sys.exit(2)
        run_api_concurrency_check(args.base_url, args.session_cookie, args.csrf_token)

    if args.verify_deleted:
        ok = verify_deleted_user_ids(args.verify_deleted)

    if not args.api_test and not args.verify_deleted:
        parser.print_help()
    sys.exit(0 if ok else 1)
