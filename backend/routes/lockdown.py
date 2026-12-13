"""
Server-Authoritative Security Lockdown API Routes (/api/lockdown/*)
- GET  /api/lockdown/status: reads signed httpOnly cookie (or ?id= fallback), applies lazy expiry,
  returns { active, locked_until, server_now, extended } with zero PII
- GET  /api/lockdown/decide?t=<token>: link-scanner-safe inspection page (HTML or JSON) that NEVER mutates state
- POST /api/lockdown/decide { token }: performs 'its_me' or 'not_me' once (first decision wins)
"""
import html
import re

from flask import Blueprint, jsonify, make_response, request
from pydantic import BaseModel, Field, ValidationError

from config import Config
from extensions import limiter
from middleware.auth_required import public_route
from routes.auth import _clear_session_cookies, _client_ip, _error
from services.lockdown import (
    apply_decision_token,
    clear_lockdown_cookie,
    get_lockdown_by_id,
    lookup_decision_token,
    serialize_lockdown_payload,
    set_lockdown_cookie,
    verify_lockdown_cookie_typed,
)
from services.risk_engine import get_active_risk_lockdown
from services.supabase_client import get_admin_client

lockdown_bp = Blueprint("lockdown", __name__, url_prefix="/api/lockdown")

UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)


class LockdownDecideSchema(BaseModel):
    token: str = Field(..., min_length=16, max_length=256)


def _render_html_decision_page(info: dict, token: str, is_post_result: bool = False) -> str:
    safe_msg = html.escape(str(info.get("message") or ""))
    safe_tok = html.escape(token, quote=True)
    title = "MFBAS Security Decision"
    reset_url = html.escape(f"{Config.FRONTEND_URL}/auth/login?forgot=1", quote=True)
    login_url = html.escape(f"{Config.FRONTEND_URL}/auth/login", quote=True)

    action_block = ""
    if not is_post_result and info.get("valid"):
        is_not_me = info.get("action") == "not_me"
        btn_bg = "#8E293D" if is_not_me else "#6B4FBB"
        btn_label = "Confirm: No, Lock for 5 Minutes" if is_not_me else "Confirm: Yes, It Was Me"
        action_block = f"""
          <form method="POST" action="/api/lockdown/decide" style="margin-top:18px;">
            <input type="hidden" name="token" value="{safe_tok}" />
            <button type="submit" style="min-height:44px;padding:10px 22px;border-radius:12px;border:1px solid #B9A7E8;background:{btn_bg};color:#F5F3FA;font-weight:700;font-size:14px;cursor:pointer;">
              {html.escape(btn_label)}
            </button>
          </form>
        """
    elif info.get("riskLockdownActive") or info.get("suggestResetPassword"):
        action_block = f"""
          <div style="margin-top:18px;">
            <a href="{reset_url}" style="display:inline-block;min-height:44px;line-height:44px;padding:0 22px;border-radius:12px;border:1px solid #E39BB8;background:#8E293D;color:#F5F3FA;font-weight:700;text-decoration:none;">
              Reset my password
            </a>
          </div>
        """
    elif is_post_result or info.get("status") == "cleared_by_user":
        action_block = f"""
          <div style="margin-top:18px;">
            <a href="{login_url}" style="display:inline-block;min-height:44px;line-height:44px;padding:0 22px;border-radius:12px;border:1px solid #B9A7E8;background:#6B4FBB;color:#F5F3FA;font-weight:700;text-decoration:none;">
              Return to MFBAS Login
            </a>
          </div>
        """

    return f"""<!DOCTYPE html>
<html lang="en">
<head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1.0"><title>{title}</title></head>
<body style="margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#07050D;color:#F5F3FA;font-family:'Segoe UI',Arial,sans-serif;padding:20px;">
  <div style="max-width:460px;width:100%;background:#1A1230;border:1px solid #B9A7E8;border-radius:18px;padding:26px;">
    <div style="font-size:12px;font-weight:700;letter-spacing:3px;color:#B9A7E8;text-transform:uppercase;margin-bottom:8px;">MFBAS SECURITY</div>
    <h1 style="margin:0 0 12px 0;font-size:20px;color:#F5F3FA;">Security Lockdown Verification</h1>
    <p style="margin:0;font-size:14px;line-height:1.6;color:#E5DFF5;">{safe_msg}</p>
    {action_block}
  </div>
</body>
</html>"""


@lockdown_bp.get("/status")
@public_route("Lockdown status probe (no PII)")
@limiter.limit("60 per minute")
def lockdown_status():
    """
    Checks signed mfbas_lockdown cookie (or validated ?id= hint) and returns live server remaining timing.
    Enforces precedence: 3-hour Critical Risk Lockdown outranks short lockdown. Zero PII returned.
    """
    cookie_kind, cookie_lockdown_id = verify_lockdown_cookie_typed(
        request.cookies.get(Config.LOCKDOWN_COOKIE_NAME)
    )
    query_id = (request.args.get("id") or "").strip()
    query_kind = (request.args.get("kind") or "").strip()
    lockdown_id = cookie_lockdown_id or (query_id if UUID_RE.match(query_id) else None)
    eff_kind = cookie_kind or ("risk_critical" if query_kind == "risk_critical" else "short")

    if not lockdown_id:
        resp = make_response(jsonify(serialize_lockdown_payload(None)), 200)
        if Config.LOCKDOWN_COOKIE_NAME in request.cookies:
            clear_lockdown_cookie(resp)
        return resp

    admin = get_admin_client()
    row = None
    if eff_kind == "risk_critical":
        try:
            rl_rows = (
                admin.table("risk_lockdowns")
                .select("account_id,status")
                .eq("id", lockdown_id)
                .limit(1)
                .execute()
                .data
                or []
            )
            if rl_rows and rl_rows[0].get("account_id"):
                row = get_active_risk_lockdown(admin, rl_rows[0]["account_id"])
        except Exception:
            row = None
    else:
        row = get_lockdown_by_id(admin, lockdown_id)
        if row and row.get("user_id"):
            # Promote transparently if a 3-hour Critical Risk Lockdown also exists for this user
            risk_row = get_active_risk_lockdown(admin, row["user_id"])
            if risk_row:
                row = risk_row

    payload = serialize_lockdown_payload(row)

    resp = make_response(jsonify(payload), 200)
    if payload["active"] and payload.get("lockdown_id"):
        set_lockdown_cookie(
            resp,
            payload["lockdown_id"],
            payload["locked_until"],
            kind=payload.get("kind") or "short",
        )
    else:
        clear_lockdown_cookie(resp)
    return resp


@lockdown_bp.get("/decide")
@public_route("Email lockdown decision preview")
@limiter.limit("30 per minute")
def lockdown_decide_preview():
    """
    Link-scanner-safe confirmation inspection (read-only):
    Never mutates lockdown state on GET so email security prefetchers cannot trigger actions.
    """
    token = (request.args.get("t") or "").strip()
    admin = get_admin_client()
    info = lookup_decision_token(admin, token)

    wants_json = (
        request.args.get("format") == "json"
        or "application/json" in (request.headers.get("Accept") or "").lower()
    )
    if wants_json:
        return jsonify(info), 200

    html_doc = _render_html_decision_page(info, token, is_post_result=False)
    resp = make_response(html_doc, 200)
    resp.headers["Content-Type"] = "text/html; charset=utf-8"
    return resp


@lockdown_bp.post("/decide")
@public_route("Email lockdown token decision")
@limiter.limit("20 per minute")
def lockdown_decide_submit():
    """Performs 'its_me' or 'not_me' from JSON API or HTML form submit (single-use, first-wins)."""
    is_json_body = request.is_json
    body = request.get_json(silent=True) if is_json_body else (request.form or {})

    try:
        data = LockdownDecideSchema(**(body or {}))
    except ValidationError:
        if is_json_body:
            return _error(400, "INVALID_TOKEN", "Invalid verification token.")
        resp = make_response(
            _render_html_decision_page({"message": "This security verification link is invalid or expired."}, "", is_post_result=True),
            400,
        )
        resp.headers["Content-Type"] = "text/html; charset=utf-8"
        return resp

    admin = get_admin_client()
    ok, result = apply_decision_token(admin, data.token, ip=_client_ip())

    if not is_json_body:
        resp = make_response(
            _render_html_decision_page(result, data.token, is_post_result=True),
            200 if ok else 400,
        )
        resp.headers["Content-Type"] = "text/html; charset=utf-8"
        if ok and result.get("riskLockdownActive") and result.get("lockdown_id") and result.get("locked_until"):
            _clear_session_cookies(resp)
            set_lockdown_cookie(resp, result["lockdown_id"], result["locked_until"], kind="risk_critical")
        elif ok and result.get("status") == "cleared_by_user":
            _clear_session_cookies(resp)
            clear_lockdown_cookie(resp)
        elif ok and result.get("active") and result.get("lockdown_id") and result.get("locked_until"):
            _clear_session_cookies(resp)
            set_lockdown_cookie(resp, result["lockdown_id"], result["locked_until"])
        return resp

    if not ok:
        return _error(400, result.get("code", "INVALID_TOKEN"), result.get("message", "Invalid verification token."))

    resp = make_response(jsonify(result), 200)
    if result.get("riskLockdownActive") and result.get("lockdown_id") and result.get("locked_until"):
        _clear_session_cookies(resp)
        set_lockdown_cookie(resp, result["lockdown_id"], result["locked_until"], kind="risk_critical")
    elif result.get("status") == "cleared_by_user":
        # Clear any old session cookie so IT'S ME routes to Login only with Dashboard locked
        _clear_session_cookies(resp)
        clear_lockdown_cookie(resp)
    elif result.get("active") and result.get("lockdown_id") and result.get("locked_until"):
        # Revoke local session cookie immediately and lock browser for the 5-minute extension
        _clear_session_cookies(resp)
        set_lockdown_cookie(resp, result["lockdown_id"], result["locked_until"])
    return resp
