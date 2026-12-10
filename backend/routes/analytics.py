"""
Owner-Only Biometric Analytics API Routes (/api/analytics/*)
- Computes metrics cleanly using vectorized Pandas & NumPy helpers
- Decrypts keystroke_sessions strictly server-side for the authenticated owner
- 60-second per-user cache, 30 req/min rate limit, never logs timing payloads
"""
from flask import Blueprint, g, jsonify, request

from config import Config
from extensions import limiter
from middleware.auth_required import auth_required
from routes.auth import _error
from services.analytics import (
    build_keystroke_id_payload,
    build_performance_payload,
    build_trend_payload,
    get_cached_analytics,
    set_cached_analytics,
)
from services.supabase_client import classify_supabase_error, get_admin_client

analytics_bp = Blueprint("analytics", __name__, url_prefix="/api/analytics")


def _analytics_rate_key() -> str:
    user = getattr(g, "current_user", None) or {}
    return f"analytics:{user.get('id') or request.remote_addr}"


def _fetch_owner_sessions(admin, user_id: str, limit: int = 30) -> list[dict]:
    res = (
        admin.table("keystroke_sessions")
        .select("id,user_id,kind,passed,wpm,accuracy,consistency,payload,created_at")
        .eq("user_id", user_id)
        .order("created_at", desc=True)
        .limit(limit)
        .execute()
    )
    return res.data or []


@analytics_bp.get("/performance")
@auth_required(require_csrf=False)
@limiter.limit("30 per minute", key_func=_analytics_rate_key)
def analytics_performance():
    user = g.current_user
    cached = get_cached_analytics(user["id"], "performance")
    if cached is not None:
        return jsonify(cached), 200

    admin = get_admin_client()
    try:
        rows = _fetch_owner_sessions(admin, user["id"], limit=30)
    except Exception as exc:
        status, code, msg = classify_supabase_error(
            exc, default_code="DATABASE_ERROR", default_message="Unable to load performance analytics."
        )
        return _error(status, code, msg)

    payload = build_performance_payload(rows, Config.KEYSTROKE_ENC_KEY)
    set_cached_analytics(user["id"], "performance", payload)
    return jsonify(payload), 200


@analytics_bp.get("/keystroke-id")
@auth_required(require_csrf=False)
@limiter.limit("30 per minute", key_func=_analytics_rate_key)
def analytics_keystroke_id():
    user = g.current_user
    cached = get_cached_analytics(user["id"], "keystroke_id")
    if cached is not None:
        return jsonify(cached), 200

    admin = get_admin_client()
    try:
        rows = _fetch_owner_sessions(admin, user["id"], limit=30)
    except Exception as exc:
        status, code, msg = classify_supabase_error(
            exc, default_code="DATABASE_ERROR", default_message="Unable to load Keystroke ID fingerprint."
        )
        return _error(status, code, msg)

    payload = build_keystroke_id_payload(rows, Config.KEYSTROKE_ENC_KEY)
    set_cached_analytics(user["id"], "keystroke_id", payload)
    return jsonify(payload), 200


@analytics_bp.get("/trend")
@auth_required(require_csrf=False)
@limiter.limit("30 per minute", key_func=_analytics_rate_key)
def analytics_trend():
    user = g.current_user
    cached = get_cached_analytics(user["id"], "trend")
    if cached is not None:
        return jsonify(cached), 200

    admin = get_admin_client()
    try:
        rows = _fetch_owner_sessions(admin, user["id"], limit=30)
        attempts_res = (
            admin.table("login_attempts")
            .select("id,success,reason,created_at")
            .eq("user_id", user["id"])
            .order("created_at", desc=True)
            .limit(30)
            .execute()
        )
        tpl_res = (
            admin.table("keystroke_templates")
            .select("enrolled_wpm")
            .eq("user_id", user["id"])
            .limit(1)
            .execute()
        )
    except Exception as exc:
        status, code, msg = classify_supabase_error(
            exc, default_code="DATABASE_ERROR", default_message="Unable to load speed & band trend."
        )
        return _error(status, code, msg)

    tpl = (tpl_res.data or [{}])[0]
    enrolled_wpm = float(tpl.get("enrolled_wpm") or 0.0)
    payload = build_trend_payload(rows, attempts_res.data or [], user, enrolled_wpm)
    set_cached_analytics(user["id"], "trend", payload)
    return jsonify(payload), 200
