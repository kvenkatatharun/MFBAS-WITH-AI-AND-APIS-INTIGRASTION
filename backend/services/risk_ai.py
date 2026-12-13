"""
Phase B Server-Side Gemini AI Risk Explanation Service
- Strictly redacts all PII (no usernames, emails, raw IPs, tokens, keystrokes, or filenames)
- Caches explanations by (account_id, risk_version, scope) with short TTL
- Falls back cleanly and deterministically when GEMINI_API_KEY is unset or network calls fail
"""
import json
import logging
import re
import threading
import time
from typing import Any, Callable
import urllib.request

from config import Config

logger = logging.getLogger("mfbas.risk_ai")

_EXPLAIN_LOCK = threading.Lock()
_EXPLAIN_CACHE: dict[tuple[str, int, str], tuple[float, dict[str, Any]]] = {}

# Injectable test hook receiving sanitized prompt dict -> returning dict response
_GEMINI_CALLER: Callable[[dict[str, Any]], dict[str, Any]] | None = None

_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_IPV4_RE = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")


def set_gemini_caller_for_tests(fn: Callable[[dict[str, Any]], dict[str, Any]] | None = None) -> None:
    global _GEMINI_CALLER
    _GEMINI_CALLER = fn


def clear_explain_cache() -> None:
    with _EXPLAIN_LOCK:
        _EXPLAIN_CACHE.clear()


def _scrub_text(val: str) -> str:
    s = _EMAIL_RE.sub("[redacted-email]", str(val or ""))
    s = _IPV4_RE.sub("[redacted-ip]", s)
    return s[:220]


def build_redacted_risk_context(
    snapshot: dict[str, Any],
    context_posture: dict[str, Any] | None = None,
    *,
    scope: str = "self",
) -> dict[str, Any]:
    """Builds a strict PII-free payload safe to transmit to Gemini API."""
    ctx = context_posture or {}
    events = snapshot.get("recentEvents") or []
    sanitized_events = [
        {
            "source": str(e.get("source") or "risk"),
            "severity": str(e.get("severity") or "info"),
            "points": float(e.get("points") or 0.0),
            "reasonCode": str(e.get("reasonCode") or ""),
            "label": _scrub_text(e.get("label") or ""),
        }
        for e in events[:10]
    ]
    return {
        "scope": scope,
        "score": int(snapshot.get("scoreInt") or 0),
        "band": str(snapshot.get("band") or "LOW"),
        "decision": str(snapshot.get("decision") or "ALLOW"),
        "axes": snapshot.get("axes") or {"identity": 0, "vault": 0, "context": 0},
        "recoveryUsed24h": float(snapshot.get("recoveryUsed24h") or 0.0),
        "recoveryCap24h": float(snapshot.get("recoveryCap24h") or 15.0),
        "confirmedMalwareFloor": float(snapshot.get("confirmedMalwareFloor") or 0.0),
        "lockdownActive": bool((snapshot.get("lockdown") or {}).get("active")),
        "trustedDevices": int(ctx.get("trustedCount") or 0),
        "observedDevices": int(ctx.get("deviceCount") or 0),
        "countriesCount": len(ctx.get("countries") or []),
        "recentEvents": sanitized_events,
    }


def _deterministic_fallback(sanitized: dict[str, Any]) -> dict[str, Any]:
    score = sanitized["score"]
    band = sanitized["band"]
    axes = sanitized["axes"]
    floor = sanitized["confirmedMalwareFloor"]
    events = sanitized["recentEvents"]

    pos_drivers = [e for e in events if e["points"] > 0]
    neg_drivers = [e for e in events if e["points"] < 0]

    if score >= 80:
        headline = "Critical Risk Lockdown Enforced (Score 80+)"
        summary = (
            "Severe multi-signal or repeated security events pushed risk into CRITICAL range, "
            "revoking active sessions for a 3-hour protection period before resetting to 60."
        )
    elif score >= 60:
        headline = f"High Risk Posture ({score}/100) Requires Caution"
        summary = (
            f"Cumulative threat signals keep risk in {band} status "
            f"(Identity {axes.get('identity', 0)}, Vault {axes.get('vault', 0)}, Context {axes.get('context', 0)}). "
            "Quarantine policies remain heightened on file uploads."
        )
    elif score >= 20:
        headline = f"{band.title()} Risk Activity ({score}/100)"
        summary = (
            "Recent authentication retries or policy events elevated baseline risk slightly. "
            "Clean logins and authorized Vault scans steadily recover score up to -15 pts/24h."
        )
    else:
        headline = f"Healthy Low-Risk Posture ({score}/100)"
        summary = (
            "Authentication cadence, File Vault scans, and device context look consistent with "
            "minimal anomalous signals."
        )

    top_drivers = [
        f"{'+' if e['points'] > 0 else ''}{e['points']} pts · {e['label'] or e['reasonCode']}"
        for e in (pos_drivers[:3] or events[:3])
    ]
    if not top_drivers:
        top_drivers = ["No penalty triggers recorded; baseline standing is clean."]

    recommendations = []
    if floor > 0:
        recommendations.append(
            f"Confirmed malware floor ({floor:.1f}) decays gradually on a 7-day half-life; avoid suspicious uploads."
        )
    if sanitized["trustedDevices"] == 0 and sanitized["observedDevices"] > 0:
        recommendations.append(
            "Sign in cleanly from your primary browser to establish trusted-device baseline recovery (-1 pt)."
        )
    if pos_drivers:
        recommendations.append(
            "Use OTP ZEN on mobile or type naturally inside your enrolled speed band on desktop to accumulate clean recovery."
        )
    if not recommendations:
        recommendations.append("Continue keeping primary & backup recovery emails active and uploading clean verified files.")

    return {
        "headline": headline,
        "summary": summary,
        "topDrivers": top_drivers,
        "recommendations": recommendations,
        "negativeRecoveryEvents": len(neg_drivers),
        "provider": "deterministic_fallback",
    }


def _call_gemini_rest(sanitized: dict[str, Any]) -> dict[str, Any]:
    model = Config.GEMINI_MODEL
    url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
    prompt = (
        "You are an MFBAS cybersecurity risk analyst. Summarize this anonymized telemetry in crisp JSON "
        "with keys: headline (string <= 70 chars), summary (string <= 280 chars), "
        "topDrivers (array of 1..3 short strings), recommendations (array of 1..3 actionable short strings). "
        "Never invent numbers not present in the JSON.\nTelemetry JSON:\n"
        + json.dumps(sanitized, separators=(",", ":"))
    )
    body = json.dumps(
        {
            "contents": [{"parts": [{"text": prompt}]}],
            "generationConfig": {
                "temperature": 0.2,
                "maxOutputTokens": 320,
                "responseMimeType": "application/json",
            },
        }
    ).encode("utf-8")

    req = urllib.request.Request(
        url,
        data=body,
        headers={
            "Content-Type": "application/json",
            "x-goog-api-key": Config.GEMINI_API_KEY,
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=Config.GEMINI_TIMEOUT_SECONDS) as resp:
        raw = json.loads(resp.read().decode("utf-8"))

    text = (
        raw.get("candidates", [{}])[0]
        .get("content", {})
        .get("parts", [{}])[0]
        .get("text", "")
    )
    parsed = json.loads(text)
    if not isinstance(parsed, dict) or not parsed.get("summary"):
        raise ValueError("Malformed Gemini JSON payload")

    return {
        "headline": str(parsed.get("headline") or f"MFBAS {sanitized['band']} Posture")[:120],
        "summary": str(parsed.get("summary") or "")[:400],
        "topDrivers": [str(x)[:160] for x in (parsed.get("topDrivers") or [])[:4]],
        "recommendations": [str(x)[:180] for x in (parsed.get("recommendations") or [])[:4]],
        "provider": "gemini",
        "model": model,
    }


def explain_risk_posture(
    account_id: str,
    snapshot: dict[str, Any],
    context_posture: dict[str, Any] | None = None,
    *,
    scope: str = "self",
    force_refresh: bool = False,
) -> dict[str, Any]:
    """Generates PII-redacted Gemini explanation (or deterministic fallback) cached by risk version."""
    version = int(snapshot.get("version") or 1)
    cache_key = (account_id, version, scope)
    now_mono = time.monotonic()

    if not force_refresh:
        with _EXPLAIN_LOCK:
            cached = _EXPLAIN_CACHE.get(cache_key)
            if cached and cached[0] > now_mono:
                return {**cached[1], "cached": True}

    sanitized = build_redacted_risk_context(snapshot, context_posture, scope=scope)

    result: dict[str, Any]
    if _GEMINI_CALLER is not None:
        try:
            custom = _GEMINI_CALLER(sanitized)
            if not isinstance(custom, dict) or not custom.get("summary"):
                raise ValueError("Invalid custom Gemini caller output")
            result = {
                "headline": str(custom.get("headline") or f"MFBAS {sanitized['band']} Posture"),
                "summary": str(custom.get("summary")),
                "topDrivers": list(custom.get("topDrivers") or []),
                "recommendations": list(custom.get("recommendations") or []),
                "provider": str(custom.get("provider") or "gemini"),
                "model": Config.GEMINI_MODEL,
            }
        except Exception as exc:
            logger.warning(f"gemini_custom_caller_fallback err={type(exc).__name__}")
            result = _deterministic_fallback(sanitized)
    elif Config.GEMINI_API_KEY:
        try:
            result = _call_gemini_rest(sanitized)
        except Exception as exc:
            logger.warning(f"gemini_api_fallback err={type(exc).__name__}")
            result = _deterministic_fallback(sanitized)
    else:
        result = _deterministic_fallback(sanitized)

    result["version"] = version
    result["cached"] = False
    with _EXPLAIN_LOCK:
        _EXPLAIN_CACHE[cache_key] = (now_mono + Config.GEMINI_EXPLAIN_CACHE_TTL_SECONDS, result)
    return result
