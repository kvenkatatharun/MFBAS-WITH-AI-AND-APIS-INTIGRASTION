"""
Phase C Contextual Risk Telemetry, IPinfo Lookup, Device Memory & Multi-Signal Correlations
Rules strictly enforced:
- Device, IPinfo location, file size/type, or time-of-day ALONE NEVER add risk points (+0).
- Correlations fire at most ONCE per incident window (strict idempotency keys):
  1) 8 Keystroke failures then OTP failure -> +15
  2) Unknown device + unusual location together -> +8
  3) Malware detection then repeated upload attempts -> +15
  4) Repeated ABAC violations + suspicious file access -> +10
- Known trusted devices receive -1 recovery on clean authenticated login (subject to -15/24h cap).
- Privacy-first: stores only HMAC-SHA256 device hashes, masked IP prefixes, and city/region/country/ASN.
"""
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import ipaddress
import json
import logging
import threading
import time
from typing import Any, Callable
import urllib.error
import urllib.request

from config import Config
from services.device import device_display_label
from services.email_templates import parse_user_agent
from services.risk_engine import get_utc_now, record_risk_event

logger = logging.getLogger("mfbas.risk_context")

_IPINFO_LOCK = threading.Lock()
_IPINFO_CACHE: dict[str, tuple[float, dict[str, Any]]] = {}

# Injectable HTTP JSON fetcher for deterministic IPinfo unit tests
_IPINFO_FETCHER: Callable[[str], dict[str, Any]] | None = None


def set_ipinfo_fetcher_for_tests(fn: Callable[[str], dict[str, Any]] | None = None) -> None:
    global _IPINFO_FETCHER
    _IPINFO_FETCHER = fn


def clear_ipinfo_cache() -> None:
    with _IPINFO_LOCK:
        _IPINFO_CACHE.clear()


def _pepper() -> str:
    return (
        Config.OTP_PEPPER
        or Config.JWT_SECRET
        or Config.KEYSTROKE_ENC_KEY
        or "mfbas-device-context-salt"
    )


def compute_device_hash(user_agent: str | None, device_class: str | None = "desktop") -> str:
    """Computes irreversible HMAC-SHA256 device signature from normalized browser/OS/device class."""
    ua_parsed = parse_user_agent(user_agent)
    cls = (device_class or "desktop").strip().lower()
    raw = f"{cls}|{ua_parsed}|{(user_agent or '').strip()[:120]}".lower()
    return hmac.new(_pepper().encode("utf-8"), raw.encode("utf-8"), hashlib.sha256).hexdigest()[:32]


def build_device_label(user_agent: str | None, device_class: str | None = "desktop") -> str:
    return f"{device_display_label(device_class)} · {parse_user_agent(user_agent)}"


def mask_ip_prefix(ip_addr: str | None) -> str:
    """Returns redacted IP prefix (e.g., 203.0.113.x or local) so raw client IPs stay unstored here."""
    raw = str(ip_addr or "").strip()
    if not raw or raw.lower() == "unknown":
        return "unknown"
    try:
        parsed = ipaddress.ip_address(raw)
        if parsed.is_loopback or parsed.is_private or parsed.is_link_local:
            return "local"
        if parsed.version == 4:
            parts = raw.split(".")
            return f"{parts[0]}.{parts[1]}.{parts[2]}.x"
        hextets = raw.split(":")
        return ":".join(hextets[:3]) + "::/48"
    except ValueError:
        return "unknown"


def _is_local_or_private_ip(ip_addr: str | None) -> bool:
    raw = str(ip_addr or "").strip()
    if not raw or raw.lower() in ("unknown", "localhost", "testclient"):
        return True
    try:
        parsed = ipaddress.ip_address(raw)
        return bool(
            parsed.is_loopback
            or parsed.is_private
            or parsed.is_link_local
            or parsed.is_reserved
            or parsed.is_multicast
        )
    except ValueError:
        return True


def _default_ipinfo_fetch(ip_addr: str) -> dict[str, Any]:
    url = f"https://ipinfo.io/{ip_addr}/json"
    headers = {"Accept": "application/json", "User-Agent": "MFBAS-RiskEngine/1.0"}
    if Config.IPINFO_TOKEN:
        headers["Authorization"] = f"Bearer {Config.IPINFO_TOKEN}"
    req = urllib.request.Request(url, headers=headers, method="GET")
    with urllib.request.urlopen(req, timeout=Config.IPINFO_TIMEOUT_SECONDS) as resp:
        return json.loads(resp.read().decode("utf-8"))


def lookup_ipinfo(ip_addr: str | None) -> dict[str, Any]:
    """
    Non-blocking / fast cached IPinfo geolocation lookup:
    - Private/loopback IPs return immediately without external HTTP calls.
    - Public IPs cache country/region/city/ASN for 30 minutes and fail gracefully on timeout.
    """
    raw = str(ip_addr or "").strip()
    if _is_local_or_private_ip(raw):
        return {
            "source": "local_loopback",
            "country": "LOCAL",
            "region": "LAN",
            "city": "",
            "asn": "",
            "ipPrefix": "local",
            "isLocal": True,
            "isPublic": False,
        }

    now_mono = time.monotonic()
    with _IPINFO_LOCK:
        cached = _IPINFO_CACHE.get(raw)
        if cached and cached[0] > now_mono:
            return cached[1]

    fetcher = _IPINFO_FETCHER or _default_ipinfo_fetch
    try:
        data = fetcher(raw) or {}
        org = str(data.get("org") or "").strip()
        asn = org.split(" ", 1)[0] if org else ""
        result = {
            "source": "ipinfo",
            "country": str(data.get("country") or "UNKNOWN").upper()[:8],
            "region": str(data.get("region") or "").strip()[:64],
            "city": str(data.get("city") or "").strip()[:64],
            "asn": asn[:32],
            "ipPrefix": mask_ip_prefix(raw),
            "isLocal": False,
            "isPublic": True,
        }
    except Exception as exc:
        logger.debug(f"ipinfo_lookup_skipped err={type(exc).__name__}")
        result = {
            "source": "ipinfo_unavailable",
            "country": "UNKNOWN",
            "region": "",
            "city": "",
            "asn": "",
            "ipPrefix": mask_ip_prefix(raw),
            "isLocal": False,
            "isPublic": False,
        }

    with _IPINFO_LOCK:
        _IPINFO_CACHE[raw] = (now_mono + Config.IPINFO_CACHE_TTL_SECONDS, result)
    return result


def _upsert_context_profile(
    admin,
    *,
    account_id: str,
    device_hash: str,
    device_label: str,
    device_class: str,
    ipinfo: dict[str, Any],
    mark_trusted: bool,
    existing_row: dict | None,
    now_iso: str,
) -> None:
    try:
        cls_norm = (device_class or "desktop").lower()
        if cls_norm not in ("desktop", "tablet", "mobile"):
            cls_norm = "desktop"

        if existing_row:
            new_clean_count = int(existing_row.get("clean_logins_count") or 0) + (1 if mark_trusted else 0)
            is_trusted = bool(existing_row.get("trusted")) or (
                mark_trusted and new_clean_count >= Config.RISK_TRUSTED_DEVICE_MIN_LOGINS
            )
            patch: dict[str, Any] = {
                "device_label": device_label,
                "device_class": cls_norm,
                "trusted": is_trusted,
                "clean_logins_count": new_clean_count,
                "last_seen_at": now_iso,
            }
            if ipinfo.get("isPublic"):
                patch["last_country"] = ipinfo.get("country")
                patch["last_region"] = ipinfo.get("region")
                patch["last_city"] = ipinfo.get("city")
                patch["last_asn"] = ipinfo.get("asn")
                patch["last_ip_prefix"] = ipinfo.get("ipPrefix")
            elif not existing_row.get("last_country"):
                patch["last_country"] = ipinfo.get("country") or "LOCAL"
                patch["last_region"] = ipinfo.get("region") or "LAN"
                patch["last_ip_prefix"] = ipinfo.get("ipPrefix") or "local"

            admin.table("risk_context_profiles").update(patch).eq("id", existing_row["id"]).execute()
        else:
            is_trusted = bool(mark_trusted and 1 >= Config.RISK_TRUSTED_DEVICE_MIN_LOGINS)
            admin.table("risk_context_profiles").insert(
                {
                    "account_id": account_id,
                    "device_hash": device_hash,
                    "device_label": device_label,
                    "device_class": cls_norm,
                    "last_country": ipinfo.get("country") or "LOCAL",
                    "last_region": ipinfo.get("region") or "",
                    "last_city": ipinfo.get("city") or "",
                    "last_asn": ipinfo.get("asn") or "",
                    "last_ip_prefix": ipinfo.get("ipPrefix") or "local",
                    "trusted": is_trusted,
                    "clean_logins_count": 1 if mark_trusted else 0,
                    "first_seen_at": now_iso,
                    "last_seen_at": now_iso,
                }
            ).execute()
    except Exception as exc:
        logger.debug(f"risk_context_upsert_skipped err={type(exc).__name__}")


def _check_ks8_then_otp_correlation(
    admin,
    user_profile: dict,
    otp_id: str,
    now_dt: datetime,
    *,
    ip: str,
    device_class: str,
    user_agent: str,
) -> dict | None:
    """
    Correlates 8 keystroke failures followed by an OTP ZEN failure within 30 minutes (+15 once per incident).
    """
    account_id = user_profile["id"]
    cutoff = (now_dt - timedelta(seconds=Config.RISK_CORRELATION_WINDOW_SECONDS)).isoformat()
    try:
        rows = (
            admin.table("risk_events")
            .select("id,reason_code,created_at")
            .eq("account_id", account_id)
            .gte("created_at", cutoff)
            .order("created_at", desc=True)
            .limit(40)
            .execute()
            .data
            or []
        )
    except Exception:
        return None

    # Stop inspecting earlier streaks before a completed login reset boundary
    ks_trigger_id = None
    ks_fail_count = 0
    for r in rows:
        rc = str(r.get("reason_code") or "")
        if rc in ("KEYSTROKE_LOGIN_VERIFIED", "LOCKDOWN_CLEARED_BY_USER", "RISK_LOCKDOWN_EXPIRED"):
            break
        if rc == "KEYSTROKE_ESCALATION_8":
            ks_trigger_id = str(r.get("id") or "")
            ks_fail_count = 8
            break
        if rc in ("KEYSTROKE_FAIL", "KEYSTROKE_BURST_FAIL"):
            ks_fail_count += 1
            if not ks_trigger_id:
                ks_trigger_id = str(r.get("id") or "")

    if ks_fail_count < 8 or not ks_trigger_id:
        return None

    return record_risk_event(
        admin=admin,
        account_id=account_id,
        source="correlation",
        event_type="corr_ks8_then_otp",
        severity="critical",
        points=float(Config.RISK_CORR_KS8_THEN_OTP_POINTS),
        reason_code="CORR_KS8_THEN_OTP_FAIL",
        reason_label="Correlated attack: 8 keystroke failures followed by OTP failure",
        idempotency_key=f"corr_ks8_otp:{account_id}:{ks_trigger_id}",
        metadata={"otpId": otp_id, "keystrokeFailures": ks_fail_count},
        now=now_dt,
        user_profile=user_profile,
        ip=ip,
        device_class=device_class,
        user_agent=user_agent,
    )


def evaluate_auth_context_and_correlations(
    admin,
    user_profile: dict | None,
    *,
    ip: str,
    user_agent: str,
    device_class: str,
    auth_event_id: str,
    method: str,
    outcome: str,
    now: datetime | None = None,
) -> dict[str, Any]:
    """
    Evaluates Phase C device memory, IPinfo geolocation context, and multi-signal auth correlations:
    - Unknown device alone = +0; unusual location alone = +0
    - Unknown device + unusual location together = +8 (once per device/day incident)
    - Trusted device clean login = -1.0 recovery
    - 8 keystroke fails then OTP fail = +15 (once per burst incident)
    """
    if not user_profile or admin is None:
        return {"events": [], "deviceKnown": False, "unusualLocation": False}

    now_dt = get_utc_now(now)
    now_iso = now_dt.isoformat()
    account_id = user_profile["id"]
    device_hash = compute_device_hash(user_agent, device_class)
    device_label = build_device_label(user_agent, device_class)
    ipinfo = lookup_ipinfo(ip)

    events_out: list[dict] = []

    try:
        ctx_rows = (
            admin.table("risk_context_profiles")
            .select("*")
            .eq("account_id", account_id)
            .execute()
            .data
            or []
        )
    except Exception:
        ctx_rows = []

    has_baseline = len(ctx_rows) > 0
    existing_row = next((r for r in ctx_rows if r.get("device_hash") == device_hash), None)
    unknown_device = has_baseline and existing_row is None

    prior_public_countries = {
        str(r.get("last_country")).upper()
        for r in ctx_rows
        if r.get("last_country") and str(r.get("last_country")).upper() not in ("LOCAL", "UNKNOWN")
    }
    prior_public_asns = {
        str(r.get("last_asn"))
        for r in ctx_rows
        if r.get("last_asn")
    }

    unusual_location = False
    if has_baseline and ipinfo.get("isPublic") and prior_public_countries:
        cur_country = str(ipinfo.get("country") or "UNKNOWN").upper()
        cur_asn = str(ipinfo.get("asn") or "")
        country_changed = cur_country != "UNKNOWN" and cur_country not in prior_public_countries
        asn_changed = bool(cur_asn and prior_public_asns and cur_asn not in prior_public_asns)
        unusual_location = country_changed or asn_changed

    # Combined unknown device + unusual location -> +8 correlation
    if unknown_device and unusual_location:
        day_key = now_dt.strftime("%Y%m%d")
        ev = record_risk_event(
            admin=admin,
            account_id=account_id,
            source="correlation",
            event_type="corr_unknown_dev_loc",
            severity="elevated",
            points=float(Config.RISK_CORR_UNKNOWN_DEV_UNUSUAL_LOC_POINTS),
            reason_code="CORR_UNKNOWN_DEV_UNUSUAL_LOC",
            reason_label=f"Unknown device + unusual location ({ipinfo.get('country')})",
            idempotency_key=f"corr_dev_loc:{account_id}:{device_hash}:{day_key}",
            metadata={
                "deviceLabel": device_label,
                "country": ipinfo.get("country"),
                "region": ipinfo.get("region"),
                "asn": ipinfo.get("asn"),
            },
            now=now_dt,
            user_profile=user_profile,
            ip=ip,
            device_class=device_class,
            user_agent=user_agent,
        )
        events_out.append(ev)
    elif unknown_device:
        # Unknown device alone -> 0 points strictly (informational telemetry only)
        events_out.append(
            record_risk_event(
                admin=admin,
                account_id=account_id,
                source="context",
                event_type="context_device",
                severity="info",
                points=float(Config.RISK_CONTEXT_UNKNOWN_DEVICE_SOLO_POINTS),
                reason_code="CONTEXT_UNKNOWN_DEVICE_ONLY",
                reason_label=f"New device observed ({device_label}) · 0 pts solo",
                idempotency_key=f"ctx_dev:{account_id}:{device_hash}",
                metadata={"deviceLabel": device_label},
                now=now_dt,
            )
        )
    elif unusual_location:
        # Unusual location alone -> 0 points strictly (informational telemetry only)
        loc_tag = f"{ipinfo.get('country')}:{ipinfo.get('asn') or 'noasn'}"
        events_out.append(
            record_risk_event(
                admin=admin,
                account_id=account_id,
                source="context",
                event_type="context_location",
                severity="info",
                points=float(Config.RISK_CONTEXT_UNUSUAL_LOCATION_SOLO_POINTS),
                reason_code="CONTEXT_UNUSUAL_LOCATION_ONLY",
                reason_label=f"New geolocation ({ipinfo.get('country')}) · 0 pts solo",
                idempotency_key=f"ctx_loc:{account_id}:{loc_tag}:{now_dt.strftime('%Y%m%d')}",
                metadata={"country": ipinfo.get("country"), "region": ipinfo.get("region")},
                now=now_dt,
            )
        )

    # Check 8-keystroke failures -> OTP failure correlation
    if method == "otp_zen" and outcome != "success":
        corr_ks = _check_ks8_then_otp_correlation(
            admin,
            user_profile,
            auth_event_id,
            now_dt,
            ip=ip,
            device_class=device_class,
            user_agent=user_agent,
        )
        if corr_ks:
            events_out.append(corr_ks)

    # Trusted device clean login recovery (-1.0) & device trust promotion
    if outcome == "success":
        if existing_row and existing_row.get("trusted"):
            events_out.append(
                record_risk_event(
                    admin=admin,
                    account_id=account_id,
                    source="context",
                    event_type="trusted_device_recovery",
                    severity="info",
                    points=float(Config.RISK_RECOVERY_TRUSTED_DEVICE),
                    reason_code="TRUSTED_DEVICE_LOGIN",
                    reason_label=f"Trusted device verified ({device_label})",
                    idempotency_key=f"trusted_dev:{auth_event_id}",
                    metadata={"deviceLabel": device_label},
                    now=now_dt,
                )
            )
        _upsert_context_profile(
            admin,
            account_id=account_id,
            device_hash=device_hash,
            device_label=device_label,
            device_class=device_class,
            ipinfo=ipinfo,
            mark_trusted=True,
            existing_row=existing_row,
            now_iso=now_iso,
        )
    elif not existing_row and has_baseline is False:
        # Record initial untrusted device anchor cleanly if baseline did not yet exist
        _upsert_context_profile(
            admin,
            account_id=account_id,
            device_hash=device_hash,
            device_label=device_label,
            device_class=device_class,
            ipinfo=ipinfo,
            mark_trusted=False,
            existing_row=None,
            now_iso=now_iso,
        )

    return {
        "events": events_out,
        "deviceKnown": not unknown_device,
        "unusualLocation": unusual_location,
        "ipinfo": ipinfo,
        "deviceLabel": device_label,
    }


def evaluate_vault_context_and_correlations(
    admin,
    user_profile: dict | None,
    *,
    scan_id: str,
    outcome: str,
    file_size: int = 0,
    category: str = "",
    is_suspicious_abac: bool = False,
    ip: str = "unknown",
    device_class: str = "desktop",
    now: datetime | None = None,
) -> list[dict]:
    """
    Evaluates Phase C Vault & ABAC multi-signal correlations:
    - File attributes alone (size/type/off-hours) add 0 risk points strictly
    - Confirmed malware followed by repeated upload attempts within 30m -> +15 (once per malware incident)
    - Repeated ABAC violations combined with suspicious file access -> +10 (once per violation burst)
    """
    if not user_profile or admin is None:
        return []

    now_dt = get_utc_now(now)
    account_id = user_profile["id"]
    cutoff = (now_dt - timedelta(seconds=Config.RISK_CORRELATION_WINDOW_SECONDS)).isoformat()
    emitted: list[dict] = []

    try:
        recent = (
            admin.table("risk_events")
            .select("id,source,reason_code,created_at")
            .eq("account_id", account_id)
            .gte("created_at", cutoff)
            .order("created_at", desc=True)
            .limit(40)
            .execute()
            .data
            or []
        )
    except Exception:
        recent = []

    # 1. File size/type context alone -> +0 explicit baseline when notable size (>25 MB) occurs cleanly
    if file_size >= 25 * 1024 * 1024 and outcome == "ALLOW":
        emitted.append(
            record_risk_event(
                admin=admin,
                account_id=account_id,
                source="context",
                event_type="context_file_attr",
                severity="info",
                points=float(Config.RISK_CONTEXT_FILE_ATTR_SOLO_POINTS),
                reason_code="CONTEXT_FILE_SIZE_ONLY",
                reason_label=f"Large verified {category or 'file'} upload · 0 pts solo",
                idempotency_key=f"ctx_file:{scan_id}",
                metadata={"sizeBytes": file_size, "category": category},
                now=now_dt,
            )
        )

    # 2. Malware detection followed by repeated upload attempts -> +15 once per malware anchor
    mal_events = [
        r for r in recent if r.get("reason_code") in ("CLAMAV_MALWARE_DETECTED", "CLAMAV_REPEAT_MALWARE_24H")
    ]
    if mal_events:
        # Either repeat malware or 2+ post-malware upload attempts trigger once per latest malware event
        latest_mal = mal_events[-1]  # Earliest in window or latest anchor
        latest_mal_id = str(mal_events[0].get("id") or latest_mal.get("id") or "")
        recent_after_mal = [
            r for r in recent
            if str(r.get("created_at") or "") >= str(mal_events[0].get("created_at") or "")
            and r.get("source") in ("clamav", "abac", "context")
            and r.get("id") != mal_events[0].get("id")
        ]
        if len(mal_events) >= 2 or len(recent_after_mal) >= 1:
            if latest_mal_id:
                emitted.append(
                    record_risk_event(
                        admin=admin,
                        account_id=account_id,
                        source="correlation",
                        event_type="corr_malware_repeat_upload",
                        severity="critical",
                        points=float(Config.RISK_CORR_MALWARE_THEN_UPLOAD_POINTS),
                        reason_code="CORR_MALWARE_THEN_UPLOAD",
                        reason_label="Correlated threat: repeated uploads after malware detection",
                        idempotency_key=f"corr_mal_up:{account_id}:{latest_mal_id}",
                        metadata={"scanId": scan_id, "malwareAnchorId": latest_mal_id},
                        now=now_dt,
                        user_profile=user_profile,
                        ip=ip,
                        device_class=device_class,
                    )
                )

    # 3. Repeated ABAC denials + suspicious file access -> +10 once per violation cluster
    if is_suspicious_abac:
        abac_denies = [
            r for r in recent
            if r.get("reason_code") in (
                "ABAC_FOREIGN_FILE_ACCESS",
                "ABAC_REPEATED_DENY",
                "ABAC_UNAUTHORIZED_DENY",
                "ABAC_VIOLATION_BURST",
            )
        ]
        if len(abac_denies) >= 2:
            anchor_id = str(abac_denies[-1].get("id") or scan_id)
            emitted.append(
                record_risk_event(
                    admin=admin,
                    account_id=account_id,
                    source="correlation",
                    event_type="corr_abac_suspicious",
                    severity="high",
                    points=float(Config.RISK_CORR_REPEATED_ABAC_SUSPICIOUS_POINTS),
                    reason_code="CORR_REPEATED_ABAC_SUSPICIOUS_ACCESS",
                    reason_label="Correlated violation: repeated ABAC denials + suspicious file access",
                    idempotency_key=f"corr_abac_acc:{account_id}:{anchor_id}",
                    metadata={"scanId": scan_id, "priorDenies": len(abac_denies)},
                    now=now_dt,
                    user_profile=user_profile,
                    ip=ip,
                    device_class=device_class,
                )
            )

    return emitted


def get_account_context_posture(admin, account_id: str | None) -> dict[str, Any]:
    """Returns masked privacy-safe device & geolocation posture for Risk Analysis UI."""
    if not account_id or admin is None:
        return {"devices": [], "trustedCount": 0, "countries": [], "ipinfoConfigured": bool(Config.IPINFO_TOKEN)}

    try:
        rows = (
            admin.table("risk_context_profiles")
            .select("id,device_label,device_class,last_country,last_region,last_city,last_asn,last_ip_prefix,trusted,clean_logins_count,first_seen_at,last_seen_at")
            .eq("account_id", account_id)
            .order("last_seen_at", desc=True)
            .limit(10)
            .execute()
            .data
            or []
        )
    except Exception:
        rows = []

    countries = sorted({str(r.get("last_country")) for r in rows if r.get("last_country")})
    trusted_count = sum(1 for r in rows if r.get("trusted"))
    devices = [
        {
            "id": r.get("id"),
            "label": r.get("device_label") or "Unknown Device",
            "deviceClass": r.get("device_class") or "desktop",
            "country": r.get("last_country") or "LOCAL",
            "region": r.get("last_region") or "",
            "asn": r.get("last_asn") or "",
            "ipPrefix": r.get("last_ip_prefix") or "local",
            "trusted": bool(r.get("trusted")),
            "cleanLogins": int(r.get("clean_logins_count") or 0),
            "lastSeenAt": r.get("last_seen_at"),
        }
        for r in rows
    ]
    return {
        "devices": devices,
        "trustedCount": trusted_count,
        "deviceCount": len(devices),
        "countries": countries,
        "ipinfoConfigured": bool(Config.IPINFO_TOKEN),
    }
