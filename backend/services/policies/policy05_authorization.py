"""
Policy 05: User / Role / Ownership ABAC Evaluator
- Evaluates strictly against authenticated Flask session attributes (never client-supplied owner/role)
- Shared by File Vault routes, ABAC Policy Engine simulator endpoint, and upload pipeline
"""
import time

from config import Config


def evaluate_authorization(attributes: dict) -> dict:
    """
    Pure ABAC policy decision helper:
      attributes = {
        userId, role ('USER'|'ADMIN'), accountType ('main'|'sub'), parentId,
        ownerId, ownerParentId, action ('import'|'list'|'view'|'download'|'delete'|'quarantine_view'|'evaluate'),
        resourceType ('vault_file'|'import_job'|'quarantine'),
        activeLockdown (bool), riskScore (int),
      }
    """
    t0 = time.perf_counter()

    user_id = str(attributes.get("userId") or "").strip()
    role = str(attributes.get("role") or "USER").upper()
    account_type = str(attributes.get("accountType") or "main").lower()
    owner_id = str(attributes.get("ownerId") or user_id).strip()
    owner_parent_id = str(attributes.get("ownerParentId") or "").strip()
    action = str(attributes.get("action") or "view").lower()
    active_lockdown = bool(attributes.get("activeLockdown", False))
    risk_score = int(attributes.get("riskScore") or 0)

    def _result(status: str, decision: str, code: str, rule: str, reason: str):
        return {
            "policy_key": "policy_05_authorization",
            "policy_number": 5,
            "title": "User / Role / Account ABAC",
            "status": status,
            "decision": decision,
            "reason_code": code,
            "matched_rule": rule,
            "reason": reason,
            "details": {
                "role": role,
                "account_type": account_type,
                "action": action,
                "owner_match": bool(user_id and owner_id == user_id),
            },
            "duration_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        }

    if not user_id:
        return _result("FAIL", "DENY", "UNAUTHENTICATED", "R_AUTH_REQUIRED", "Valid session required for vault authorization.")

    if active_lockdown:
        return _result("FAIL", "DENY", "LOCKDOWN_ACTIVE", "R_LOCKDOWN_DENY", "Active security lockdown blocks vault mutations and downloads.")

    if owner_id and owner_id != user_id:
        if action == "quarantine_view" and role == "ADMIN" and Config.ADMIN_CAN_VIEW_QUARANTINE:
            return _result(
                "PASS",
                "ALLOW",
                "ADMIN_QUARANTINE_ACCESS",
                "R_ADMIN_QUARANTINE",
                "ADMIN role authorized to inspect security quarantine metadata.",
            )
        if action in ("list", "view") and Config.PRIMARY_CAN_VIEW_SUB_FILES and account_type == "main" and owner_parent_id == user_id:
            return _result(
                "PASS",
                "ALLOW",
                "PRIMARY_SUB_VAULT_ACCESS",
                "R_PRIMARY_SUB_READ",
                "Primary account permitted read access to child sub-account file metadata.",
            )
        if role == "ADMIN" and Config.ADMIN_CAN_DOWNLOAD_ANY and action == "download":
            return _result(
                "PASS",
                "ALLOW",
                "ADMIN_OVERRIDE_DOWNLOAD",
                "R_ADMIN_DOWNLOAD",
                "ADMIN override permitted download.",
            )
        return _result(
            "FAIL",
            "DENY",
            "OWNER_MISMATCH",
            "R_STRICT_OWNER_ISOLATION",
            "Resource belongs to another user or sub-account; strict ABAC owner isolation enforced.",
        )

    if account_type == "sub" and action == "import" and risk_score > Config.SUB_ALLOWED_MAX_RISK:
        return _result(
            "FAIL",
            "DENY",
            "SUB_ACCOUNT_RISK_GUARD",
            "R_SUB_RISK_CAP",
            f"Sub-account upload denied because contextual risk ({risk_score}) exceeds sub-account ceiling ({Config.SUB_ALLOWED_MAX_RISK}).",
        )

    return _result(
        "PASS",
        "ALLOW",
        "ABAC_OWNER_VERIFIED",
        f"R_{role}_{account_type.upper()}_{action.upper()}",
        f"{role} ({account_type}) session attributes authorized for '{action}'.",
    )
