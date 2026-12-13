/**
 * Centralized MFBAS Permissions Config
 * Keeps all USER vs ADMIN and main vs sub capability rules in ONE shared module
 * so both Dashboard phases mount the exact same components without scattered role checks.
 */
import {
  ALLOW_MAIN_TO_REMOVE_SUB,
  ALLOW_SUB_ROLE_ESCALATION,
  ENFORCE_SAME_ROLE_FOR_SUB,
  MAX_SUB_ACCOUNTS,
  REQUIRE_PASSWORD_CONFIRM_ON_ADD,
} from './rules';

export function getSubAccountPermissions(profile) {
  const role = String(profile?.role || 'USER').toUpperCase();
  const accountType = String(profile?.accountType || profile?.account_type || 'main').toLowerCase();
  const isMain = accountType !== 'sub';

  // Strict inheritance: ADMIN primaries see ONLY ADMIN; USER primaries see ONLY USER
  const allowedTargetRoles = ENFORCE_SAME_ROLE_FOR_SUB
    ? [role]
    : role === 'ADMIN' || ALLOW_SUB_ROLE_ESCALATION
      ? ['USER', 'ADMIN']
      : ['USER'];

  return {
    role,
    accountType: isMain ? 'main' : 'sub',
    isMain,
    sameRoleOnly: ENFORCE_SAME_ROLE_FOR_SUB,
    canViewAccountsSection: true, // Mounted identically in both USER and ADMIN Dashboards
    canAddSubAccount: isMain,
    canRemoveSubAccount: isMain && ALLOW_MAIN_TO_REMOVE_SUB,
    allowedTargetRoles,
    maxSubAccounts: MAX_SUB_ACCOUNTS,
    requirePasswordOnAdd: REQUIRE_PASSWORD_CONFIRM_ON_ADD,
  };
}

/**
 * Centralized Vault & ABAC Policy Engine permissions across USER and ADMIN phases.
 * Both phases share identical UI modules; only ADMIN quarantine review visibility differs.
 */
export function getVaultPermissions(profile) {
  const role = String(profile?.role || 'USER').toUpperCase();
  const accountType = String(profile?.accountType || profile?.account_type || 'main').toLowerCase();
  const isAdmin = role === 'ADMIN';

  return {
    role,
    accountType: accountType === 'sub' ? 'sub' : 'main',
    canAccessVault: true,
    canAccessAbacEngine: true,
    canImportFiles: true,
    canDownloadOwnFiles: true,
    canDeleteOwnFiles: true,
    canViewQuarantineTelemetry: isAdmin,
    canDownloadAnyUserFile: false, // Strict privacy boundary mirrored on backend
  };
}

/**
 * Centralized Phase B & C Risk Analysis Engine Permissions across USER and ADMIN phases.
 * UI mounts once; role differences remain strictly isolated here and mirrored on backend.
 */
export function getRiskPermissions(profile) {
  const role = String(profile?.role || 'USER').toUpperCase();
  const accountType = String(profile?.accountType || profile?.account_type || 'main').toLowerCase();
  const isMain = accountType !== 'sub';
  const isAdmin = role === 'ADMIN';

  return {
    role,
    accountType: isMain ? 'main' : 'sub',
    isMain,
    isAdmin,
    canAccessRiskDashboard: true,
    canExplainRiskWithAI: true,
    canViewContextPosture: true,
    canViewManagedSubAccountsRisk: isMain,
    canViewOrgAdminRiskOverview: isAdmin,
    canAdminReleaseRiskLockdown: false, // Mirrored by Config.ADMIN_CAN_RELEASE_RISK_LOCKDOWN = False
  };
}
