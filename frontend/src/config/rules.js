/**
 * MFBAS Frontend Policy, Band Formulas & Threshold Rules
 * Single source of truth on the frontend (mirrored by backend/config.py).
 */

export const ENROLLMENT_PHRASE = 'The quick neon fox jumps over the secure dog.';
export const ENROLL_SAMPLES = 3;
export const ENROLL_METHOD = 'best2';
export const ALLOW_PENDING_ACCOUNT = false;

export const MIN_ELIGIBLE_WPM = 65;
export const MIN_MFBAS_WPM = 75;
export const BAND_WIDTH = 5;
export const BAND_GRACE = 2;
export const ENFORCE_BAND_MATCH = true;

// Light Scale-Invariant Matching Constants (Formula 5)
export const KEYSTROKE_MATCH_THRESHOLD = 50;
export const KEYSTROKE_REL_TOLERANCE = 0.5;
export const KEYSTROKE_ABS_TOLERANCE = 0.35;
export const MAX_FAILED_ATTEMPTS = 8;

// OTP ZEN Gateway Rules (mirrored by backend/config.py)
export const OTP_LENGTH = 5;
export const OTP_TTL_SECONDS = 300;
export const OTP_MAX_ATTEMPTS = 1; // 1 wrong OTP code starts account lockdown immediately
export const OTP_RESEND_COOLDOWN_SECONDS = 30;
export const OTP_MAX_RESENDS_PER_15M = 3;
export const OTP_LOCKOUT_MINUTES = 15;
export const ALLOW_MOBILE_REGISTER = true;

// Server-Authoritative Security Lockdown & Siren Constants
export const LOCKDOWN_KEYSTROKE_FAILS = 8;
export const LOCKDOWN_SECONDS = 120;
export const LOCKDOWN_EXTENDED_SECONDS = 300;
export const LOCKDOWN_EMAIL_TOKEN_TTL = 900;
// Server-Authoritative Critical Risk Engine Constants (Phase A)
export const RISK_LOCKDOWN_SECONDS = 10800; // 3 hours
export const RISK_CRITICAL_THRESHOLD = 80;
export const RISK_POST_LOCKDOWN_SCORE = 60;
export const RISK_POLL_INTERVAL_MS = 9000;

export const RISK_BANDS = [
  { key: 'LOW', label: 'Low', min: 0, max: 19, text: 'text-[#DCD3FA]', bg: 'bg-[#2A1B4E]/75', border: 'border-[#B9A7E8]/40', bar: '#957CE0' },
  { key: 'MODERATE', label: 'Moderate', min: 20, max: 39, text: 'text-[#E7DDFC]', bg: 'bg-[#362266]/78', border: 'border-[#B9A7E8]/50', bar: '#B9A7E8' },
  { key: 'ELEVATED', label: 'Elevated', min: 40, max: 59, text: 'text-[#F0DFEE]', bg: 'bg-[#46254E]/80', border: 'border-[#D19EC0]/50', bar: '#D19EC0' },
  { key: 'HIGH', label: 'High', min: 60, max: 79, text: 'text-[#F3CBD9]', bg: 'bg-[#54223B]/82', border: 'border-[#C4738E]/55', bar: '#C4738E' },
  { key: 'CRITICAL', label: 'Critical', min: 80, max: 100, text: 'text-[#F7CDD7]', bg: 'bg-[#63192D]/88', border: 'border-[#E08498]/65', bar: '#D95D75' },
];

export function getRiskBandMeta(score = 0) {
  const num = Number.isFinite(Number(score)) ? Number(score) : 0;
  for (let i = RISK_BANDS.length - 1; i >= 0; i -= 1) {
    if (num >= RISK_BANDS[i].min) return RISK_BANDS[i];
  }
  return RISK_BANDS[0];
}
export const SIREN_VOLUME = 0.35;
export const SIREN_PRESET = 'wail'; // 'wail' | 'hilo'
export const ALLOW_MUTE = false; // Continuous emergency siren cannot be paused/muted until lockdown ends

// Sub-Account Management Rules (mirrored by backend/config.py)
export const MAX_SUB_ACCOUNTS = 2;
// Strict role inheritance: sub accounts match the primary account role (ADMIN->ADMIN, USER->USER)
export const ENFORCE_SAME_ROLE_FOR_SUB = true;
// Security note: only applies if ENFORCE_SAME_ROLE_FOR_SUB is false; keep false to prevent privilege escalation.
export const ALLOW_SUB_ROLE_ESCALATION = false;
export const REQUIRE_PASSWORD_CONFIRM_ON_ADD = false;
export const SUB_ACCOUNT_CASCADE_ON_MAIN_DELETE = true;
export const ALLOW_MAIN_TO_REMOVE_SUB = true;

// Recovery Email (Backup Access) Rules (mirrored by backend/config.py)
export const BACKUP_CODE_LENGTH = 5;
export const BACKUP_CODE_TTL_SECONDS = 600;
export const BACKUP_MAX_ATTEMPTS = 5;
export const BACKUP_RESEND_COOLDOWN_SECONDS = 30;
export const BACKUP_MAX_RESENDS_PER_15M = 3;
export const BACKUP_MAX_CHANGES_PER_DAY = 5;
export const BACKUP_ACTIVATION_DELAY_HOURS = 0;

// File Vault & ABAC Policy Engine Constants (mirrored by backend/config.py)
export const VAULT_MAX_FILE_BYTES = 50 * 1024 * 1024;
export const VAULT_DEFAULT_QUOTA_BYTES = 500 * 1024 * 1024;
export const VAULT_MAX_FILES_PER_IMPORT = 10;

export const VAULT_CATEGORY_CHIPS = [
  { key: 'all', label: 'ALL' },
  { key: 'images', label: 'IMAGES' },
  { key: 'pdf', label: 'PDF' },
  { key: 'docs', label: 'DOCS' },
  { key: 'video', label: 'VIDEO' },
  { key: 'audio', label: 'AUDIO' },
  { key: 'files', label: 'FILES' },
];

export const VAULT_PIPELINE_STAGES = [
  { key: 'select_file', label: 'Select File' },
  { key: 'import_source', label: 'Import Source' },
  { key: 'abac_start', label: 'ABAC Engine' },
  { key: 'metadata', label: 'Metadata' },
  { key: 'policy_01_file_type', label: '01 File Type' },
  { key: 'policy_03_size_quota', label: '03 Size & Quota' },
  { key: 'policy_04_content_integrity', label: '04 Integrity' },
  { key: 'policy_02_malware', label: '02 Malware Scan' },
  { key: 'policy_05_authorization', label: '05 Ownership ABAC' },
  { key: 'policy_06_risk', label: '06 Risk Score' },
  { key: 'final_decision', label: 'Decision' },
];

// Strict internal redirect allow-list for ?next= links from security emails (blocks open redirects)
const ALLOWED_NEXT_PATHS = new Set([
  '/auth/dashboard',
  '/auth/dashboard/vault',
  '/auth/dashboard/abac',
  '/auth/dashboard/risk',
  '/auth/login',
  '/auth/register',
]);

export function getSafeRedirectTarget(rawNext, fallback = '/auth/dashboard') {
  if (!rawNext || typeof rawNext !== 'string') return fallback;
  const trimmed = rawNext.trim();
  if (!trimmed.startsWith('/') || trimmed.startsWith('//')) return fallback;
  return ALLOWED_NEXT_PATHS.has(trimmed) ? trimmed : fallback;
}

// Five 5-WPM Bands (non-neon purple/white/black palette)
export const BANDS = [
  {
    name: 'Initiate',
    minWpm: 75,
    maxWpm: 80,
    label: 'Initiate 75–80',
    accent: '#957CE0',
    badgeBg: 'rgba(107, 79, 187, 0.28)',
    icon: 'KeyRound',
    description: 'Verified biometric cadence baseline (75–80 WPM band).',
  },
  {
    name: 'Sentinel',
    minWpm: 80,
    maxWpm: 85,
    label: 'Sentinel 80–85',
    accent: '#A994E6',
    badgeBg: 'rgba(126, 100, 206, 0.28)',
    icon: 'ShieldCheck',
    description: 'Balanced cadence stability (80–85 WPM band).',
  },
  {
    name: 'Guardian',
    minWpm: 85,
    maxWpm: 90,
    label: 'Guardian 85–90',
    accent: '#C2B1EE',
    badgeBg: 'rgba(148, 122, 224, 0.3)',
    icon: 'Shield',
    description: 'Consistent mid-high typing cadence (85–90 WPM band).',
  },
  {
    name: 'Vanguard',
    minWpm: 90,
    maxWpm: 95,
    label: 'Vanguard 90–95',
    accent: '#DDD3FA',
    badgeBg: 'rgba(185, 167, 232, 0.32)',
    icon: 'Compass',
    description: 'Rapid precision cadence tier (90–95 WPM band).',
  },
  {
    name: 'Phantom',
    minWpm: 95,
    maxWpm: Infinity,
    label: 'Phantom 95+',
    accent: '#F5F3FA',
    badgeBg: 'rgba(245, 243, 250, 0.22)',
    icon: 'Sparkles',
    description: 'Top-band cadence mastery (95+ WPM, no upper limit).',
  },
];

export const TIERS = BANDS;

export const BASIC_ELIGIBLE_TIER = {
  name: 'Initiate (Below 75 WPM)',
  minWpm: 65,
  maxWpm: 75,
  accent: '#C9B3E6',
  badgeBg: 'rgba(155, 130, 220, 0.22)',
  icon: 'Clock',
  description: 'Round eligible at 65+ WPM; enrolled best-2 average must reach 75+ WPM.',
};

/**
 * Formula 2: Computes enrolled_wpm from completed rounds using ENROLL_METHOD ("best2" | "median" | "mean").
 */
export function computeEnrolledWpm(roundWpms = [], method = ENROLL_METHOD) {
  if (!roundWpms.length) return 0;
  const nums = roundWpms.map(Number).filter((n) => Number.isFinite(n));
  if (!nums.length) return 0;

  if (method === 'best2' && nums.length >= 2) {
    const desc = [...nums].sort((a, b) => b - a);
    return Number(((desc[0] + desc[1]) / 2).toFixed(1));
  }
  if (method === 'mean') {
    const avg = nums.reduce((acc, v) => acc + v, 0) / nums.length;
    return Number(avg.toFixed(1));
  }
  const asc = [...nums].sort((a, b) => a - b);
  const mid = Math.floor(asc.length / 2);
  const med = asc.length % 2 === 1 ? asc[mid] : (asc[mid - 1] + asc[mid]) / 2;
  return Number(med.toFixed(1));
}

/**
 * Formula 3: band_start = min(75 + 5 * floor((enrolled_wpm - 75) / 5), 95).
 */
export function getBandForWpm(wpm) {
  if (wpm >= MIN_MFBAS_WPM) {
    const bandStart = Math.min(75 + BAND_WIDTH * Math.floor((wpm - 75) / BAND_WIDTH), 95);
    return BANDS.find((b) => b.minWpm === bandStart) || BANDS[BANDS.length - 1];
  }
  if (wpm >= MIN_ELIGIBLE_WPM) {
    return BASIC_ELIGIBLE_TIER;
  }
  return null;
}

export function getTierForWpm(wpm) {
  return getBandForWpm(wpm);
}

export const OTP_ONLY_TIER = {
  name: 'OTP Only',
  minWpm: 0,
  maxWpm: Infinity,
  label: 'OTP ZEN Active',
  accent: '#B9A7E8',
  badgeBg: 'rgba(107, 79, 187, 0.26)',
  icon: 'MailCheck',
  description: 'Signed up on mobile/tablet. Add your Keystroke profile on a desktop or laptop.',
};

export function getTierByName(name) {
  if (name === OTP_ONLY_TIER.name) return OTP_ONLY_TIER;
  return (
    BANDS.find((t) => t.name === name) ||
    (name === BASIC_ELIGIBLE_TIER.name ? BASIC_ELIGIBLE_TIER : BANDS[0])
  );
}

/**
 * Formula 4: allowed = max(75, band_start - 2) <= login_wpm <= band_end + 2 (no upper limit on Phantom).
 */
export function getAllowedLoginRange(tierName) {
  const band = BANDS.find((t) => t.name === tierName);
  if (!band) {
    return {
      bandStart: MIN_MFBAS_WPM,
      bandEnd: Infinity,
      allowedLow: MIN_MFBAS_WPM,
      allowedHigh: Infinity,
    };
  }
  const allowedLow = ENFORCE_BAND_MATCH
    ? Math.max(MIN_MFBAS_WPM, band.minWpm - BAND_GRACE)
    : MIN_MFBAS_WPM;
  const allowedHigh =
    ENFORCE_BAND_MATCH && Number.isFinite(band.maxWpm) ? band.maxWpm + BAND_GRACE : Infinity;

  return {
    bandStart: band.minWpm,
    bandEnd: band.maxWpm,
    allowedLow,
    allowedHigh,
  };
}

const KNOWN_TIERS_STORAGE_KEY = 'mfbas_known_tiers_v2';

export function saveKnownTier(identifiers, tierName) {
  if (typeof window === 'undefined' || !tierName) return;
  try {
    const raw = window.localStorage.getItem(KNOWN_TIERS_STORAGE_KEY);
    const map = raw ? JSON.parse(raw) : {};
    const list = Array.isArray(identifiers) ? identifiers : [identifiers];
    list.forEach((id) => {
      const normalized = String(id || '').trim().toLowerCase();
      if (normalized) map[normalized] = tierName;
    });
    window.localStorage.setItem(KNOWN_TIERS_STORAGE_KEY, JSON.stringify(map));
  } catch {
    // Ignore storage errors
  }
}

export function lookupKnownTier(identifier) {
  if (typeof window === 'undefined' || !identifier) return null;
  try {
    const raw = window.localStorage.getItem(KNOWN_TIERS_STORAGE_KEY);
    if (!raw) return null;
    const map = JSON.parse(raw);
    return map[String(identifier).trim().toLowerCase()] || null;
  } catch {
    return null;
  }
}

export function clearKnownTier(identifiers) {
  if (typeof window === 'undefined') return;
  try {
    const raw = window.localStorage.getItem(KNOWN_TIERS_STORAGE_KEY);
    if (!raw) return;
    const map = JSON.parse(raw);
    const list = Array.isArray(identifiers) ? identifiers : [identifiers];
    list.forEach((id) => {
      const normalized = String(id || '').trim().toLowerCase();
      if (normalized) delete map[normalized];
    });
    window.localStorage.setItem(KNOWN_TIERS_STORAGE_KEY, JSON.stringify(map));
  } catch {
    // Ignore storage errors
  }
}

/**
 * Evaluates password strength: min 8 chars + uppercase + lowercase + digit.
 */
export function evaluatePasswordStrength(password = '') {
  const checks = {
    length: password.length >= 8,
    upper: /[A-Z]/.test(password),
    lower: /[a-z]/.test(password),
    number: /\d/.test(password),
  };
  const score = Object.values(checks).filter(Boolean).length;
  const valid = score === 4;
  const label =
    score <= 1 ? 'Weak' : score === 2 ? 'Fair' : score === 3 ? 'Good' : 'Strong';
  return { checks, score, valid, label };
}
