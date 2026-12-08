/**
 * MFBAS Authentication Policy, WPM Thresholds & Tier Rules
 * Single source of truth on the frontend (mirrored by backend/config.py).
 */

export const ENROLLMENT_PHRASE = 'The quick neon fox jumps over the secure dog.';
export const MIN_ELIGIBLE_WPM = 65;
export const MIN_MFBAS_WPM = 75;
export const KEYSTROKE_MATCH_THRESHOLD = 80;
export const STRICT_TIER_MATCH = false;

export const TIERS = [
  {
    name: 'Initiate',
    minWpm: 75,
    maxWpm: 79.99,
    label: 'Initiate 75+',
    accent: '#957CE0',
    badgeBg: 'rgba(107, 79, 187, 0.28)',
    icon: 'KeyRound',
    description: 'Verified biometric cadence baseline.',
  },
  {
    name: 'Sentinel',
    minWpm: 80,
    maxWpm: 89.99,
    label: 'Sentinel 80+',
    accent: '#B9A7E8',
    badgeBg: 'rgba(143, 114, 224, 0.3)',
    icon: 'ShieldCheck',
    description: 'High-consistency rhythm profile.',
  },
  {
    name: 'Guardian',
    minWpm: 90,
    maxWpm: 94.99,
    label: 'Guardian 90+',
    accent: '#DDD3FA',
    badgeBg: 'rgba(185, 167, 232, 0.34)',
    icon: 'Shield',
    description: 'Rapid precision authentication cadence.',
  },
  {
    name: 'Phantom',
    minWpm: 95,
    maxWpm: Infinity,
    label: 'Phantom 95+',
    accent: '#F5F3FA',
    badgeBg: 'rgba(245, 243, 250, 0.22)',
    icon: 'Sparkles',
    description: 'Elite sub-millisecond cadence mastery.',
  },
];

export const BASIC_ELIGIBLE_TIER = {
  name: 'Initiate (Pending 75+ WPM)',
  minWpm: 65,
  maxWpm: 74.99,
  accent: '#C9B3E6',
  badgeBg: 'rgba(155, 130, 220, 0.22)',
  icon: 'Clock',
  description: 'Eligible at 65–74 WPM; login requires 75+ WPM for MFBAS access.',
};

/**
 * Returns live tier metadata for any WPM (inclusive lower bound).
 */
export function getTierForWpm(wpm) {
  for (let i = TIERS.length - 1; i >= 0; i -= 1) {
    if (wpm >= TIERS[i].minWpm) {
      return TIERS[i];
    }
  }
  if (wpm >= MIN_ELIGIBLE_WPM) {
    return BASIC_ELIGIBLE_TIER;
  }
  return null;
}

/**
 * Looks up tier metadata by persisted tier name from backend.
 */
export function getTierByName(name) {
  return (
    TIERS.find((t) => t.name === name) ||
    (name === BASIC_ELIGIBLE_TIER.name ? BASIC_ELIGIBLE_TIER : TIERS[0])
  );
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
