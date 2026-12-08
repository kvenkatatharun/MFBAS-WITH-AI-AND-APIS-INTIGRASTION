/**
 * Pure, Deterministic ABAC Security Policy Rules & Evaluator
 * Evaluates subject, device, geo-location, and temporal attributes synchronously (<1ms).
 */
export const ABAC_RULES = [
  {
    id: 'POL-SUBJ-01',
    match: (attrs) => attrs.role === 'Guest',
    decision: 'DENY',
    reason: 'Guest role lacks clearance for protected API vaults.',
    explanation: 'Rule POL-SUBJ-01 denies all Guest subject identities regardless of location.',
    riskFactor: 'High',
  },
  {
    id: 'POL-ENV-04',
    match: (attrs) => attrs.device === 'Unknown',
    decision: 'DENY',
    reason: 'Unregistered hardware posture failed device attestation.',
    explanation: 'Rule POL-ENV-04 requires hardware-attested Trusted device tokens.',
    riskFactor: 'High',
  },
  {
    id: 'POL-GEO-09',
    match: (attrs) => attrs.location === 'Foreign',
    decision: 'DENY',
    reason: 'Foreign geo-IP perimeter is restricted by geofence policy.',
    explanation: 'Rule POL-GEO-09 blocks direct vault access outside approved regions.',
    riskFactor: 'High',
  },
  {
    id: 'POL-TIME-12',
    match: (attrs) => attrs.role === 'Employee' && attrs.time === 'After hours',
    decision: 'DENY',
    reason: 'Employee write/vault access is suspended outside working hours.',
    explanation: 'Rule POL-TIME-12 restricts standard Employee access to working hours only.',
    riskFactor: 'Medium',
  },
  {
    id: 'POL-ADM-03',
    match: (attrs) =>
      attrs.role === 'Admin' && attrs.time === 'After hours' && attrs.location === 'Remote',
    decision: 'ALLOW',
    reason: 'Trusted Admin hardware verified via biometric step-up.',
    explanation: 'Rule POL-ADM-03 permits remote after-hours Admin sessions on Trusted devices.',
    riskFactor: 'Medium',
  },
];

const DEFAULT_ALLOW_RULE = {
  id: 'POL-ZERO-00',
  decision: 'ALLOW',
  reason: 'All subject, device, geo, and time policies satisfied.',
  riskFactor: 'Low',
};

/**
 * Pure synchronous ABAC evaluation function.
 * @param {{ role: string, device: string, location: string, time: string }} attributes
 * @returns {{ decision: 'ALLOW'|'DENY', reason: string, matchedRule: string, explanation: string, riskFactor: string }}
 */
export function evaluate(attributes) {
  const hit = ABAC_RULES.find((rule) => rule.match(attributes));
  if (hit) {
    return {
      decision: hit.decision,
      reason: hit.reason,
      matchedRule: hit.id,
      explanation: hit.explanation,
      riskFactor: hit.riskFactor,
    };
  }

  return {
    decision: DEFAULT_ALLOW_RULE.decision,
    reason: DEFAULT_ALLOW_RULE.reason,
    matchedRule: DEFAULT_ALLOW_RULE.id,
    explanation: `Rule ${DEFAULT_ALLOW_RULE.id} allows ${attributes.role} access from ${attributes.location} on a ${attributes.device} endpoint during ${attributes.time.toLowerCase()}.`,
    riskFactor: DEFAULT_ALLOW_RULE.riskFactor,
  };
}
