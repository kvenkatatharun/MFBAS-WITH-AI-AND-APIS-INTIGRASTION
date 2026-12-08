import { evaluate } from '../config/abacRules';

/**
 * MFBAS API Service Layer
 * Synchronous fast-path for UI interactions (<1ms), plus optional async backend hooks
 * when VITE_USE_REAL_API=true.
 */

const API_BASE_URL = (
  import.meta.env?.VITE_API_BASE_URL || 'http://localhost:8000'
).replace(/\/+$/, '');

const USE_REAL_API = import.meta.env?.VITE_USE_REAL_API === 'true';

/**
 * Computes biometric keystroke match score synchronously.
 */
export function computeKeystrokeScore(dwellTimes = [], flightTimes = [], typedLength = 0) {
  const avgDwell = dwellTimes.length
    ? dwellTimes.reduce((a, b) => a + b, 0) / dwellTimes.length
    : 94;
  const avgFlight = flightTimes.length
    ? flightTimes.reduce((a, b) => a + b, 0) / flightTimes.length
    : 128;

  const dwellDev = Math.min(28, Math.abs(avgDwell - 95) * 0.25);
  const flightDev = Math.min(28, Math.abs(avgFlight - 130) * 0.14);
  const sampleBonus = Math.min(8, typedLength * 0.8);
  const rawScore = 91 - dwellDev * 0.5 - flightDev * 0.4 + sampleBonus;

  return Math.max(64, Math.min(99, Math.round(rawScore)));
}

/**
 * Pure synchronous ABAC policy evaluation wrapper (delegates to abacRules.evaluate).
 */
export function evaluateAbacSync(attributes) {
  return evaluate(attributes);
}

/**
 * Computes AI Risk level synchronously from numeric score.
 */
export function calculateRiskLevel(score) {
  const clamped = Math.max(0, Math.min(100, score));
  if (clamped >= 68) return 'High';
  if (clamped >= 38) return 'Medium';
  return 'Low';
}

const MOCK_EVENT_POOL = [
  {
    source: 'Keystroke API',
    event: 'Biometric cadence verified (96.4% match)',
    score: 18,
    action: 'Session Token Issued',
  },
  {
    source: 'ABAC Gateway',
    event: 'Policy check passed for /vault/keys',
    score: 22,
    action: 'Access Permitted',
  },
  {
    source: 'AI Anomaly Core',
    event: 'Burst API traffic variance detected on edge node',
    score: 54,
    action: 'Adaptive Throttle',
  },
  {
    source: 'Auth Telemetry',
    event: 'Unusual flight-time drift flagged on session #418',
    score: 61,
    action: 'Step-Up Prompt',
  },
  {
    source: 'Malware Sandbox',
    event: 'Suspicious payload signature quarantined at gateway',
    score: 84,
    action: 'Threat Blocked',
  },
  {
    source: 'Threat Intel API',
    event: 'Unknown device fingerprint attempted token replay',
    score: 88,
    action: 'Session Revoked',
  },
];

let eventSeq = 0;

/**
 * Produces the next security telemetry event synchronously (or calls backend when enabled).
 */
export function getNextRiskEvent() {
  const tpl = MOCK_EVENT_POOL[eventSeq % MOCK_EVENT_POOL.length];
  eventSeq += 1;

  const jitter = Math.floor((Math.random() - 0.5) * 8);
  const score = Math.max(8, Math.min(95, tpl.score + jitter));
  const severity = calculateRiskLevel(score);
  const timestamp = new Date().toTimeString().slice(0, 8);

  return {
    id: `evt-${eventSeq}-${Date.now()}`,
    timestamp,
    ...tpl,
    score,
    severity,
  };
}

export const DEFAULT_SCAN_ARTIFACTS = [
  { id: 'f1', name: 'auth_sdk.wasm', size: '412 KB', threat: false, signature: 'Verified SHA-256' },
  { id: 'f2', name: 'policy_bundle.json', size: '28 KB', threat: false, signature: 'Signed Manifest' },
  { id: 'f3', name: 'payload_hook.dll', size: '184 KB', threat: true, signature: 'Trojan.Heuristic.Dropper' },
  { id: 'f4', name: 'keystroke_vec.bin', size: '96 KB', threat: false, signature: 'Clean Biometric' },
  { id: 'f5', name: 'macro_inject.ps1', size: '42 KB', threat: true, signature: 'Obfuscated.Exec.Stream' },
  { id: 'f6', name: 'tls_cert_chain.pem', size: '14 KB', threat: false, signature: 'Valid Root CA' },
];

export function scanFilesSync(files = DEFAULT_SCAN_ARTIFACTS) {
  const results = files.map((file) => ({
    ...file,
    status: file.threat ? 'BLOCKED' : 'CLEAN',
  }));
  const blocked = results.filter((r) => r.status === 'BLOCKED');

  return {
    scannedCount: results.length,
    threatsBlocked: blocked.length,
    latestThreat: blocked[0] || null,
    results,
  };
}

export async function postRemoteTelemetry(path, payload) {
  if (!USE_REAL_API) return null;
  const res = await fetch(`${API_BASE_URL}${path}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
  return res.ok ? res.json() : null;
}

export { API_BASE_URL };
