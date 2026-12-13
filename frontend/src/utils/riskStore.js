/**
 * Shared Live Risk Analysis Store (Phase A)
 * - ONE visibility-aware background poller for the entire app (pauses when tab hidden)
 * - Uses ?sinceVersion= to keep unchanged polls ultra-light
 * - Aborts stale requests & guards against out-of-order async responses
 * - Immediately updates via ingestRiskPayload() or refreshRiskSummary() after security actions
 * - Emits 'mfbas:risk-delta' for bottom-right Toast notification and activates 423 Lockdown overlay
 */
import { RISK_POLL_INTERVAL_MS, getRiskBandMeta } from '../config/rules';
import { vaultApi } from '../services/vaultApi';
import { activateLockdownFromResponse } from './lockdownStore';

const listeners = new Set();

const INITIAL_STATE = {
  accountId: null,
  loading: false,
  telemetryAvailable: true,
  initialized: false,
  score: 0,
  scoreInt: 0,
  band: 'LOW',
  level: 'Low',
  version: 0,
  delta: 0,
  latestChange: null,
  decision: 'ALLOW',
  confirmedMalwareFloor: 0,
  recoveryCap24h: 15,
  recoveryUsed24h: 0,
  axes: { identity: 0, vault: 0, context: 0 },
  subAccounts: [],
  lockdown: null,
  recentEvents: [],
  signals: [],
  thresholds: {
    lowMax: 19,
    moderateMax: 39,
    elevatedMax: 59,
    highMax: 79,
    criticalMin: 80,
  },
  updatedAt: null,
  error: '',
};

let state = { ...INITIAL_STATE };
let pollTimer = 0;
let activeController = null;
let reqSeq = 0;
let lastToastedVersion = -1;
let visibilityBound = false;

function emit() {
  listeners.forEach((cb) => {
    try {
      cb(state);
    } catch {
      // Isolate listener errors
    }
  });
}

export function getRiskSnapshot() {
  return state;
}

export function subscribeRisk(callback) {
  listeners.add(callback);
  return () => {
    listeners.delete(callback);
  };
}

function stopPollTimer() {
  if (pollTimer) {
    window.clearInterval(pollTimer);
    pollTimer = 0;
  }
}

function abortInFlight() {
  if (activeController) {
    activeController.abort();
    activeController = null;
  }
}

function maybeNotifyDelta(prevState, nextState) {
  if (typeof window === 'undefined') return;
  if (!prevState.initialized || !prevState.version) return;
  if (!nextState.version || nextState.version <= prevState.version) return;
  if (nextState.version === lastToastedVersion) return;

  const rawDelta = Number(nextState.latestChange?.delta ?? nextState.delta ?? 0);
  if (!Number.isFinite(rawDelta) || Math.abs(rawDelta) < 0.05) return;

  lastToastedVersion = nextState.version;
  const absDelta = Number.isInteger(Math.abs(rawDelta))
    ? Math.abs(rawDelta)
    : Number(Math.abs(rawDelta).toFixed(1));
  const label = nextState.latestChange?.label || 'Security state updated';

  let message;
  let type;
  if (rawDelta > 0) {
    message = `Risk increased +${absDelta}: ${label}`;
    type = nextState.scoreInt >= 80 || rawDelta >= 15 ? 'error' : 'info';
  } else {
    message = `Risk decreased -${absDelta}: ${label}`;
    type = 'success';
  }

  window.dispatchEvent(
    new CustomEvent('mfbas:risk-delta', {
      detail: {
        message,
        type,
        delta: rawDelta,
        score: nextState.scoreInt,
        band: nextState.band,
      },
    })
  );
}

export function ingestRiskPayload(payload, { notifyDelta = true } = {}) {
  if (!payload || typeof payload !== 'object' || !state.accountId) return;

  // Lightweight unchanged response from ?sinceVersion=
  if (payload.unchanged) {
    if (payload.lockdown?.active) {
      activateLockdownFromResponse(payload.lockdown);
    }
    state = {
      ...state,
      loading: false,
      error: '',
      axes: payload.axes || state.axes,
      lockdown: payload.lockdown ?? state.lockdown,
    };
    emit();
    return;
  }

  const r = payload.risk || payload;
  if (!r || typeof r !== 'object') return;

  const incomingVer = Number(r.version ?? payload.version ?? state.version ?? 1);
  // Prevent out-of-order older poll payload overwriting newer action update
  if (state.initialized && state.version > 0 && incomingVer < state.version) {
    return;
  }

  const prevState = state;
  const numericScore =
    r.score === null || r.score === undefined ? prevState.score : Number(r.score);
  const clampedScore = Number.isFinite(numericScore)
    ? Math.max(0, Math.min(100, numericScore))
    : 0;
  const bandMeta = getRiskBandMeta(clampedScore);

  const nextState = {
    ...prevState,
    loading: false,
    telemetryAvailable: r.telemetryAvailable !== false,
    initialized: true,
    score: clampedScore,
    scoreInt: Number.isFinite(Number(r.scoreInt))
      ? Number(r.scoreInt)
      : Math.round(clampedScore),
    band: r.band || bandMeta.key,
    level: r.level || bandMeta.label,
    version: incomingVer,
    delta: Number(r.delta ?? 0),
    latestChange: r.latestChange ?? prevState.latestChange,
    decision: r.decision || (clampedScore >= 68 ? 'DENY' : clampedScore >= 38 ? 'QUARANTINE' : 'ALLOW'),
    confirmedMalwareFloor: Number(r.confirmedMalwareFloor ?? 0),
    recoveryCap24h: Number(r.recoveryCap24h ?? 15),
    recoveryUsed24h: Number(r.recoveryUsed24h ?? 0),
    axes: r.axes || prevState.axes || { identity: 0, vault: 0, context: 0 },
    subAccounts: Array.isArray(payload.subAccounts) ? payload.subAccounts : prevState.subAccounts,
    lockdown: r.lockdown ?? null,
    recentEvents: Array.isArray(r.recentEvents)
      ? r.recentEvents
      : Array.isArray(payload.recentEvents)
        ? payload.recentEvents
        : prevState.recentEvents,
    signals: Array.isArray(r.signals) ? r.signals : prevState.signals,
    thresholds: r.thresholds || prevState.thresholds,
    updatedAt: r.updatedAt || new Date().toISOString(),
    error: '',
  };

  state = nextState;
  emit();

  if (notifyDelta) {
    maybeNotifyDelta(prevState, nextState);
  }

  if (nextState.lockdown?.active && nextState.lockdown?.kind === 'risk_critical') {
    activateLockdownFromResponse(nextState.lockdown);
  }
}

export async function refreshRiskSummary({ force = false, notifyDelta = true } = {}) {
  if (!state.accountId) return null;

  const targetAccount = state.accountId;
  const seq = ++reqSeq;
  abortInFlight();
  const controller = new AbortController();
  activeController = controller;

  if (!state.initialized) {
    state = { ...state, loading: true, error: '' };
    emit();
  }

  try {
    const sinceVer = !force && state.initialized && state.version > 0 ? state.version : null;
    const res = await vaultApi.getRiskSummary({
      refresh: force,
      sinceVersion: sinceVer,
      signal: controller.signal,
    });
    if (seq !== reqSeq || state.accountId !== targetAccount || controller.signal.aborted) {
      return null;
    }
    ingestRiskPayload(res, { notifyDelta });
    return state;
  } catch (err) {
    if (controller.signal.aborted || err?.code === 'ABORTED') {
      return null;
    }
    if (err?.status === 423 || err?.code === 'ACCOUNT_LOCKDOWN') {
      activateLockdownFromResponse(err);
      return null;
    }
    if (seq === reqSeq && state.accountId === targetAccount) {
      state = {
        ...state,
        loading: false,
        error: err?.message || 'Unable to sync risk status.',
      };
      emit();
    }
    return null;
  } finally {
    if (activeController === controller) {
      activeController = null;
    }
  }
}

function ensureVisibilityListener() {
  if (visibilityBound || typeof document === 'undefined') return;
  visibilityBound = true;
  document.addEventListener('visibilitychange', () => {
    if (document.visibilityState === 'visible' && state.accountId) {
      void refreshRiskSummary({ force: false, notifyDelta: true });
    }
  });
}

function startPollTimer() {
  if (typeof window === 'undefined' || pollTimer || !state.accountId) return;
  ensureVisibilityListener();
  pollTimer = window.setInterval(() => {
    if (typeof document !== 'undefined' && document.visibilityState !== 'visible') {
      return;
    }
    if (!state.accountId) {
      stopPollTimer();
      return;
    }
    void refreshRiskSummary({ force: false, notifyDelta: true });
  }, RISK_POLL_INTERVAL_MS);
}

export function clearRiskStore() {
  reqSeq += 1;
  stopPollTimer();
  abortInFlight();
  lastToastedVersion = -1;
  state = { ...INITIAL_STATE };
  emit();
}

export function setRiskAccountId(nextAccountId) {
  const normalized = nextAccountId ? String(nextAccountId) : null;
  if (normalized === state.accountId) {
    if (normalized) {
      startPollTimer();
    }
    return;
  }

  reqSeq += 1;
  stopPollTimer();
  abortInFlight();
  lastToastedVersion = -1;

  if (!normalized) {
    state = { ...INITIAL_STATE };
    emit();
    return;
  }

  state = {
    ...INITIAL_STATE,
    accountId: normalized,
    loading: true,
  };
  emit();
  startPollTimer();
  void refreshRiskSummary({ force: false, notifyDelta: false });
}
