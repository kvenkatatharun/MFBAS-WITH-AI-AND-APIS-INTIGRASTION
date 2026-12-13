/**
 * Lightweight External Security Lockdown Store (Zero React state per animation frame)
 * - Fast non-blocking startup unless a local lockdown hint exists
 * - Cross-tab BroadcastChannel + storage event sync (<20ms updates across all open windows)
 * - Polls GET /api/lockdown/status every 2s while active & visible (pauses cleanly when hidden)
 * - Preloads LockdownScreen + useSiren cleanly on Login mount for instant activation
 */
import { authApi } from '../services/authApi';

const STORAGE_HINT_KEY = 'mfbas_lockdown_id';
const STORAGE_KIND_KEY = 'mfbas_lockdown_kind';
const STORAGE_SYNC_KEY = 'mfbas_lockdown_sync';
const CHANNEL_NAME = 'mfbas_lockdown_channel';
const POLL_INTERVAL_MS = 2000;

const listeners = new Set();
let pollTimer = 0;
let listenersBound = false;
let initializedBoot = false;
let preloadedPromise = null;
let broadcastChan = null;
let inFlightSync = null;

function readInitialHint() {
  if (typeof window === 'undefined') return '';
  try {
    return window.localStorage.getItem(STORAGE_HINT_KEY) || '';
  } catch {
    return '';
  }
}

function readInitialKind() {
  if (typeof window === 'undefined') return '';
  try {
    return window.localStorage.getItem(STORAGE_KIND_KEY) || '';
  } catch {
    return '';
  }
}

let state = {
  bootChecking: Boolean(readInitialHint()),
  active: false,
  extended: false,
  status: 'none', // 'none' | 'active' | 'extended' | 'cleared_by_user' | 'expired'
  decidedBy: null,
  gateway: 'keystroke',
  kind: readInitialKind() || 'short', // 'short' | 'risk_critical'
  canItsMeClear: readInitialKind() !== 'risk_critical',
  reasonCode: '',
  reason: '',
  lockdownId: null,
  lockedUntilMs: 0,
  serverOffsetMs: 0,
  endedReason: '', // '' | 'cleared_by_user' | 'expired'
  soundMuted: false,
};

function emit() {
  listeners.forEach((cb) => {
    try {
      cb(state);
    } catch {
      // Keep store listeners isolated
    }
  });
}

function saveHint(id, kind = '') {
  if (typeof window === 'undefined') return;
  try {
    if (id) {
      window.localStorage.setItem(STORAGE_HINT_KEY, String(id));
      if (kind) {
        window.localStorage.setItem(STORAGE_KIND_KEY, String(kind));
      } else {
        window.localStorage.removeItem(STORAGE_KIND_KEY);
      }
    } else {
      window.localStorage.removeItem(STORAGE_HINT_KEY);
      window.localStorage.removeItem(STORAGE_KIND_KEY);
    }
  } catch {
    // Ignore storage errors
  }
}

export function getStoredLockdownHint() {
  return readInitialHint();
}

function postCrossTabMessage(msg) {
  if (typeof window === 'undefined') return;
  try {
    if (broadcastChan) {
      broadcastChan.postMessage(msg);
    }
  } catch {
    // Ignore BroadcastChannel errors
  }
  try {
    window.localStorage.setItem(
      STORAGE_SYNC_KEY,
      JSON.stringify({ ...msg, ts: Date.now() })
    );
  } catch {
    // Ignore storage quota issues
  }
}

function ensureCrossTabListeners() {
  if (listenersBound || typeof window === 'undefined') return;
  listenersBound = true;

  const applyRemote = (msg) => {
    if (!msg || typeof msg !== 'object') return;
    if (msg.type === 'LOCKDOWN_ACTIVATE' && msg.payload) {
      activateLockdownFromResponse(msg.payload, false);
    } else if (msg.type === 'LOCKDOWN_CLEAR') {
      clearLockdownLocal(msg.reason || 'cleared_by_user', false);
    }
  };

  if (typeof window.BroadcastChannel === 'function') {
    try {
      broadcastChan = new window.BroadcastChannel(CHANNEL_NAME);
      broadcastChan.onmessage = (event) => applyRemote(event?.data);
    } catch {
      broadcastChan = null;
    }
  }

  window.addEventListener('storage', (event) => {
    if (event.key === STORAGE_SYNC_KEY && event.newValue) {
      try {
        applyRemote(JSON.parse(event.newValue));
      } catch {
        // Ignore malformed sync event
      }
    }
  });

  window.addEventListener('mfbas:lockdown-423', (event) => {
    if (event?.detail?.locked_until) {
      activateLockdownFromResponse(event.detail);
    }
  });

  if (typeof document !== 'undefined') {
    document.addEventListener('visibilitychange', () => {
      if (state.active && document.visibilityState === 'visible') {
        void syncLockdownFromServer();
      }
    });
  }
}

export function getLockdownSnapshot() {
  return state;
}

export function subscribeLockdown(callback) {
  ensureCrossTabListeners();
  listeners.add(callback);
  return () => {
    listeners.delete(callback);
  };
}

export function getRemainingSeconds() {
  if (!state.active || !state.lockedUntilMs) return 0;
  const serverNowMs = Date.now() + state.serverOffsetMs;
  return Math.max(0, Math.ceil((state.lockedUntilMs - serverNowMs) / 1000));
}

export function getRemainingMs() {
  if (!state.active || !state.lockedUntilMs) return 0;
  const serverNowMs = Date.now() + state.serverOffsetMs;
  return Math.max(0, state.lockedUntilMs - serverNowMs);
}

function stopPoll() {
  if (pollTimer) {
    window.clearInterval(pollTimer);
    pollTimer = 0;
  }
}

function startPoll() {
  if (typeof window === 'undefined' || pollTimer || !state.active) return;
  ensureCrossTabListeners();

  pollTimer = window.setInterval(() => {
    if (typeof document !== 'undefined' && document.visibilityState !== 'visible') {
      return;
    }
    if (!state.active) {
      stopPoll();
      return;
    }
    void syncLockdownFromServer();
  }, POLL_INTERVAL_MS);
}

export function activateLockdownFromResponse(payload = {}, broadcast = true) {
  ensureCrossTabListeners();
  const isCriticalRisk =
    payload.kind === 'risk_critical' || payload.gateway === 'risk_engine';
  const defaultDurationMs = isCriticalRisk ? 10_800_000 : 120_000;
  const rawUntil = payload.locked_until || payload.lockedUntil;
  const lockedUntilMs = rawUntil ? Date.parse(rawUntil) : Date.now() + defaultDurationMs;
  const serverNowMs = payload.server_now ? Date.parse(payload.server_now) : Date.now();
  const offset = Number.isFinite(serverNowMs) ? serverNowMs - Date.now() : 0;

  const id = payload.lockdown_id || state.lockdownId || getStoredLockdownHint() || null;
  const effKind = isCriticalRisk ? 'risk_critical' : 'short';
  if (id) saveHint(id, effKind);

  const isExtended = !isCriticalRisk && (Boolean(payload.extended) || payload.status === 'extended');

  state = {
    ...state,
    bootChecking: false,
    active: true,
    extended: isExtended,
    status: isExtended ? 'extended' : 'active',
    decidedBy: payload.decided_by || payload.decidedBy || state.decidedBy,
    gateway: payload.gateway || (isCriticalRisk ? 'risk_engine' : state.gateway || 'keystroke'),
    kind: effKind,
    canItsMeClear: payload.can_its_me_clear !== undefined ? Boolean(payload.can_its_me_clear) : !isCriticalRisk,
    reasonCode: payload.reason_code || state.reasonCode || '',
    reason: payload.reason || state.reason || '',
    lockdownId: id,
    lockedUntilMs: Number.isFinite(lockedUntilMs) ? lockedUntilMs : Date.now() + defaultDurationMs,
    serverOffsetMs: offset,
    endedReason: '',
    soundMuted: false,
  };
  startPoll();
  emit();

  if (broadcast) {
    postCrossTabMessage({
      type: 'LOCKDOWN_ACTIVATE',
      payload: {
        locked_until: rawUntil,
        server_now: payload.server_now || new Date().toISOString(),
        lockdown_id: id,
        extended: isExtended,
        status: state.status,
        decided_by: state.decidedBy,
        gateway: state.gateway,
        kind: effKind,
        can_its_me_clear: state.canItsMeClear,
        reason_code: state.reasonCode,
        reason: state.reason,
      },
    });
  }
}

export function clearLockdownLocal(reason = 'expired', broadcast = true) {
  ensureCrossTabListeners();
  const wasActive = state.active;
  stopPoll();
  saveHint('', '');
  state = {
    ...state,
    bootChecking: false,
    active: false,
    extended: false,
    status: reason,
    kind: 'short',
    canItsMeClear: true,
    reasonCode: '',
    reason: '',
    lockdownId: null,
    lockedUntilMs: 0,
    serverOffsetMs: 0,
    endedReason: wasActive ? reason : state.endedReason,
    soundMuted: false,
  };
  emit();

  if (broadcast) {
    postCrossTabMessage({ type: 'LOCKDOWN_CLEAR', reason });
  }
}

export function acknowledgeLockdownEnded() {
  if (!state.endedReason) return;
  state = { ...state, endedReason: '' };
  emit();
}

export async function syncLockdownFromServer() {
  ensureCrossTabListeners();
  if (inFlightSync) {
    return inFlightSync;
  }

  const hint = state.lockdownId || getStoredLockdownHint();
  const kindHint = state.kind || readInitialKind();
  inFlightSync = (async () => {
    try {
      const res = await authApi.getLockdownStatus(hint, {}, kindHint);
      if (res?.active && res.locked_until) {
        activateLockdownFromResponse(res, false);
        return res;
      }

      if (state.active) {
        clearLockdownLocal(res?.status === 'cleared_by_user' ? 'cleared_by_user' : 'expired', false);
      } else {
        saveHint('');
        state = {
          ...state,
          bootChecking: false,
          active: false,
          status: res?.status || 'none',
        };
        emit();
      }
      return res;
    } catch {
      state = { ...state, bootChecking: false };
      emit();
      return null;
    } finally {
      inFlightSync = null;
    }
  })();
  return inFlightSync;
}

export function initLockdownBootCheck() {
  ensureCrossTabListeners();
  if (initializedBoot) {
    return Promise.resolve(state);
  }
  initializedBoot = true;
  return syncLockdownFromServer();
}

export function preloadLockdownUi() {
  if (!preloadedPromise) {
    preloadedPromise = Promise.all([
      import('../components/LockdownScreen'),
      import('../hooks/useSiren'),
    ]).catch(() => {
      preloadedPromise = null;
    });
  }
  return preloadedPromise;
}
