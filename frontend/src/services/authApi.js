/**
 * MFBAS Backend Auth & Dashboard API Client
 * Uses httpOnly cookies + CSRF double-submit header, AbortSignal cancellation,
 * keepalive transport hints, and X-Device-Class capability header.
 */
import { getDeviceInfo } from '../utils/device';

export const API_URL = (import.meta.env.VITE_API_URL || 'http://localhost:5001').replace(/\/+$/, '');

let memoryCsrfToken = '';

export function setCsrfToken(token) {
  memoryCsrfToken = token || '';
}

export function readCsrfCookie() {
  if (memoryCsrfToken) return memoryCsrfToken;
  if (typeof document === 'undefined') return '';
  const match = document.cookie.match(/(?:^|;\s*)mfbas_csrf=([^;]+)/);
  return match ? decodeURIComponent(match[1]) : '';
}

export async function apiRequest(path, { method = 'GET', body, csrf = false, signal, keepalive = false } = {}) {
  const headers = {
    Accept: 'application/json',
    'Content-Type': 'application/json',
    'X-Device-Class': getDeviceInfo().deviceClass,
  };
  if (csrf) {
    const token = readCsrfCookie();
    if (token) headers['X-CSRF-Token'] = token;
  }

  const serializedBody = body !== undefined ? JSON.stringify(body) : undefined;
  if (serializedBody && import.meta.env.DEV) {
    console.log(`[MFBAS] ${method} ${path} payload bytes:`, serializedBody.length);
  }

  let response;
  try {
    response = await fetch(`${API_URL}${path}`, {
      method,
      headers,
      credentials: 'include',
      body: serializedBody,
      signal,
      keepalive,
    });
  } catch (err) {
    if (err?.name === 'AbortError') {
      throw { status: 0, code: 'ABORTED', message: 'Request cancelled.' };
    }
    throw {
      status: 0,
      code: 'NETWORK_ERROR',
      message: `Cannot reach MFBAS API (${API_URL}): ${err?.message || 'Network/CORS error'}`,
    };
  }

  let data;
  try {
    data = await response.json();
  } catch {
    data = {};
  }

  if (data.csrfToken) {
    setCsrfToken(data.csrfToken);
  }

  if (!response.ok) {
    if (response.status === 423 && data?.locked_until && typeof window !== 'undefined') {
      window.dispatchEvent(new CustomEvent('mfbas:lockdown-423', { detail: data }));
    }
    throw {
      status: response.status,
      code: data.code || 'REQUEST_FAILED',
      message: data.message || 'Authentication request failed.',
      enrolledWpm: data.enrolledWpm,
      remainingAttempts: data.remainingAttempts,
      retryAfterSeconds: data.retryAfterSeconds,
      codeInvalidated: data.codeInvalidated,
      debugDetail: data.debugDetail,
      locked_until: data.locked_until,
      server_now: data.server_now,
      lockdown_id: data.lockdown_id,
      gateway: data.gateway,
      extended: data.extended,
      kind: data.kind,
      can_its_me_clear: data.can_its_me_clear,
      reason_code: data.reason_code,
    };
  }

  return data;
}

export const authApi = {
  getChallenge: () => apiRequest('/api/auth/challenge'),
  register: (payload) => apiRequest('/api/auth/register', { method: 'POST', body: payload }),
  login: (payload) => apiRequest('/api/auth/login', { method: 'POST', body: payload }),
  // OTP ZEN second authentication gateway endpoints (keepalive + non-blocking status check)
  otpRequest: (payload) =>
    apiRequest('/api/auth/otp/request', { method: 'POST', body: payload, keepalive: true }),
  otpVerify: (payload) =>
    apiRequest('/api/auth/otp/verify', { method: 'POST', body: payload, keepalive: true }),
  otpResend: (payload) =>
    apiRequest('/api/auth/otp/resend', { method: 'POST', body: payload, keepalive: true }),
  otpStatus: (identifier, opts = {}) =>
    apiRequest(`/api/auth/otp/status?identifier=${encodeURIComponent(identifier || '')}`, opts),
  // Fire-and-forget keepalive logout so UI clears instantaneously (<300ms)
  logoutKeepalive: () => {
    fetch(`${API_URL}/api/auth/logout`, {
      method: 'POST',
      credentials: 'include',
      keepalive: true,
    }).catch(() => {});
  },
  logout: () => apiRequest('/api/auth/logout', { method: 'POST', csrf: true }),
  me: (opts) => apiRequest('/api/auth/me', opts),
  session: (opts) => apiRequest('/api/auth/session', opts),
  forgotPassword: (email) =>
    apiRequest('/api/auth/forgot-password', { method: 'POST', body: { email } }),
  resetPassword: (payload) =>
    apiRequest('/api/auth/reset-password', { method: 'POST', body: payload }),
  getDashboardSummary: (opts) => apiRequest('/api/dashboard/summary', opts),
  deleteLoginAttempts: () =>
    apiRequest('/api/dashboard/login-attempts', { method: 'DELETE', csrf: true }),
  resetKeystroke: (payload) =>
    apiRequest('/api/dashboard/reset-keystroke', { method: 'POST', body: payload, csrf: true }),
  deleteAccount: (payload) =>
    apiRequest('/api/dashboard/account', { method: 'DELETE', body: payload, csrf: true }),

  // Private Profile Picture endpoints (/api/profile/avatar)
  getAvatar: (opts) => apiRequest('/api/profile/avatar', opts),
  uploadAvatar: async (blob, filename = 'avatar.webp') => {
    const formData = new FormData();
    formData.append('avatar', blob, filename);

    const headers = {
      'X-Device-Class': getDeviceInfo().deviceClass,
    };
    const token = readCsrfCookie();
    if (token) {
      headers['X-CSRF-Token'] = token;
    }

    let response;
    try {
      response = await fetch(`${API_URL}/api/profile/avatar`, {
        method: 'POST',
        headers,
        credentials: 'include',
        body: formData,
      });
    } catch (err) {
      throw {
        status: 0,
        code: 'NETWORK_ERROR',
        message: `Cannot reach MFBAS API (${API_URL}): ${err?.message || 'Network/CORS error'}`,
      };
    }

    const data = await response.json().catch(() => ({}));
    if (data.csrfToken) {
      setCsrfToken(data.csrfToken);
    }

    if (!response.ok) {
      throw {
        status: response.status,
        code: data.code || 'AVATAR_UPLOAD_FAILED',
        message: data.message || 'Unable to upload profile picture.',
        retryAfterSeconds: data.retryAfterSeconds,
      };
    }

    return data;
  },
  deleteAvatar: () => apiRequest('/api/profile/avatar', { method: 'DELETE', csrf: true }),

  // Owner-only Biometric Analytics endpoints (/api/analytics/*)
  getAnalyticsPerformance: (opts) => apiRequest('/api/analytics/performance', opts),
  getAnalyticsKeystrokeId: (opts) => apiRequest('/api/analytics/keystroke-id', opts),
  getAnalyticsTrend: (opts) => apiRequest('/api/analytics/trend', opts),

  // Server-Authoritative Security Lockdown APIs (/api/lockdown/*)
  getLockdownStatus: (idHint = '', opts = {}, kindHint = '') => {
    const params = new URLSearchParams();
    if (idHint) params.set('id', idHint);
    if (kindHint) params.set('kind', kindHint);
    const qs = params.toString();
    return apiRequest(qs ? `/api/lockdown/status?${qs}` : '/api/lockdown/status', opts);
  },
  previewLockdownDecision: (token, opts = {}) =>
    apiRequest(`/api/lockdown/decide?t=${encodeURIComponent(token || '')}&format=json`, opts),
  submitLockdownDecision: (token) =>
    apiRequest('/api/lockdown/decide', { method: 'POST', body: { token } }),
};
