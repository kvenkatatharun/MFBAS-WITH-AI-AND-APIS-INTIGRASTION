/**
 * MFBAS Backend Auth & Dashboard API Client
 * Uses httpOnly cookies + CSRF double-submit header, AbortSignal cancellation,
 * and fire-and-forget keepalive logout for instant (<300ms) UI sign out.
 */

const API_URL = (import.meta.env.VITE_API_URL || 'http://localhost:5001').replace(/\/+$/, '');

let memoryCsrfToken = '';

export function setCsrfToken(token) {
  memoryCsrfToken = token || '';
}

function readCsrfCookie() {
  if (memoryCsrfToken) return memoryCsrfToken;
  if (typeof document === 'undefined') return '';
  const match = document.cookie.match(/(?:^|;\s*)mfbas_csrf=([^;]+)/);
  return match ? decodeURIComponent(match[1]) : '';
}

async function apiRequest(path, { method = 'GET', body, csrf = false, signal } = {}) {
  const headers = { 'Content-Type': 'application/json' };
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
    throw {
      status: response.status,
      code: data.code || 'REQUEST_FAILED',
      message: data.message || 'Authentication request failed.',
      enrolledWpm: data.enrolledWpm,
      remainingAttempts: data.remainingAttempts,
      retryAfterSeconds: data.retryAfterSeconds,
      codeInvalidated: data.codeInvalidated,
    };
  }

  return data;
}

export const authApi = {
  getChallenge: () => apiRequest('/api/auth/challenge'),
  register: (payload) => apiRequest('/api/auth/register', { method: 'POST', body: payload }),
  login: (payload) => apiRequest('/api/auth/login', { method: 'POST', body: payload }),
  // OTP ZEN second authentication gateway endpoints
  otpRequest: (payload) =>
    apiRequest('/api/auth/otp/request', { method: 'POST', body: payload }),
  otpVerify: (payload) =>
    apiRequest('/api/auth/otp/verify', { method: 'POST', body: payload }),
  otpResend: (payload) =>
    apiRequest('/api/auth/otp/resend', { method: 'POST', body: payload }),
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
  forgotPassword: (email) =>
    apiRequest('/api/auth/forgot-password', { method: 'POST', body: { email } }),
  resetPassword: (payload) =>
    apiRequest('/api/auth/reset-password', { method: 'POST', body: payload }),
  getDashboardSummary: (opts) => apiRequest('/api/dashboard/summary', opts),
  resetKeystroke: (payload) =>
    apiRequest('/api/dashboard/reset-keystroke', { method: 'POST', body: payload, csrf: true }),
  deleteAccount: (payload) =>
    apiRequest('/api/dashboard/account', { method: 'DELETE', body: payload, csrf: true }),
};
