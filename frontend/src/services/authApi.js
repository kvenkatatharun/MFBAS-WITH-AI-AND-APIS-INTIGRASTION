/**
 * MFBAS Backend Auth & Dashboard API Client
 * Communicates with Flask API Gateway using httpOnly cookies + CSRF double-submit header.
 */

const API_URL = (import.meta.env.VITE_API_URL || 'http://localhost:5001').replace(/\/+$/, '');

let memoryCsrfToken = '';

export function setCsrfToken(token) {
  if (token) memoryCsrfToken = token;
}

function readCsrfCookie() {
  if (memoryCsrfToken) return memoryCsrfToken;
  if (typeof document === 'undefined') return '';
  const match = document.cookie.match(/(?:^|;\s*)mfbas_csrf=([^;]+)/);
  return match ? decodeURIComponent(match[1]) : '';
}

async function apiRequest(path, { method = 'GET', body, csrf = false } = {}) {
  const headers = { 'Content-Type': 'application/json' };
  if (csrf) {
    const token = readCsrfCookie();
    if (token) headers['X-CSRF-Token'] = token;
  }

  let response;
  try {
    response = await fetch(`${API_URL}${path}`, {
      method,
      headers,
      credentials: 'include',
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
  } catch {
    throw {
      status: 0,
      code: 'NETWORK_ERROR',
      message: 'Cannot reach MFBAS authentication server. Check that Flask is running.',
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
    };
  }

  return data;
}

export const authApi = {
  getChallenge: () => apiRequest('/api/auth/challenge'),
  register: (payload) => apiRequest('/api/auth/register', { method: 'POST', body: payload }),
  login: (payload) => apiRequest('/api/auth/login', { method: 'POST', body: payload }),
  logout: () => apiRequest('/api/auth/logout', { method: 'POST', csrf: true }),
  me: () => apiRequest('/api/auth/me'),
  forgotPassword: (email) =>
    apiRequest('/api/auth/forgot-password', { method: 'POST', body: { email } }),
  resetPassword: (payload) =>
    apiRequest('/api/auth/reset-password', { method: 'POST', body: payload }),
  getDashboardSummary: () => apiRequest('/api/dashboard/summary'),
  resetKeystroke: (payload) =>
    apiRequest('/api/dashboard/reset-keystroke', { method: 'POST', body: payload, csrf: true }),
  deleteAccount: (payload) =>
    apiRequest('/api/dashboard/account', { method: 'DELETE', body: payload, csrf: true }),
};
