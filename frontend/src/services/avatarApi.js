/**
 * MFBAS Private Avatar & Profile Edit API Client
 * - Uploads avatars strictly via FormData + fetch (credentials: 'include', X-CSRF-Token,
 *   NO manual Content-Type header so browser sets multipart boundary accurately)
 * - Logs dev timing breakdowns and surfaces dev error details cleanly
 */
import { API_URL, apiRequest, readCsrfCookie, setCsrfToken } from './authApi';
import { getDeviceInfo } from '../utils/device';

export async function fetchAvatarSignedUrl(opts) {
  return apiRequest('/api/profile/avatar', opts);
}

export async function uploadAvatarFile(blob, filename = 'avatar.webp') {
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

  if (import.meta.env.DEV && data.timings) {
    console.info('[MFBAS] Avatar upload timings (ms):', data.timings);
  }

  if (!response.ok) {
    const devSuffix =
      import.meta.env.DEV && data.debugDetail ? ` [${data.code}: ${data.debugDetail}]` : '';
    throw {
      status: response.status,
      code: data.code || 'STORAGE_ERROR',
      message: `${data.message || 'Unable to upload profile picture.'}${devSuffix}`,
      retryAfterSeconds: data.retryAfterSeconds,
    };
  }

  return data;
}

export async function deleteAvatarFile() {
  return apiRequest('/api/profile/avatar', { method: 'DELETE', csrf: true });
}

export async function patchProfile(payload) {
  return apiRequest('/api/profile', { method: 'PATCH', body: payload, csrf: true });
}

export async function changeProfilePassword(payload) {
  return apiRequest('/api/profile/password', { method: 'POST', body: payload, csrf: true });
}

export async function requestEmailChangeOtp(newEmail) {
  return apiRequest('/api/profile/email/request-otp', {
    method: 'POST',
    body: { newEmail },
    csrf: true,
  });
}

export async function confirmEmailChangeOtp({ newEmail, code }) {
  return apiRequest('/api/profile/email/confirm', {
    method: 'POST',
    body: { newEmail, code },
    csrf: true,
  });
}
