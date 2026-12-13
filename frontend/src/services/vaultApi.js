/**
 * MFBAS File Vault & ABAC Policy Engine Frontend API Client
 * Reuses apiRequest / httpOnly cookies / CSRF token / X-Device-Class invariants.
 */
import { API_URL, apiRequest, readCsrfCookie } from './authApi';
import { getDeviceInfo } from '../utils/device';

const inFlightDownloads = new Map();

function parseContentDispositionFilename(headerVal, fallback) {
  if (!headerVal) return fallback;
  const utfMatch = headerVal.match(/filename\*\s*=\s*UTF-8''([^;\r\n]+)/i);
  if (utfMatch?.[1]) {
    try {
      return decodeURIComponent(utfMatch[1].trim().replace(/^["']|["']$/g, ''));
    } catch {
      // Fall through to plain filename
    }
  }
  const plainMatch = headerVal.match(/filename\s*=\s*"([^"]+)"|filename\s*=\s*([^;\r\n]+)/i);
  const raw = (plainMatch?.[1] || plainMatch?.[2] || '').trim();
  return raw || fallback;
}

export const vaultApi = {
  getVaultStats({ refresh = false, signal } = {}) {
    const qs = refresh ? '?refresh=1' : '';
    return apiRequest(`/api/files/stats${qs}`, { signal });
  },

  listVaultFiles(
    { category = 'all', q = '', sort = 'date_desc', page = 1, limit = 20, refresh = false } = {},
    { signal } = {}
  ) {
    const params = new URLSearchParams({
      category: String(category || 'all'),
      sort: String(sort || 'date_desc'),
      page: String(page),
      limit: String(limit),
    });
    if (q) params.set('q', q);
    if (refresh) params.set('refresh', '1');
    return apiRequest(`/api/files?${params.toString()}`, { signal });
  },

  getFileDetail(fileId, { signal } = {}) {
    return apiRequest(`/api/files/${encodeURIComponent(fileId)}`, { signal });
  },

  getPreviewUrl(fileId) {
    return `${API_URL}/api/files/${encodeURIComponent(fileId)}?preview=1`;
  },

  async fetchPreviewText(fileId, { signal } = {}) {
    const resp = await fetch(`${API_URL}/api/files/${encodeURIComponent(fileId)}?preview=1`, {
      credentials: 'include',
      headers: { 'X-Device-Class': getDeviceInfo().deviceClass },
      signal,
    });
    if (!resp.ok) {
      throw new Error('Could not load text preview safely.');
    }
    return resp.text();
  },

  /**
   * Streams authorized binary download directly via Flask authenticated endpoint so browsers
   * preserve exact binary bytes, MIME type, and original filename/extension without cross-origin URL issues.
   */
  async downloadFile(fileId, fallbackName = 'vault-file') {
    if (inFlightDownloads.has(fileId)) {
      return inFlightDownloads.get(fileId);
    }

    const jobPromise = (async () => {
      let resp;
      try {
        resp = await fetch(`${API_URL}/api/files/${encodeURIComponent(fileId)}/download`, {
          credentials: 'include',
          headers: { 'X-Device-Class': getDeviceInfo().deviceClass },
        });
      } catch (err) {
        throw {
          status: 0,
          code: 'NETWORK_ERROR',
          message: `Cannot reach MFBAS API (${API_URL}): ${err?.message || 'Network/CORS error'}`,
        };
      }

      if (!resp.ok) {
        let msg = 'Download failed.';
        let code = 'DOWNLOAD_FAILED';
        let errData = {};
        try {
          errData = await resp.json();
          msg = errData.message || msg;
          code = errData.code || code;
        } catch {
          // Ignore non-JSON failure body
        }
        if (resp.status === 423 && errData?.locked_until && typeof window !== 'undefined') {
          window.dispatchEvent(new CustomEvent('mfbas:lockdown-423', { detail: errData }));
        }
        throw { status: resp.status, code, message: msg };
      }

      const blob = await resp.blob();
      if (!blob || blob.size === 0) {
        throw { status: 500, code: 'EMPTY_DOWNLOAD', message: 'Downloaded file was empty.' };
      }

      const resolvedName = parseContentDispositionFilename(
        resp.headers.get('Content-Disposition'),
        fallbackName
      );
      const objUrl = URL.createObjectURL(blob);
      const anchor = document.createElement('a');
      anchor.style.display = 'none';
      anchor.href = objUrl;
      anchor.download = resolvedName;
      document.body.appendChild(anchor);
      anchor.click();
      anchor.remove();
      setTimeout(() => URL.revokeObjectURL(objUrl), 2500);
      return { filename: resolvedName, size: blob.size };
    })().finally(() => {
      inFlightDownloads.delete(fileId);
    });

    inFlightDownloads.set(fileId, jobPromise);
    return jobPromise;
  },

  deleteFile(fileId) {
    return apiRequest(`/api/files/${encodeURIComponent(fileId)}`, {
      method: 'DELETE',
      csrf: true,
    });
  },

  deleteScanRecord(scanId) {
    return apiRequest(`/api/security/scans/${encodeURIComponent(scanId)}`, {
      method: 'DELETE',
      csrf: true,
    });
  },

  deleteAllScanRecords() {
    return apiRequest('/api/security/scans', {
      method: 'DELETE',
      csrf: true,
    });
  },

  importFiles(fileList, onUploadProgress) {
    return new Promise((resolve, reject) => {
      const formData = new FormData();
      Array.from(fileList || []).forEach((file) => {
        formData.append('files', file, file.name);
      });

      const xhr = new XMLHttpRequest();
      xhr.open('POST', `${API_URL}/api/files/import`, true);
      xhr.withCredentials = true;
      xhr.setRequestHeader('X-Device-Class', getDeviceInfo().deviceClass);
      const csrfToken = readCsrfCookie();
      if (csrfToken) {
        xhr.setRequestHeader('X-CSRF-Token', csrfToken);
      }

      if (xhr.upload && typeof onUploadProgress === 'function') {
        xhr.upload.onprogress = (ev) => {
          if (ev.lengthComputable && ev.total > 0) {
            onUploadProgress(Math.min(100, Math.round((ev.loaded / ev.total) * 100)));
          }
        };
      }

      xhr.onload = () => {
        let data;
        try {
          data = JSON.parse(xhr.responseText || '{}');
        } catch {
          data = {};
        }
        if (xhr.status >= 200 && xhr.status < 300) {
          resolve(data);
        } else {
          if (xhr.status === 423 && data?.locked_until && typeof window !== 'undefined') {
            window.dispatchEvent(new CustomEvent('mfbas:lockdown-423', { detail: data }));
          }
          reject({
            status: xhr.status,
            code: data.code || 'IMPORT_FAILED',
            message: data.message || 'Could not stage uploaded files.',
          });
        }
      };

      xhr.onerror = () => {
        reject({
          status: 0,
          code: 'NETWORK_ERROR',
          message: `Cannot reach MFBAS API (${API_URL}) during staging upload.`,
        });
      };

      xhr.send(formData);
    });
  },

  getImportStatus(jobId, { signal } = {}) {
    return apiRequest(`/api/files/import/${encodeURIComponent(jobId)}/status`, { signal });
  },

  commitImport(jobId, scanIds = []) {
    return apiRequest(`/api/files/import/${encodeURIComponent(jobId)}/commit`, {
      method: 'POST',
      csrf: true,
      body: { scanIds },
    });
  },

  listAbacPolicies({ refresh = false, includeOverview = false, signal } = {}) {
    const params = new URLSearchParams();
    if (refresh) params.set('refresh', '1');
    if (includeOverview) params.set('include', 'overview');
    const qs = params.toString();
    return apiRequest(`/api/abac/policies${qs ? `?${qs}` : ''}`, { signal });
  },

  getAbacPolicyDetail(policyKey, { signal } = {}) {
    return apiRequest(`/api/abac/policies/${encodeURIComponent(policyKey)}`, { signal });
  },

  evaluateAbac(payload) {
    return apiRequest('/api/abac/evaluate', {
      method: 'POST',
      csrf: true,
      body: payload,
    });
  },

  getScanDetail(scanId, { signal } = {}) {
    return apiRequest(`/api/security/scans/${encodeURIComponent(scanId)}`, { signal });
  },

  getRiskSummary({
    refresh = false,
    sinceVersion = null,
    source = '',
    severity = '',
    range = '',
    q = '',
    page = 1,
    limit = 15,
    filtered = false,
    signal,
  } = {}) {
    const params = new URLSearchParams();
    if (refresh) params.set('refresh', '1');
    if (sinceVersion !== null && sinceVersion !== undefined) {
      params.set('sinceVersion', String(sinceVersion));
    }
    if (source && source !== 'all') params.set('source', source);
    if (severity && severity !== 'all') params.set('severity', severity);
    if (range && range !== 'all') params.set('range', range);
    if (q) params.set('q', q);
    if (page > 1) params.set('page', String(page));
    if (limit !== 15) params.set('limit', String(limit));
    if (filtered) params.set('filtered', '1');
    const qs = params.toString();
    return apiRequest(qs ? `/api/risk/summary?${qs}` : '/api/risk/summary', { signal });
  },

  getRiskContext({ signal } = {}) {
    return apiRequest('/api/risk/context', { signal });
  },

  explainRisk({ refresh = false, signal } = {}) {
    return apiRequest('/api/risk/explain', {
      method: 'POST',
      csrf: true,
      body: { refresh },
      signal,
    });
  },

  getAdminRiskOverview({ signal } = {}) {
    return apiRequest('/api/risk/admin/overview', { signal });
  },

  testRiskEmail({ sendTest = true, signal } = {}) {
    return apiRequest('/api/risk/mail-test', {
      method: 'POST',
      csrf: true,
      body: { sendTest },
      signal,
    });
  },
};
