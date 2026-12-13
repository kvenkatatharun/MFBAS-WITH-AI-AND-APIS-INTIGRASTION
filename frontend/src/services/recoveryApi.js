/**
 * MFBAS Recovery Email (Backup Access) API Client
 * Strictly main accounts only (sub accounts receive 403 BACKUP_NOT_FOR_SUB_ACCOUNT).
 */
import { apiRequest } from './authApi';

export const recoveryApi = {
  getRecovery: (opts = {}) => apiRequest('/api/recovery', opts),
  requestBackup: (payload) =>
    apiRequest('/api/recovery/request', {
      method: 'POST',
      body: payload,
      csrf: true,
    }),
  verifyBackup: (code) =>
    apiRequest('/api/recovery/verify', {
      method: 'POST',
      body: { code },
      csrf: true,
    }),
  resendBackup: () =>
    apiRequest('/api/recovery/resend', {
      method: 'POST',
      csrf: true,
    }),
  cancelPending: () =>
    apiRequest('/api/recovery/cancel', {
      method: 'POST',
      csrf: true,
    }),
  requestRemoveBackup: (payload) =>
    apiRequest('/api/recovery/remove/request', {
      method: 'POST',
      body: payload,
      csrf: true,
    }),
  verifyRemoveBackup: (payload) =>
    apiRequest('/api/recovery/remove/verify', {
      method: 'POST',
      body: payload,
      csrf: true,
    }),
};
