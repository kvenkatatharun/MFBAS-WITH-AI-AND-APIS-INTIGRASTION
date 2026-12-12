/**
 * MFBAS Multi-Account / Sub-Account API Client
 * Reuses shared apiRequest (httpOnly cookies + CSRF + X-Device-Class + JSON Accept headers)
 */
import { apiRequest } from './authApi';

export const accountsApi = {
  listSubAccounts: (opts = {}) => apiRequest('/api/accounts/sub', opts),
  createSubAccount: (payload) =>
    apiRequest('/api/accounts/sub', {
      method: 'POST',
      body: payload,
      csrf: true,
    }),
  deleteSubAccount: (subId, payload) =>
    apiRequest(`/api/accounts/sub/${encodeURIComponent(subId)}`, {
      method: 'DELETE',
      body: payload,
      csrf: true,
    }),
  switchSubAccount: (subId) =>
    apiRequest(`/api/accounts/sub/${encodeURIComponent(subId)}/switch`, {
      method: 'POST',
      csrf: true,
    }),
  returnToPrimary: () =>
    apiRequest('/api/accounts/return-primary', {
      method: 'POST',
      csrf: true,
    }),
};
