import { useCallback, useMemo, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import { accountsApi } from '../services/accountsApi';

/**
 * Shared Dashboard Chrome Hook for Dashboard, File Vault, and ABAC Policy Engine views.
 * Keeps optimistic <300ms logout and primary-account return handling identical everywhere.
 */
export function useDashboardChrome() {
  const navigate = useNavigate();
  const { user, avatarUrl, logout, setUser } = useAuth();
  const { showToast } = useToast();
  const [returningPrimary, setReturningPrimary] = useState(false);

  const handleLogout = useCallback(() => {
    logout();
    showToast('Signed out', 'info');
    navigate('/auth/login', { replace: true });
  }, [logout, navigate, showToast]);

  const handleReturnPrimary = useCallback(async () => {
    if (returningPrimary) return;
    setReturningPrimary(true);
    try {
      const res = await accountsApi.returnToPrimary();
      if (res?.user) {
        setUser(res.user);
      }
      showToast(res?.message || 'Returned to primary account.', 'success');
      navigate('/auth/dashboard', { replace: true });
    } catch (err) {
      showToast(err?.message || 'Could not return to primary account.', 'error');
    } finally {
      setReturningPrimary(false);
    }
  }, [navigate, returningPrimary, setUser, showToast]);

  const authMethodLabel = useMemo(() => {
    const raw = user?.authMethod || 'keystroke';
    return raw === 'otp_zen' ? 'Method: OTP ZEN' : 'Method: Keystroke';
  }, [user?.authMethod]);

  return {
    user,
    avatarUrl,
    authMethodLabel,
    switchedFromPrimary: Boolean(user?.switchedFromPrimary),
    subSlot: user?.subSlot ?? null,
    returningPrimary,
    handleLogout,
    handleReturnPrimary,
  };
}
