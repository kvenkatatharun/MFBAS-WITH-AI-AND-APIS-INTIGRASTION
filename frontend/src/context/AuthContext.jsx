import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState } from 'react';
import { authApi, setCsrfToken } from '../services/authApi';
import { supabase } from '../services/supabaseClient';

const AuthContext = createContext(null);

/**
 * Auth Session Context
 * - Optimistic <300ms logout: clears state & CSRF synchronously, fires keepalive in background
 * - Exposes isExitingAuth() ref check so ProtectedRoute does not race intentional sign-out/delete redirects
 */
export function AuthProvider({ children }) {
  const [user, setUser] = useState(null);
  const [loading, setLoading] = useState(true);
  const [exitingAuth, setExitingAuth] = useState(false);
  const exitTimerRef = useRef(0);

  const refreshAuth = useCallback(async () => {
    try {
      const res = await authApi.me();
      setExitingAuth(false);
      setUser(res.user || null);
      if (res.csrfToken) setCsrfToken(res.csrfToken);
      return res.user || null;
    } catch {
      setUser(null);
      return null;
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    authApi
      .me({ signal: controller.signal })
      .then((res) => {
        setUser(res.user || null);
        if (res.csrfToken) setCsrfToken(res.csrfToken);
      })
      .catch(() => {
        if (!controller.signal.aborted) setUser(null);
      })
      .finally(() => {
        if (!controller.signal.aborted) setLoading(false);
      });
    return () => {
      controller.abort();
      if (exitTimerRef.current) window.clearTimeout(exitTimerRef.current);
    };
  }, []);

  // Synchronous local cache/session state reset used by optimistic logout & delete account
  const clearLocalAuth = useCallback(() => {
    setExitingAuth(true);
    setUser(null);
    setCsrfToken('');
    supabase?.auth.signOut({ scope: 'local' }).catch(() => {});
    if (exitTimerRef.current) window.clearTimeout(exitTimerRef.current);
    exitTimerRef.current = window.setTimeout(() => {
      setExitingAuth(false);
    }, 600);
  }, []);

  // Optimistic non-blocking logout (<300ms target): clear UI first, flush server in background
  const logout = useCallback(() => {
    clearLocalAuth();
    authApi.logoutKeepalive();
  }, [clearLocalAuth]);

  const setAuthenticatedUser = useCallback((nextUser) => {
    if (nextUser) setExitingAuth(false);
    setUser(nextUser);
  }, []);

  const value = useMemo(
    () => ({
      user,
      loading,
      exitingAuth,
      isAuthenticated: Boolean(user),
      setUser: setAuthenticatedUser,
      refreshAuth,
      clearLocalAuth,
      logout,
    }),
    [clearLocalAuth, exitingAuth, loading, logout, refreshAuth, setAuthenticatedUser, user]
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

// eslint-disable-next-line react-refresh/only-export-components
export function useAuth() {
  const ctx = useContext(AuthContext);
  if (!ctx) {
    throw new Error('useAuth must be used within AuthProvider');
  }
  return ctx;
}
