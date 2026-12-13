import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState } from 'react';
import { authApi, setCsrfToken } from '../services/authApi';
import { supabase } from '../services/supabaseClient';
import { activateLockdownFromResponse } from '../utils/lockdownStore';
import { clearRiskStore, setRiskAccountId } from '../utils/riskStore';

const AuthContext = createContext(null);
const AVATAR_CACHE_TTL_MS = 255_000; // Proactive auto-refresh at 4m15s (before 5m expiry)

/**
 * Auth Session Context
 * - Optimistic <300ms logout: clears state & CSRF synchronously, fires keepalive in background
 * - Exposes isExitingAuth() ref check so ProtectedRoute does not race intentional sign-out/delete redirects
 * - Caches short-lived signed avatar URL in memory so Dashboard & Sidebar stay synced without duplicate fetches
 */
export function AuthProvider({ children }) {
  const [user, setUser] = useState(null);
  const [loading, setLoading] = useState(true);
  const [exitingAuth, setExitingAuth] = useState(false);
  const [avatarState, setAvatarState] = useState({
    userId: null,
    url: null,
    loaded: false,
    fetchedAt: 0,
  });
  const exitTimerRef = useRef(0);

  const userId = user?.id || null;
  const userAvatarPath = user?.avatarPath;

  // Keep single background Risk Engine poller synced strictly to the active authenticated account
  useEffect(() => {
    setRiskAccountId(userId);
  }, [userId]);

  const refreshAuth = useCallback(async () => {
    try {
      const res = await authApi.session();
      if (!res.authenticated && res.lockdown?.active) {
        setUser(null);
        setCsrfToken('');
        activateLockdownFromResponse(res.lockdown);
        return null;
      }
      setExitingAuth(false);
      setUser(res.authenticated ? res.user || null : null);
      if (res.csrfToken) setCsrfToken(res.csrfToken);
      return res.authenticated ? res.user || null : null;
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
      .session({ signal: controller.signal })
      .then((res) => {
        if (!res.authenticated && res.lockdown?.active) {
          setUser(null);
          setCsrfToken('');
          activateLockdownFromResponse(res.lockdown);
          return;
        }
        setUser(res.authenticated ? res.user || null : null);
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

  // Fetch short-lived signed avatar URL (cached for 4.5 min per user in memory)
  const refreshAvatarUrl = useCallback(
    async (force = false) => {
      if (!userId) {
        setAvatarState({ userId: null, url: null, loaded: true, fetchedAt: 0 });
        return null;
      }

      if (!force && userAvatarPath === null) {
        setAvatarState({ userId, url: null, loaded: true, fetchedAt: Date.now() });
        return null;
      }

      if (
        !force &&
        avatarState.userId === userId &&
        avatarState.loaded &&
        Date.now() - avatarState.fetchedAt < AVATAR_CACHE_TTL_MS
      ) {
        return avatarState.url;
      }

      try {
        const res = await authApi.getAvatar();
        const url = res?.hasAvatar && res?.signedUrl ? res.signedUrl : null;
        setAvatarState({ userId, url, loaded: true, fetchedAt: Date.now() });
        return url;
      } catch {
        setAvatarState((prev) => ({
          userId,
          url: prev.userId === userId ? prev.url : null,
          loaded: true,
          fetchedAt: Date.now(),
        }));
        return null;
      }
    },
    [avatarState.fetchedAt, avatarState.loaded, avatarState.url, avatarState.userId, userAvatarPath, userId]
  );

  useEffect(() => {
    if (!userId || userAvatarPath === null) {
      return undefined;
    }

    if (
      avatarState.userId === userId &&
      avatarState.loaded &&
      Date.now() - avatarState.fetchedAt < AVATAR_CACHE_TTL_MS
    ) {
      return undefined;
    }

    const controller = new AbortController();
    authApi
      .getAvatar({ signal: controller.signal })
      .then((res) => {
        if (controller.signal.aborted) return;
        const url = res?.hasAvatar && res?.signedUrl ? res.signedUrl : null;
        setAvatarState({ userId, url, loaded: true, fetchedAt: Date.now() });
      })
      .catch(() => {
        if (!controller.signal.aborted) {
          setAvatarState((prev) => ({
            userId,
            url: prev.userId === userId ? prev.url : null,
            loaded: true,
            fetchedAt: Date.now(),
          }));
        }
      });

    return () => controller.abort();
  }, [avatarState.fetchedAt, avatarState.loaded, avatarState.userId, userAvatarPath, userId]);

  // Schedule automatic signed-URL renewal before 5-minute TTL expires while user keeps an avatar
  useEffect(() => {
    if (!userId || !userAvatarPath) return undefined;
    const timer = window.setTimeout(() => {
      refreshAvatarUrl(true);
    }, AVATAR_CACHE_TTL_MS);
    return () => window.clearTimeout(timer);
  }, [avatarState.fetchedAt, refreshAvatarUrl, userAvatarPath, userId]);

  const avatarUrl =
    userId && userAvatarPath !== null && avatarState.userId === userId ? avatarState.url : null;
  const avatarLoaded = !userId
    ? false
    : userAvatarPath === null
      ? true
      : avatarState.userId === userId && avatarState.loaded;

  // Synchronous local cache/session state reset used by optimistic logout & delete account
  const clearLocalAuth = useCallback(() => {
    clearRiskStore();
    setExitingAuth(true);
    setUser(null);
    setAvatarState({ userId: null, url: null, loaded: false, fetchedAt: 0 });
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

  const setAvatarPreviewUrl = useCallback(
    (signedUrl) => {
      const url = signedUrl || null;
      setAvatarState({
        userId,
        url,
        loaded: true,
        fetchedAt: Date.now(),
      });
    },
    [userId]
  );

  const clearAvatarUrl = useCallback(() => {
    setAvatarState({
      userId,
      url: null,
      loaded: true,
      fetchedAt: Date.now(),
    });
  }, [userId]);

  const value = useMemo(
    () => ({
      user,
      loading,
      exitingAuth,
      isAuthenticated: Boolean(user),
      avatarUrl,
      avatarLoaded,
      setUser: setAuthenticatedUser,
      refreshAuth,
      refreshAvatarUrl,
      setAvatarPreviewUrl,
      clearAvatarUrl,
      clearLocalAuth,
      logout,
    }),
    [
      avatarLoaded,
      avatarUrl,
      clearAvatarUrl,
      clearLocalAuth,
      exitingAuth,
      loading,
      logout,
      refreshAuth,
      refreshAvatarUrl,
      setAuthenticatedUser,
      setAvatarPreviewUrl,
      user,
    ]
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
