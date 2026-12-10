import { useEffect, useRef } from 'react';
import { Navigate, useLocation } from 'react-router-dom';
import { Shield } from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';

/**
 * Protected Route Guard for /auth/dashboard
 * - Verifies valid backend session via AuthContext (GET /api/auth/me)
 * - Preserves internal ?next=/auth/dashboard redirect after login from security email links
 * - Redirects cleanly to "/" without spurious lock toast during intentional logout / account delete
 */
export default function ProtectedRoute({ children }) {
  const { isAuthenticated, loading, exitingAuth } = useAuth();
  const { showToast } = useToast();
  const location = useLocation();
  const notifiedRef = useRef(false);

  useEffect(() => {
    if (!loading && !isAuthenticated && !exitingAuth && !notifiedRef.current) {
      notifiedRef.current = true;
      showToast('Login and pass MFBAS verification to unlock', 'info');
    }
  }, [exitingAuth, isAuthenticated, loading, showToast]);

  if (loading) {
    return (
      <div className="glass glass-strong flex items-center justify-center gap-3 p-8 text-sm text-[#F5F3FA]">
        <Shield className="h-4 w-4 animate-pulse text-[#B9A7E8]" aria-hidden="true" />
        <span className="font-heading text-xs tracking-[0.12em] uppercase">
          Verifying MFBAS session...
        </span>
      </div>
    );
  }

  if (!isAuthenticated) {
    if (exitingAuth) {
      return <Navigate to="/" replace />;
    }
    const nextParam = encodeURIComponent(location.pathname || '/auth/dashboard');
    return <Navigate to={`/auth/login?next=${nextParam}`} replace />;
  }

  return children;
}
