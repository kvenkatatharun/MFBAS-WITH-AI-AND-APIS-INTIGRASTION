import { Suspense, lazy, useMemo, useState } from 'react';
import { Link, useNavigate, useSearchParams } from 'react-router-dom';
import { ArrowLeft, Eye, EyeOff, KeyRound } from 'lucide-react';
import { WebGLFallbackBackground } from '../components/CanvasErrorBoundary';
import CustomCursor from '../components/CustomCursor';
import GlassCard from '../components/GlassCard';
import { evaluatePasswordStrength } from '../config/rules';
import { useToast } from '../context/ToastContext';
import useIsMobile from '../hooks/useIsMobile';
import useMouse from '../hooks/useMouse';
import { authApi } from '../services/authApi';

const AuthScene3D = lazy(() => import('../components/AuthScene3D'));

/**
 * Password Reset Landing Page (/reset-password?token=...)
 */
export default function ResetPassword() {
  const [searchParams] = useSearchParams();
  const navigate = useNavigate();
  const { showToast } = useToast();
  const { isTouch, prefersReducedMotion } = useIsMobile();
  const mouseRef = useMouse({ disabled: isTouch || prefersReducedMotion });

  const token = searchParams.get('token') || '';
  const [password, setPassword] = useState('');
  const [confirm, setConfirm] = useState('');
  const [showPw, setShowPw] = useState(false);
  const [submitting, setSubmitting] = useState(false);

  const strength = useMemo(() => evaluatePasswordStrength(password), [password]);

  const handleSubmit = async (event) => {
    event.preventDefault();
    if (!token) {
      showToast('Missing reset token in link.', 'error');
      return;
    }
    if (!strength.valid) {
      showToast('Password needs min 8 chars with uppercase, lowercase, and a number.', 'error');
      return;
    }
    if (password !== confirm) {
      showToast('Passwords do not match.', 'error');
      return;
    }

    setSubmitting(true);
    try {
      const res = await authApi.resetPassword({ token, password });
      showToast(res.message, 'success');
      navigate('/auth/login');
    } catch (err) {
      showToast(err.message || 'Reset link is invalid or expired.', 'error');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="relative flex min-h-screen items-center justify-center bg-[#07050D] px-4 py-12 text-[#F5F3FA]">
      <Suspense fallback={<WebGLFallbackBackground />}>
        <AuthScene3D mouseRef={mouseRef} />
      </Suspense>
      <CustomCursor />

      <div className="perspective-stage relative z-10 w-full max-w-md">
        <Link
          to="/auth/login"
          className="glass-pill mb-4 inline-flex items-center gap-2 px-3.5 py-1.5 text-xs text-[#B9A7E8] hover:text-[#F5F3FA]"
        >
          <ArrowLeft className="h-3.5 w-3.5" aria-hidden="true" />
          <span>Back to Login</span>
        </Link>

        <GlassCard variant="strong" hoverScale={1.04} maxTilt={3} className="p-6 sm:p-8">
          <div className="mb-5">
            <span className="glass-pill mb-2 inline-flex items-center gap-1.5 px-3 py-1 text-[11px] font-medium text-[#B9A7E8] uppercase">
              <KeyRound className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Account Recovery</span>
            </span>
            <h1 className="font-heading text-2xl font-bold text-[#F5F3FA]">
              Create New Password
            </h1>
            <p className="mt-1 text-xs text-[#B9A7E8]/80">
              After saving, sign in with your new password and enrolled keystroke pattern.
            </p>
          </div>

          <form onSubmit={handleSubmit} className="space-y-4">
            <div>
              <label htmlFor="rp-pw" className="mb-1.5 block text-xs font-medium text-[#B9A7E8]">
                New Password
              </label>
              <div className="relative">
                <input
                  id="rp-pw"
                  type={showPw ? 'text' : 'password'}
                  required
                  minLength={8}
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="Min 8 chars, upper, lower & number"
                  className="w-full rounded-xl border border-white/15 bg-[#07050D]/70 px-3.5 py-2.5 pr-11 text-sm text-[#F5F3FA] focus:border-[#B9A7E8]/60 focus:outline-none"
                />
                <button
                  type="button"
                  aria-label={showPw ? 'Hide password' : 'Show password'}
                  onClick={() => setShowPw((s) => !s)}
                  className="absolute inset-y-0 right-2 flex items-center px-2 text-[#B9A7E8]"
                >
                  {showPw ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                </button>
              </div>
              <div className="mt-2 flex items-center gap-2">
                <div className="grid flex-1 grid-cols-4 gap-1.5">
                  {[1, 2, 3, 4].map((seg) => (
                    <div
                      key={seg}
                      className="h-1.5 rounded-full"
                      style={{
                        backgroundColor:
                          strength.score >= seg
                            ? strength.score <= 2
                              ? '#C4738E'
                              : '#B9A7E8'
                            : 'rgba(255,255,255,0.1)',
                      }}
                    />
                  ))}
                </div>
                <span className="text-[11px] text-[#B9A7E8]">{strength.label}</span>
              </div>
            </div>

            <div>
              <label htmlFor="rp-confirm" className="mb-1.5 block text-xs font-medium text-[#B9A7E8]">
                Confirm Password
              </label>
              <input
                id="rp-confirm"
                type={showPw ? 'text' : 'password'}
                required
                value={confirm}
                onChange={(e) => setConfirm(e.target.value)}
                placeholder="Re-enter new password"
                className="w-full rounded-xl border border-white/15 bg-[#07050D]/70 px-3.5 py-2.5 text-sm text-[#F5F3FA] focus:border-[#B9A7E8]/60 focus:outline-none"
              />
            </div>

            <button
              type="submit"
              disabled={submitting || !token}
              className="glass-pill w-full border-[#B9A7E8]/50 bg-[#6B4FBB]/55 py-3 font-heading text-xs font-semibold tracking-wider text-[#F5F3FA] uppercase disabled:opacity-45"
            >
              {submitting ? 'Updating Password...' : 'Save New Password'}
            </button>
          </form>
        </GlassCard>
      </div>
    </div>
  );
}
