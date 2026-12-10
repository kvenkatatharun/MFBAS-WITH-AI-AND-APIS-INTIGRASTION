import { useEffect, useState } from 'react';
import { Link, useNavigate, useSearchParams } from 'react-router-dom';
import { CheckCircle2, Loader2, Lock, ShieldAlert, ShieldCheck } from 'lucide-react';
import GlassCard from '../components/GlassCard';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import { primeSirenAudioContext } from '../hooks/useSiren';
import { authApi } from '../services/authApi';
import {
  activateLockdownFromResponse,
  clearLockdownLocal,
} from '../utils/lockdownStore';

/**
 * Link-Scanner-Safe Security Lockdown Decision Page (/lockdown/decide?t=<token>)
 * - GET only inspects token metadata (zero mutation when email scanners prefetch links)
 * - Confirm IT'S ME: clears lockdown across all tabs & redirects to fresh Login immediately
 * - Confirm NO, NOT ME: revokes sessions, extends lock to 5:00, and immediately activates
 *   the continuous-siren red LockdownScreen across all tabs so zero system actions work
 */
export default function LockdownDecidePage() {
  const [params] = useSearchParams();
  const navigate = useNavigate();
  const { clearLocalAuth } = useAuth();
  const { showToast } = useToast();
  const token = (params.get('t') || '').trim();

  const [loading, setLoading] = useState(true);
  const [submitting, setSubmitting] = useState(false);
  const [preview, setPreview] = useState(null);
  const [decisionResult, setDecisionResult] = useState(null);

  useEffect(() => {
    if (!token) {
      Promise.resolve().then(() => {
        setPreview({
          valid: false,
          message: 'Verification token is missing from this link.',
        });
        setLoading(false);
      });
      return undefined;
    }

    const controller = new AbortController();
    authApi
      .previewLockdownDecision(token, { signal: controller.signal })
      .then((res) => {
        if (!controller.signal.aborted) {
          setPreview(res);
          setLoading(false);
        }
      })
      .catch((err) => {
        if (!controller.signal.aborted) {
          setPreview({
            valid: false,
            message: err?.message || 'Unable to inspect verification link.',
          });
          setLoading(false);
        }
      });

    return () => controller.abort();
  }, [token]);

  const handleConfirmDecision = async () => {
    if (!token || submitting) return;
    const expectingNotMe = (preview?.action || '') === 'not_me';
    if (expectingNotMe) {
      // Unlock Web Audio cleanly inside this click gesture so the 5-min siren starts immediately
      primeSirenAudioContext();
    }

    setSubmitting(true);
    try {
      const res = await authApi.submitLockdownDecision(token);
      setDecisionResult(res);

      if (res.status === 'cleared_by_user') {
        clearLocalAuth();
        clearLockdownLocal('cleared_by_user');
        showToast('Security verified (IT’S ME). Countdown stopped — sign in on Login.', 'success');
        navigate('/auth/login?reset=1', { replace: true });
        return;
      }

      if (res.status === 'extended' || res.active) {
        clearLocalAuth();
        activateLockdownFromResponse(res);
        // Strip ?t= immediately so LockdownGate reveals full-screen LockdownScreen (5:00 + siren)
        navigate('/', { replace: true });
        return;
      }
    } catch (err) {
      setDecisionResult({
        error: true,
        message: err?.message || 'This security link is invalid, expired, or already used.',
      });
    } finally {
      setSubmitting(false);
    }
  };

  const activeInfo = decisionResult || preview;
  const isNotMe = (decisionResult?.action || preview?.action) === 'not_me';
  const showResetBtn =
    Boolean(decisionResult?.suggestResetPassword) ||
    Boolean(preview?.decidedBy === 'not_me') ||
    preview?.status === 'extended';

  return (
    <div className="flex min-h-screen items-center justify-center bg-[#07050D] px-4 py-10 text-[#F5F3FA]">
      <GlassCard variant="strong" interactive={false} className="w-full max-w-md p-6 sm:p-8">
        <div className="mb-4 flex items-center gap-3">
          <span className="flex h-10 w-10 items-center justify-center rounded-xl border border-[#B9A7E8]/40 bg-[#2A1B4E]/75">
            {isNotMe ? (
              <ShieldAlert className="h-5 w-5 text-[#E8B8C8]" aria-hidden="true" />
            ) : (
              <ShieldCheck className="h-5 w-5 text-[#B9A7E8]" aria-hidden="true" />
            )}
          </span>
          <div>
            <p className="text-[10px] font-semibold tracking-[0.18em] text-[#B9A7E8] uppercase">
              MFBAS Security Decision
            </p>
            <h1 className="font-heading text-xl font-bold text-[#F5F3FA]">
              Account Lockdown Check
            </h1>
          </div>
        </div>

        {loading ? (
          <div className="flex items-center gap-2.5 py-6 text-xs text-[#B9A7E8]">
            <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
            <span>Verifying security token...</span>
          </div>
        ) : (
          <div className="space-y-4">
            <p className="text-sm leading-relaxed text-[#E5DFF5]">
              {activeInfo?.message || 'Security status loaded.'}
            </p>

            {/* Show one-click POST confirmation only before first decision */}
            {!decisionResult && preview?.valid && (
              <button
                type="button"
                disabled={submitting}
                onClick={handleConfirmDecision}
                className={`glass-pill flex w-full items-center justify-center gap-2 py-3 text-xs font-bold tracking-wider uppercase disabled:opacity-50 ${
                  isNotMe
                    ? 'border-[#E39BB8]/60 bg-[#8E293D]/85 text-[#F5F3FA]'
                    : 'border-[#B9A7E8]/60 bg-[#6B4FBB]/80 text-[#F5F3FA]'
                }`}
              >
                {submitting ? (
                  <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
                ) : isNotMe ? (
                  <Lock className="h-4 w-4" aria-hidden="true" />
                ) : (
                  <CheckCircle2 className="h-4 w-4" aria-hidden="true" />
                )}
                <span>
                  {submitting
                    ? 'Processing Decision...'
                    : isNotMe
                      ? 'Confirm: No, Lock Account for 5 Minutes'
                      : "Confirm: Yes, It's Me (Unlock Account)"}
                </span>
              </button>
            )}

            {showResetBtn && (
              <Link
                to="/auth/login?forgot=1"
                className="glass-pill flex w-full items-center justify-center gap-2 border-[#E39BB8]/60 bg-[#8E293D]/75 py-2.5 text-xs font-bold tracking-wider text-[#F5F3FA] uppercase"
              >
                Reset my password
              </Link>
            )}

            {(!preview?.valid || decisionResult?.status === 'cleared_by_user') && !showResetBtn && (
              <Link
                to="/auth/login"
                className="glass-pill flex w-full items-center justify-center gap-2 border-[#B9A7E8]/45 py-2.5 text-xs font-semibold text-[#F5F3FA]"
              >
                Go to Login
              </Link>
            )}
          </div>
        )}
      </GlassCard>
    </div>
  );
}
