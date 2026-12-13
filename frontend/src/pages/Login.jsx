import { useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react';
import { Link, useNavigate, useSearchParams } from 'react-router-dom';
import { AnimatePresence, motion, useReducedMotion } from 'framer-motion';
import { Eye, EyeOff, KeyRound, LogIn, Mail, Sparkles, X } from 'lucide-react';
import GatewaySwitch from '../components/GatewaySwitch';
import GlassCard from '../components/GlassCard';
import KeystrokePhraseBox from '../components/KeystrokePhraseBox';
import OtpZenPanel from '../components/OtpZenPanel';
import {
  getAllowedLoginRange,
  getSafeRedirectTarget,
  lookupKnownTier,
  saveKnownTier,
} from '../config/rules';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import useKeystroke from '../hooks/useKeystroke';
import { primeSirenAudioContext } from '../hooks/useSiren';
import { authApi } from '../services/authApi';
import { triggerDeviceNotice, useDeviceCapability } from '../utils/device';
import { activateLockdownFromResponse, preloadLockdownUi } from '../utils/lockdownStore';

const KEYSTROKE_RETRY_CODES = new Set([
  'PATTERN_MISMATCH',
  'TOO_SLOW',
  'BELOW_MFBAS',
  'PHRASE_MISMATCH',
  'INVALID_KEYSTROKES',
  'TIER_SPEED_MISMATCH',
  'INVALID_CHALLENGE',
]);

const FRIENDLY_FALLBACKS = {
  PATTERN_MISMATCH: 'Almost there. Type naturally and try again.',
  TOO_SLOW: 'Try a bit faster, you can do it.',
  BELOW_MFBAS: 'A little faster and you are in.',
};

/**
 * Biometric + Credential Login Page (/auth/login)
 * - Displays user's locked band and grace range live on the speed bar
 * - Preserves username and password on keystroke errors; clears & refocuses only typing box
 * - Surfaces gentle tip after 3 consecutive PATTERN_MISMATCH attempts
 */
export default function Login({ initialForgot = false }) {
  const navigate = useNavigate();
  const [searchParams, setSearchParams] = useSearchParams();
  const { setUser } = useAuth();
  const { showToast } = useToast();
  const reduced = useReducedMotion();
  const { supportsKeystroke } = useDeviceCapability();

  const [gateway, setGateway] = useState('keystroke');
  const [identifier, setIdentifier] = useState('');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [consecutivePatternFailures, setConsecutivePatternFailures] = useState(0);
  const [keystrokeShake, setKeystrokeShake] = useState(0);
  const [measuredHeight, setMeasuredHeight] = useState('auto');
  const heightContentRef = useRef(null);

  // Supports /auth/login?forgot=1 and /auth/forgot-password links seamlessly across devices
  const forgotFromQuery = searchParams.get('forgot') === '1';
  const [manualForgotOpen, setManualForgotOpen] = useState(initialForgot);
  const forgotOpen = manualForgotOpen || forgotFromQuery;
  const [forgotEmail, setForgotEmail] = useState('');
  const [sendingReset, setSendingReset] = useState(false);

  // Allow-listed post-login destination for ?next=/auth/dashboard email links
  const redirectTo = useMemo(
    () => getSafeRedirectTarget(searchParams.get('next'), '/auth/dashboard'),
    [searchParams]
  );

  // Phones & tablets use OTP ZEN as the sole default gateway
  const effectiveGateway = supportsKeystroke ? gateway : 'otp_zen';

  const openForgotModal = () => setManualForgotOpen(true);
  const closeForgotModal = () => {
    setManualForgotOpen(false);
    if (forgotFromQuery) {
      setSearchParams(
        (prev) => {
          const next = new URLSearchParams(prev);
          next.delete('forgot');
          return next;
        },
        { replace: true }
      );
    }
  };

  const knownTier = useMemo(() => lookupKnownTier(identifier), [identifier]);
  const bandRange = useMemo(() => getAllowedLoginRange(knownTier), [knownTier]);

  const keystroke = useKeystroke({
    targetTierName: knownTier,
    requireMfbasPass: true,
  });

  // Smoothly animate container height when switching between Keystroke and OTP ZEN without layout thrash
  useLayoutEffect(() => {
    const el = heightContentRef.current;
    if (!el || reduced || !supportsKeystroke) {
      return undefined;
    }
    const ro = new ResizeObserver((entries) => {
      for (const entry of entries) {
        const next = Math.ceil(entry.contentRect.height);
        if (next > 0) setMeasuredHeight(next);
      }
    });
    ro.observe(el);
    return () => ro.disconnect();
  }, [effectiveGateway, reduced, supportsKeystroke]);

  // Preload lazy LockdownScreen + Web Audio siren modules once Login mounts for <100ms reveal
  useEffect(() => {
    void preloadLockdownUi();
  }, []);

  // Reset form cleanly when returning from cleared/expired lockdown
  useEffect(() => {
    const onResetForms = () => {
      setIdentifier('');
      setPassword('');
      setConsecutivePatternFailures(0);
      keystroke.resetKeystrokes();
    };
    window.addEventListener('mfbas:lockdown-reset-forms', onResetForms);
    return () => window.removeEventListener('mfbas:lockdown-reset-forms', onResetForms);
  }, [keystroke]);

  const handleIdentifierChange = (val) => {
    setIdentifier(val);
    if (consecutivePatternFailures > 0) {
      setConsecutivePatternFailures(0);
    }
  };

  const handleLogin = async (event) => {
    event.preventDefault();
    if (!supportsKeystroke) {
      triggerDeviceNotice();
      setGateway('otp_zen');
      return;
    }

    // Unlock audio inside click gesture before awaiting login API so siren plays immediately on 423
    primeSirenAudioContext();

    const snap = await keystroke.getSnapshot();

    setSubmitting(true);
    try {
      const res = await authApi.login({
        identifier: identifier.trim(),
        password,
        phrase: snap.phrase,
        wpm: snap.wpm,
        events: snap.events,
        // Forward key press count for encrypted Biometric Analytics history
        totalKeyPresses: snap.totalKeyPresses,
        challengeNonce: snap.challengeNonce,
      });

      setConsecutivePatternFailures(0);
      saveKnownTier([res.user.username, res.user.email], res.user.tier);
      setUser(res.user);
      setSubmitting(false);

      showToast(
        res.user?.signedInViaBackup
          ? `Signed in with backup email (${res.user.tier})`
          : `Welcome back! Band verified: ${res.user.tier}`,
        'success'
      );
      navigate(redirectTo, { replace: true });
    } catch (err) {
      setSubmitting(false);

      // 423 ACCOUNT_LOCKDOWN: open horror lockdown overlay cleanly instead of a toast
      if (err.status === 423 || err.code === 'ACCOUNT_LOCKDOWN') {
        keystroke.resetKeystrokes();
        activateLockdownFromResponse(err);
        return;
      }

      setKeystrokeShake((c) => c + 1);
      const friendlyMsg = err.message || FRIENDLY_FALLBACKS[err.code] || 'Verification failed.';
      showToast(friendlyMsg, 'error');

      if (err.code === 'KEYSTROKE_DESKTOP_ONLY') {
        if (err.message?.includes('OTP ZEN, or add')) {
          setGateway('otp_zen');
        } else {
          triggerDeviceNotice();
        }
      }

      if (err.code === 'PATTERN_MISMATCH') {
        const nextFails = consecutivePatternFailures + 1;
        setConsecutivePatternFailures(nextFails);
        if (nextFails >= 3) {
          showToast('Type naturally, do not rush or slow down on purpose.', 'info');
        }
      } else if (err.code === 'INVALID_CREDENTIALS') {
        setConsecutivePatternFailures(0);
      }

      // Preserve username & password; clear ONLY typing box & refocus on keystroke errors
      if (KEYSTROKE_RETRY_CODES.has(err.code)) {
        keystroke.resetKeystrokes();
      } else {
        keystroke.refreshChallenge();
      }
    }
  };

  const handleForgotSubmit = async (event) => {
    event.preventDefault();
    setSendingReset(true);
    try {
      const res = await authApi.forgotPassword(forgotEmail.trim());
      showToast(res.message, 'info');
      closeForgotModal();
      setForgotEmail('');
    } catch (err) {
      showToast(err.message || 'Unable to process reset request.', 'error');
    } finally {
      setSendingReset(false);
    }
  };

  const bandChipText = knownTier
    ? Number.isFinite(bandRange.allowedHigh)
      ? `${knownTier} (${bandRange.bandStart}–${bandRange.bandEnd} • grace ${bandRange.allowedLow}–${bandRange.allowedHigh})`
      : `${knownTier} (${bandRange.bandStart}+ • min ${bandRange.allowedLow})`
    : null;

  return (
    <>
      <GlassCard variant="strong" hoverScale={1.04} maxTilt={5} className="glass-sheen-host p-5 sm:p-8">
        <span className="glass-sheen-bar" aria-hidden="true" />
        <div className="mb-5 flex flex-wrap items-center justify-between gap-2">
          <div>
            <span className="glass-pill mb-2 inline-flex items-center gap-1.5 px-3 py-1 text-[11px] font-medium tracking-[0.12em] text-[#B9A7E8] uppercase">
              <KeyRound className="h-3.5 w-3.5" aria-hidden="true" />
              <span>{supportsKeystroke ? 'MFBAS Verification' : 'OTP ZEN Login'}</span>
            </span>
            <h1 className="font-heading text-2xl font-bold text-[#F5F3FA] sm:text-3xl">
              Authenticate Session
            </h1>
          </div>

          {bandChipText && effectiveGateway === 'keystroke' && (
            <span className="glass-pill px-3 py-1 text-[11px] font-medium text-[#DCD3FA]">
              {bandChipText} WPM
            </span>
          )}
        </div>

        {/* Desktop & Laptop only: show dual gateway switch; Phones & Tablets get OTP ZEN only */}
        {supportsKeystroke && (
          <div className="mb-5">
            <GatewaySwitch gateway={gateway} onChange={setGateway} />
          </div>
        )}

        {/* Smooth measured height wrapper + directional cross-slide between gateways */}
        <motion.div
          animate={
            reduced || !supportsKeystroke || measuredHeight === 'auto'
              ? undefined
              : { height: measuredHeight }
          }
          transition={{ duration: 0.36, ease: [0.16, 1, 0.3, 1] }}
          className="overflow-hidden"
        >
          <div ref={heightContentRef}>
            <AnimatePresence mode="wait" initial={false}>
              {effectiveGateway === 'keystroke' ? (
                <motion.form
                  key="gateway-keystroke"
                  initial={reduced ? { opacity: 0 } : { opacity: 0, x: -32 }}
                  animate={reduced ? { opacity: 1 } : { opacity: 1, x: 0 }}
                  exit={reduced ? { opacity: 0 } : { opacity: 0, x: -32 }}
                  transition={{ duration: reduced ? 0.18 : 0.34, ease: [0.16, 1, 0.3, 1] }}
                  onSubmit={handleLogin}
                  className={`space-y-4 ${keystrokeShake > 0 ? 'auth-shake' : ''}`}
                  style={{ willChange: reduced ? 'opacity' : 'transform, opacity' }}
                >
                  <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
                    <div>
                      <label
                        htmlFor="login-identifier"
                        className="mb-1.5 block text-xs font-medium text-[#B9A7E8]"
                      >
                        Username, Primary or Backup Email
                      </label>
                      <input
                        id="login-identifier"
                        type="text"
                        required
                        maxLength={120}
                        value={identifier}
                        onChange={(e) => handleIdentifierChange(e.target.value)}
                        placeholder="username, primary or backup email"
                        className="w-full rounded-xl border border-white/15 bg-[#07050D]/65 px-3.5 py-2.5 text-sm text-[#F5F3FA] placeholder:text-[#B9A7E8]/40 focus:border-[#B9A7E8]/60 focus:outline-none"
                      />
                    </div>

                    <div>
                      <label
                        htmlFor="login-password"
                        className="mb-1.5 block text-xs font-medium text-[#B9A7E8]"
                      >
                        Password
                      </label>
                      <div className="relative">
                        <input
                          id="login-password"
                          type={showPassword ? 'text' : 'password'}
                          required
                          maxLength={128}
                          value={password}
                          onChange={(e) => setPassword(e.target.value)}
                          placeholder="Your account password"
                          className="w-full rounded-xl border border-white/15 bg-[#07050D]/65 px-3.5 py-2.5 pr-11 text-sm text-[#F5F3FA] placeholder:text-[#B9A7E8]/40 focus:border-[#B9A7E8]/60 focus:outline-none"
                        />
                        <button
                          type="button"
                          aria-label={showPassword ? 'Hide password' : 'Show password'}
                          onClick={() => setShowPassword((s) => !s)}
                          className="absolute inset-y-0 right-2 flex items-center px-2 text-[#B9A7E8]/80 hover:text-[#F5F3FA]"
                        >
                          {showPassword ? (
                            <EyeOff className="h-4 w-4" />
                          ) : (
                            <Eye className="h-4 w-4" />
                          )}
                        </button>
                      </div>
                    </div>
                  </div>

                  <KeystrokePhraseBox
                    idPrefix="login"
                    title="Type the enrollment phrase at your natural pace:"
                    targetTierName={knownTier}
                    requireMfbasPass
                    keystroke={keystroke}
                    disabled={submitting}
                  />

                  {/* Rhythm Tip after 3 consecutive pattern mismatches */}
                  {consecutivePatternFailures >= 3 && (
                    <div className="glass-tile flex items-center gap-2.5 border-[#B9A7E8]/45 px-3.5 py-2.5 text-xs text-[#DCD3FA]">
                      <Sparkles className="h-4 w-4 shrink-0 text-[#B9A7E8]" aria-hidden="true" />
                      <span>Type naturally, do not rush or slow down on purpose.</span>
                    </div>
                  )}

                  <div className="flex flex-wrap items-center justify-between gap-3 pt-2">
                    <button
                      type="submit"
                      data-cursor="Click"
                      disabled={submitting}
                      className="glass-pill inline-flex items-center justify-center gap-2 border-[#B9A7E8]/50 bg-[#6B4FBB]/55 px-7 py-3 font-heading text-xs font-semibold tracking-[0.1em] text-[#F5F3FA] uppercase disabled:opacity-50"
                    >
                      <LogIn className="h-4 w-4" aria-hidden="true" />
                      <span>{submitting ? 'Verifying...' : 'LOGIN'}</span>
                    </button>

                    <div className="flex items-center gap-4 text-xs">
                      <button
                        type="button"
                        data-cursor="Click"
                        onClick={openForgotModal}
                        className="font-medium text-[#B9A7E8] hover:text-[#F5F3FA]"
                      >
                        Forgot password?
                      </button>
                      <Link
                        to="/auth/register"
                        data-cursor="Click"
                        className="font-medium text-[#F5F3FA] hover:text-[#B9A7E8]"
                      >
                        Create account
                      </Link>
                    </div>
                  </div>
                </motion.form>
              ) : (
                <motion.div
                  key="gateway-otp-zen"
                  initial={reduced ? { opacity: 0 } : { opacity: 0, x: 32 }}
                  animate={reduced ? { opacity: 1 } : { opacity: 1, x: 0 }}
                  exit={reduced ? { opacity: 0 } : { opacity: 0, x: 32 }}
                  transition={{ duration: reduced ? 0.18 : 0.34, ease: [0.16, 1, 0.3, 1] }}
                  style={{ willChange: reduced ? 'opacity' : 'transform, opacity' }}
                >
                  <OtpZenPanel
                    identifier={identifier}
                    password={password}
                    onIdentifierChange={handleIdentifierChange}
                    onPasswordChange={setPassword}
                    onOpenForgot={openForgotModal}
                    onSwitchToKeystroke={() => setGateway('keystroke')}
                    canSwitchToKeystroke={supportsKeystroke}
                    redirectTo={redirectTo}
                  />
                </motion.div>
              )}
            </AnimatePresence>
          </div>
        </motion.div>
      </GlassCard>

      {/* Forgot Password Gmail Glass Modal */}
      {forgotOpen && (
        <div
          role="dialog"
          aria-modal="true"
          aria-labelledby="forgot-title"
          className="fixed inset-0 z-50 flex items-center justify-center bg-[#07050D]/75 px-4"
        >
          <GlassCard variant="strong" hoverScale={1.01} maxTilt={2} className="w-full max-w-md p-6">
            <div className="mb-4 flex items-center justify-between">
              <h2 id="forgot-title" className="font-heading text-lg font-bold text-[#F5F3FA]">
                Reset Password via Gmail
              </h2>
              <button
                type="button"
                aria-label="Close modal"
                onClick={closeForgotModal}
                className="rounded-full p-1 text-[#B9A7E8] hover:bg-white/10"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
            <p className="mb-4 text-xs leading-relaxed text-[#B9A7E8]/85">
              Enter your primary or verified backup email address. If an account matches, a
              single-use 15-minute reset link will be sent via Gmail to your registered inboxes.
            </p>
            <form onSubmit={handleForgotSubmit} className="space-y-4">
              <div className="relative">
                <Mail
                  className="pointer-events-none absolute top-3 left-3.5 h-4 w-4 text-[#B9A7E8]/70"
                  aria-hidden="true"
                />
                <input
                  type="email"
                  required
                  value={forgotEmail}
                  onChange={(e) => setForgotEmail(e.target.value)}
                  placeholder="registered-email@gmail.com"
                  className="w-full rounded-xl border border-white/15 bg-[#07050D]/70 py-2.5 pr-3.5 pl-10 text-sm text-[#F5F3FA] placeholder:text-[#B9A7E8]/40 focus:border-[#B9A7E8]/60 focus:outline-none"
                />
              </div>
              <button
                type="submit"
                disabled={sendingReset}
                className="glass-pill w-full border-[#B9A7E8]/50 bg-[#6B4FBB]/55 py-2.5 font-heading text-xs font-semibold tracking-wider text-[#F5F3FA] uppercase disabled:opacity-50"
              >
                {sendingReset ? 'Sending Link...' : 'Send Reset Link'}
              </button>
            </form>
          </GlassCard>
        </div>
      )}
    </>
  );
}
