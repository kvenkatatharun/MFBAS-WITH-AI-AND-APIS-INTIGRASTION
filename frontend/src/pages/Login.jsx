import { useMemo, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { Eye, EyeOff, KeyRound, LogIn, Mail, Sparkles, X } from 'lucide-react';
import GlassCard from '../components/GlassCard';
import KeystrokePhraseBox from '../components/KeystrokePhraseBox';
import {
  getAllowedLoginRange,
  lookupKnownTier,
  saveKnownTier,
} from '../config/rules';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import useKeystroke from '../hooks/useKeystroke';
import { authApi } from '../services/authApi';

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
export default function Login() {
  const navigate = useNavigate();
  const { setUser } = useAuth();
  const { showToast } = useToast();

  const [identifier, setIdentifier] = useState('');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [consecutivePatternFailures, setConsecutivePatternFailures] = useState(0);

  // Forgot password glass modal state
  const [forgotOpen, setForgotOpen] = useState(false);
  const [forgotEmail, setForgotEmail] = useState('');
  const [sendingReset, setSendingReset] = useState(false);

  const knownTier = useMemo(() => lookupKnownTier(identifier), [identifier]);
  const bandRange = useMemo(() => getAllowedLoginRange(knownTier), [knownTier]);

  const keystroke = useKeystroke({
    targetTierName: knownTier,
    requireMfbasPass: true,
  });

  const handleIdentifierChange = (val) => {
    setIdentifier(val);
    if (consecutivePatternFailures > 0) {
      setConsecutivePatternFailures(0);
    }
  };

  const handleLogin = async (event) => {
    event.preventDefault();
    const snap = await keystroke.getSnapshot();

    setSubmitting(true);
    try {
      const res = await authApi.login({
        identifier: identifier.trim(),
        password,
        phrase: snap.phrase,
        wpm: snap.wpm,
        events: snap.events,
        challengeNonce: snap.challengeNonce,
      });

      setConsecutivePatternFailures(0);
      saveKnownTier([res.user.username, res.user.email], res.user.tier);
      setUser(res.user);
      setSubmitting(false);

      showToast(`Welcome back! Band verified: ${res.user.tier}`, 'success');
      navigate('/auth/dashboard');
    } catch (err) {
      setSubmitting(false);
      const friendlyMsg = err.message || FRIENDLY_FALLBACKS[err.code] || 'Verification failed.';
      showToast(friendlyMsg, 'error');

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
      setForgotOpen(false);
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
      <GlassCard variant="strong" hoverScale={1.04} maxTilt={3} className="p-5 sm:p-8">
        <div className="mb-6 flex flex-wrap items-center justify-between gap-2">
          <div>
            <span className="glass-pill mb-2 inline-flex items-center gap-1.5 px-3 py-1 text-[11px] font-medium tracking-[0.12em] text-[#B9A7E8] uppercase">
              <KeyRound className="h-3.5 w-3.5" aria-hidden="true" />
              <span>MFBAS Verification</span>
            </span>
            <h1 className="font-heading text-2xl font-bold text-[#F5F3FA] sm:text-3xl">
              Authenticate Session
            </h1>
          </div>

          {bandChipText && (
            <span className="glass-pill px-3 py-1 text-[11px] font-medium text-[#DCD3FA]">
              {bandChipText} WPM
            </span>
          )}
        </div>

        <form onSubmit={handleLogin} className="space-y-4">
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
            <div>
              <label
                htmlFor="login-identifier"
                className="mb-1.5 block text-xs font-medium text-[#B9A7E8]"
              >
                Username or Email
              </label>
              <input
                id="login-identifier"
                type="text"
                required
                maxLength={120}
                value={identifier}
                onChange={(e) => handleIdentifierChange(e.target.value)}
                placeholder="username or email"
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
                  {showPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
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
                onClick={() => setForgotOpen(true)}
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
        </form>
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
                onClick={() => setForgotOpen(false)}
                className="rounded-full p-1 text-[#B9A7E8] hover:bg-white/10"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
            <p className="mb-4 text-xs leading-relaxed text-[#B9A7E8]/85">
              Enter your registered email address. If an account matches, a single-use 15-minute
              reset link will be delivered via Gmail.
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
