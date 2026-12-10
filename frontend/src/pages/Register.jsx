import { useCallback, useMemo, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { CheckCircle2, Eye, EyeOff, RotateCcw, ShieldPlus, UserCheck } from 'lucide-react';
import GlassCard from '../components/GlassCard';
import KeystrokePhraseBox from '../components/KeystrokePhraseBox';
import {
  ALLOW_MOBILE_REGISTER,
  ENROLL_SAMPLES,
  MIN_ELIGIBLE_WPM,
  evaluatePasswordStrength,
  saveKnownTier,
} from '../config/rules';
import { useToast } from '../context/ToastContext';
import useKeystroke from '../hooks/useKeystroke';
import { authApi } from '../services/authApi';
import { useDeviceCapability } from '../utils/device';

/**
 * Biometric Enrollment & Account Registration Page (/auth/register)
 * - Runs 3-round enrollment with live WPM, band name, "Round X of 3", and best-2 estimate
 * - Never blocks the form if a round is < 65 WPM; prompts friendly retry of only that round
 * - If final best-2 enrolled_wpm is 65-74.9, prompts 3 more rounds instead of creating partial account
 */
export default function Register() {
  const navigate = useNavigate();
  const { showToast } = useToast();
  const { supportsKeystroke } = useDeviceCapability();

  const [role, setRole] = useState('USER');
  const [username, setUsername] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [phraseReady, setPhraseReady] = useState(false);
  const [capturedSamples, setCapturedSamples] = useState([]);
  const [belowMfbasSpeed, setBelowMfbasSpeed] = useState(null);
  const [submitting, setSubmitting] = useState(false);

  const handleEligibilityChange = useCallback((isExact) => {
    setPhraseReady(isExact);
  }, []);

  const completedWpms = useMemo(() => capturedSamples.map((s) => s.wpm), [capturedSamples]);

  const keystroke = useKeystroke({
    completedWpms,
    onEligibilityChange: handleEligibilityChange,
  });
  const pwStrength = useMemo(() => evaluatePasswordStrength(password), [password]);

  const currentRound = Math.min(ENROLL_SAMPLES, capturedSamples.length + 1);
  const isFinalRound = capturedSamples.length + 1 >= ENROLL_SAMPLES;

  const handleRestartAllRounds = () => {
    setCapturedSamples([]);
    setBelowMfbasSpeed(null);
    keystroke.resetKeystrokes();
    showToast(`Enrollment restarted at Round 1 of ${ENROLL_SAMPLES}.`, 'info');
  };

  const handleSubmit = async (event) => {
    event.preventDefault();

    if (!pwStrength.valid) {
      showToast('Password needs min 8 chars with uppercase, lowercase, and a number.', 'error');
      return;
    }

    // Mobile & tablet OTP-only registration path when ALLOW_MOBILE_REGISTER is enabled
    if (!supportsKeystroke) {
      if (!ALLOW_MOBILE_REGISTER) {
        showToast('Please register on a desktop or laptop.', 'error');
        return;
      }
      setSubmitting(true);
      try {
        const res = await authApi.register({
          role,
          username: username.trim(),
          email: email.trim(),
          password,
          otpOnly: true,
        });
        setSubmitting(false);
        showToast(res.message || 'Profile created in OTP ZEN mode.', 'success');
        navigate('/auth/login');
      } catch (err) {
        setSubmitting(false);
        showToast(err.message || 'Registration failed.', 'error');
      }
      return;
    }

    const snap = await keystroke.getSnapshot();
    if (!snap.isExact) {
      showToast('Phrase not exact, try again.', 'error');
      return;
    }

    // Never block the whole form: < 65 shows a friendly toast and lets user retry only this round
    if (snap.wpm < MIN_ELIGIBLE_WPM) {
      showToast(`Round ${currentRound} was ${snap.wpm} WPM (< 65). Try this round a bit faster.`, 'error');
      keystroke.resetKeystrokes();
      return;
    }

    setBelowMfbasSpeed(null);
    const nextSamples = [
      ...capturedSamples,
      // Include totalKeyPresses for encrypted Keystroke ID accuracy analytics
      {
        phrase: snap.phrase,
        wpm: snap.wpm,
        events: snap.events,
        totalKeyPresses: snap.totalKeyPresses,
      },
    ];

    if (nextSamples.length < ENROLL_SAMPLES) {
      setCapturedSamples(nextSamples);
      keystroke.resetKeystrokes();
      const remaining = ENROLL_SAMPLES - nextSamples.length;
      showToast(
        `Round ${nextSamples.length} of ${ENROLL_SAMPLES} saved (${snap.wpm} WPM). ${remaining} round${remaining === 1 ? '' : 's'} left.`,
        'info'
      );
      return;
    }

    setSubmitting(true);
    try {
      const payload =
        ENROLL_SAMPLES === 1
          ? {
              role,
              username: username.trim(),
              email: email.trim(),
              password,
              phrase: nextSamples[0].phrase,
              wpm: nextSamples[0].wpm,
              events: nextSamples[0].events,
              totalKeyPresses: nextSamples[0].totalKeyPresses,
              challengeNonce: snap.challengeNonce,
            }
          : {
              role,
              username: username.trim(),
              email: email.trim(),
              password,
              samples: nextSamples,
              challengeNonce: snap.challengeNonce,
            };

      const res = await authApi.register(payload);

      saveKnownTier([username.trim(), email.trim()], res.tier);
      setSubmitting(false);
      showToast(res.message || `Profile created. Band: ${res.tier}`, 'success');
      navigate('/auth/login');
    } catch (err) {
      setSubmitting(false);

      // 65-74.9 enrolled speed: no half-working account created; prompt 3 more rounds
      if (err.code === 'BELOW_MFBAS') {
        const speedVal = err.enrolledWpm ?? 'below 75';
        setBelowMfbasSpeed(speedVal);
        setCapturedSamples([]);
        showToast(
          err.message || `Your enrolled speed is ${speedVal}. MFBAS needs 75+. Try 3 more rounds.`,
          'error'
        );
        keystroke.resetKeystrokes();
        return;
      }

      showToast(err.message || 'Registration failed.', 'error');
      if (err.code === 'INVALID_KEYSTROKES' || err.code === 'PHRASE_MISMATCH' || err.code === 'TOO_SLOW') {
        setCapturedSamples([]);
      }
      keystroke.resetKeystrokes();
    }
  };

  return (
    <GlassCard variant="strong" hoverScale={1.04} maxTilt={5} className="glass-sheen-host p-5 sm:p-8">
      <span className="glass-sheen-bar" aria-hidden="true" />
      <div className="mb-6 flex flex-wrap items-center justify-between gap-3">
        <div>
          <span className="glass-pill mb-2 inline-flex items-center gap-1.5 px-3 py-1 text-[11px] font-medium tracking-[0.12em] text-[#B9A7E8] uppercase">
            <UserCheck className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Biometric Enrollment</span>
          </span>
          <h1 className="font-heading text-2xl font-bold text-[#F5F3FA] sm:text-3xl">
            Create MFBAS Profile
          </h1>
        </div>
      </div>

      <form onSubmit={handleSubmit} className="space-y-4">
        {/* Role Selector: ADMIN / USER */}
        <div>
          <span className="mb-1.5 block text-xs font-medium text-[#B9A7E8]">Register as</span>
          <div className="grid grid-cols-2 gap-2.5" role="group" aria-label="Register as">
            {['USER', 'ADMIN'].map((option) => {
              const active = role === option;
              return (
                <button
                  key={option}
                  type="button"
                  data-cursor="Click"
                  aria-pressed={active}
                  onClick={() => setRole(option)}
                  className={`glass-pill py-2 text-xs font-semibold tracking-wider uppercase ${
                    active
                      ? 'border-[#B9A7E8]/65 bg-[#6B4FBB]/45 text-[#F5F3FA]'
                      : 'text-[#B9A7E8]/75 hover:text-[#F5F3FA]'
                  }`}
                >
                  {option}
                </button>
              );
            })}
          </div>
        </div>

        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
          <div>
            <label htmlFor="reg-username" className="mb-1.5 block text-xs font-medium text-[#B9A7E8]">
              Username
            </label>
            <input
              id="reg-username"
              type="text"
              required
              minLength={3}
              maxLength={24}
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              placeholder="e.g. cyber_warden"
              className="w-full rounded-xl border border-white/15 bg-[#07050D]/65 px-3.5 py-2.5 text-sm text-[#F5F3FA] placeholder:text-[#B9A7E8]/40 focus:border-[#B9A7E8]/60 focus:outline-none"
            />
          </div>

          <div>
            <label htmlFor="reg-email" className="mb-1.5 block text-xs font-medium text-[#B9A7E8]">
              Email
            </label>
            <input
              id="reg-email"
              type="email"
              required
              maxLength={120}
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              placeholder="you@gmail.com"
              className="w-full rounded-xl border border-white/15 bg-[#07050D]/65 px-3.5 py-2.5 text-sm text-[#F5F3FA] placeholder:text-[#B9A7E8]/40 focus:border-[#B9A7E8]/60 focus:outline-none"
            />
          </div>
        </div>

        {/* Password + Show/Hide + Strength Meter */}
        <div>
          <label htmlFor="reg-password" className="mb-1.5 block text-xs font-medium text-[#B9A7E8]">
            Password
          </label>
          <div className="relative">
            <input
              id="reg-password"
              type={showPassword ? 'text' : 'password'}
              required
              minLength={8}
              maxLength={128}
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder="Min 8 chars, upper, lower & number"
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

          <div className="mt-2 flex items-center gap-2">
            <div className="grid flex-1 grid-cols-4 gap-1.5">
              {[1, 2, 3, 4].map((seg) => (
                <div
                  key={seg}
                  className="h-1.5 rounded-full transition-colors"
                  style={{
                    backgroundColor:
                      pwStrength.score >= seg
                        ? pwStrength.score <= 2
                          ? '#C4738E'
                          : '#B9A7E8'
                        : 'rgba(255,255,255,0.1)',
                  }}
                />
              ))}
            </div>
            <span className="text-[11px] font-medium text-[#B9A7E8]">{pwStrength.label}</span>
          </div>
        </div>

        {/* Desktop 3-Round Keystroke Enrollment vs Mobile OTP-Only Notice */}
        {supportsKeystroke ? (
          <>
            {/* Enrolled speed below 75 WPM friendly retry banner (no partial account created) */}
            {belowMfbasSpeed !== null && (
              <div className="glass-tile flex flex-wrap items-center justify-between gap-3 border-[#C4738E]/50 px-4 py-3 text-xs text-[#F5F3FA]">
                <span>
                  Your enrolled speed is <strong>{belowMfbasSpeed} WPM</strong>. MFBAS needs{' '}
                  <strong>75+ WPM</strong>. Try 3 more rounds.
                </span>
                <button
                  type="button"
                  onClick={handleRestartAllRounds}
                  className="glass-pill inline-flex items-center gap-1.5 border-[#B9A7E8]/55 px-3 py-1 text-[11px] font-semibold text-[#F5F3FA]"
                >
                  <RotateCcw className="h-3 w-3 text-[#B9A7E8]" aria-hidden="true" />
                  <span>Try 3 More Rounds</span>
                </button>
              </div>
            )}

            {/* 3-Round Enrollment Progress Strip */}
            {ENROLL_SAMPLES > 1 && (
              <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-white/10 bg-[#07050D]/45 px-3.5 py-2.5 text-xs">
                <div className="flex flex-wrap items-center gap-2">
                  {Array.from({ length: ENROLL_SAMPLES }, (_, idx) => {
                    const done = idx < capturedSamples.length;
                    const active = idx === capturedSamples.length;
                    return (
                      <span
                        key={idx}
                        className={`glass-pill inline-flex items-center gap-1 px-2.5 py-0.5 text-[11px] font-semibold ${
                          done
                            ? 'border-[#B9A7E8]/60 bg-[#6B4FBB]/45 text-[#F5F3FA]'
                            : active
                              ? 'border-[#B9A7E8]/45 text-[#F5F3FA]'
                              : 'text-[#B9A7E8]/55'
                        }`}
                      >
                        {done && <CheckCircle2 className="h-3 w-3 text-[#DCD3FA]" aria-hidden="true" />}
                        <span>
                          {done
                            ? `Round ${idx + 1} (${capturedSamples[idx].wpm} WPM)`
                            : `Round ${idx + 1}`}
                        </span>
                      </span>
                    );
                  })}
                </div>
                {capturedSamples.length > 0 && (
                  <button
                    type="button"
                    onClick={handleRestartAllRounds}
                    className="text-[11px] font-medium text-[#B9A7E8] hover:text-[#F5F3FA]"
                  >
                    Restart 1/{ENROLL_SAMPLES}
                  </button>
                )}
              </div>
            )}

            {/* Biometric Enrollment Phrase + Running Best-2 Estimate */}
            <KeystrokePhraseBox
              idPrefix="register"
              title="Type the phrase naturally across 3 rounds:"
              roundLabel={ENROLL_SAMPLES > 1 ? `Round ${currentRound} of ${ENROLL_SAMPLES}` : ''}
              showEstimate={ENROLL_SAMPLES > 1}
              keystroke={keystroke}
              disabled={submitting}
            />
          </>
        ) : (
          <div className="glass-tile border-[#B9A7E8]/40 p-4 text-xs leading-relaxed text-[#DCD3FA]">
            {ALLOW_MOBILE_REGISTER ? (
              <span>
                Signing up on phone or tablet enrolls you in <strong>OTP ZEN</strong> mode. Add your
                physical Keystroke profile later from a desktop or laptop Dashboard.
              </span>
            ) : (
              <span>Please register on a desktop or laptop to complete Keystroke enrollment.</span>
            )}
          </div>
        )}

        <div className="flex flex-col items-stretch justify-between gap-3 pt-2 sm:flex-row sm:items-center">
          <button
            type="submit"
            data-cursor="Click"
            disabled={
              supportsKeystroke
                ? !phraseReady || submitting
                : !ALLOW_MOBILE_REGISTER || submitting
            }
            className="glass-pill inline-flex items-center justify-center gap-2 border-[#B9A7E8]/50 bg-[#6B4FBB]/55 px-6 py-3 font-heading text-xs font-semibold tracking-[0.1em] text-[#F5F3FA] uppercase disabled:cursor-not-allowed disabled:opacity-45"
          >
            <ShieldPlus className="h-4 w-4" aria-hidden="true" />
            <span>
              {submitting
                ? 'Enrolling...'
                : !supportsKeystroke
                  ? 'CREATE OTP ZEN PROFILE'
                  : isFinalRound
                    ? 'CREATE PROFILE'
                    : `NEXT SAMPLE (${currentRound} OF ${ENROLL_SAMPLES})`}
            </span>
          </button>

          <Link
            to="/auth/login"
            data-cursor="Click"
            className="text-center text-xs font-medium tracking-wider text-[#B9A7E8] uppercase hover:text-[#F5F3FA]"
          >
            ALREADY HAVE AN ACCOUNT? GO TO LOGIN
          </Link>
        </div>
      </form>
    </GlassCard>
  );
}
