import { useEffect, useRef, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { AnimatePresence, motion, useReducedMotion } from 'framer-motion';
import {
  AlertTriangle,
  ArrowLeft,
  CheckCircle2,
  Eye,
  EyeOff,
  Mail,
  RefreshCw,
  ShieldCheck,
} from 'lucide-react';
import CountdownRing from './CountdownRing';
import OtpBoxes from './OtpBoxes';
import {
  OTP_LENGTH,
  OTP_MAX_RESENDS_PER_15M,
  OTP_RESEND_COOLDOWN_SECONDS,
  OTP_TTL_SECONDS,
  saveKnownTier,
} from '../config/rules';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import { primeSirenAudioContext } from '../hooks/useSiren';
import { authApi } from '../services/authApi';
import { activateLockdownFromResponse } from '../utils/lockdownStore';

const STEP_EASE = [0.16, 1, 0.3, 1];
const EMPTY_DIGITS = () => Array(OTP_LENGTH).fill('');

const stepVariants = {
  enter: ({ dir, reduced }) =>
    reduced ? { opacity: 0 } : { opacity: 0, x: dir >= 0 ? 32 : -32 },
  center: ({ reduced }) =>
    reduced
      ? { opacity: 1, transition: { duration: 0.14 } }
      : { opacity: 1, x: 0, transition: { duration: 0.2, ease: STEP_EASE } },
  exit: ({ dir, reduced }) =>
    reduced
      ? { opacity: 0, transition: { duration: 0.1 } }
      : { opacity: 0, x: dir >= 0 ? -24 : 24, transition: { duration: 0.14, ease: STEP_EASE } },
};

/**
 * OTP ZEN Authentication Gateway
 * - Immediate <100ms button feedback -> slides smoothly on 200 without blocking on SMTP
 * - Polls GET /api/auth/otp/status while queued so delivery failures prompt Resend quickly
 * - Redirects cleanly to validated redirectTo path (default /auth/dashboard)
 */
export default function OtpZenPanel({
  identifier,
  password,
  onIdentifierChange,
  onPasswordChange,
  onOpenForgot,
  onSwitchToKeystroke,
  canSwitchToKeystroke = true,
  redirectTo = '/auth/dashboard',
}) {
  const navigate = useNavigate();
  const { setUser } = useAuth();
  const { showToast } = useToast();
  const reduced = useReducedMotion();

  const [step, setStep] = useState(1);
  const [stepDir, setStepDir] = useState(1);
  const [showPassword, setShowPassword] = useState(false);

  const [requesting, setRequesting] = useState(false);
  const [verifying, setVerifying] = useState(false);
  const [resending, setResending] = useState(false);
  const [deliveryState, setDeliveryState] = useState('idle'); // 'idle' | 'queued' | 'sent' | 'failed'

  const [digits, setDigits] = useState(EMPTY_DIGITS);
  const [ttlSeconds, setTtlSeconds] = useState(OTP_TTL_SECONDS);
  const [secondsLeft, setSecondsLeft] = useState(OTP_TTL_SECONDS);
  const [resendCooldown, setResendCooldown] = useState(0);
  const [resendsUsed, setResendsUsed] = useState(0);

  const [shakeCount, setShakeCount] = useState(0);
  const [verifySuccess, setVerifySuccess] = useState(false);
  const [otpLocked, setOtpLocked] = useState(false);
  const [statusMessage, setStatusMessage] = useState('');

  const firstBoxRef = useRef(null);
  const verifyBusyRef = useRef(false);
  const requestBusyRef = useRef(false);
  const resendBusyRef = useRef(false);

  useEffect(() => {
    if (step !== 2) return undefined;
    const t = setTimeout(() => {
      firstBoxRef.current?.focus();
    }, 180);
    return () => clearTimeout(t);
  }, [step]);

  useEffect(() => {
    if (step !== 2) return undefined;
    const timer = setInterval(() => {
      setSecondsLeft((prev) => (prev > 0 ? prev - 1 : 0));
      setResendCooldown((prev) => (prev > 0 ? prev - 1 : 0));
    }, 1000);
    return () => clearInterval(timer);
  }, [step]);

  // Brief non-blocking delivery check only while worker state is 'queued'
  useEffect(() => {
    if (step !== 2 || deliveryState !== 'queued' || !identifier.trim()) return undefined;
    const controller = new AbortController();
    let tries = 0;

    const interval = setInterval(async () => {
      tries += 1;
      if (tries > 10) {
        clearInterval(interval);
        return;
      }
      try {
        const res = await authApi.otpStatus(identifier.trim(), { signal: controller.signal });
        if (controller.signal.aborted) return;
        if (res.deliveryStatus === 'sent') {
          setDeliveryState('sent');
          clearInterval(interval);
        } else if (res.deliveryStatus === 'failed') {
          setDeliveryState('failed');
          setResendCooldown(0);
          const failMsg = res.message || 'We could not send the email. Tap Resend.';
          setStatusMessage(failMsg);
          showToast(failMsg, 'error');
          clearInterval(interval);
        }
      } catch {
        // Ignore transient status abort errors
      }
    }, 850);

    return () => {
      controller.abort();
      clearInterval(interval);
    };
  }, [deliveryState, identifier, showToast, step]);

  useEffect(() => {
    const onReset = () => {
      setStep(1);
      setDigits(EMPTY_DIGITS());
      setOtpLocked(false);
      setVerifySuccess(false);
      setStatusMessage('');
    };
    window.addEventListener('mfbas:lockdown-reset-forms', onReset);
    return () => window.removeEventListener('mfbas:lockdown-reset-forms', onReset);
  }, []);

  const goToStep = (nextStep, dir) => {
    setStepDir(dir);
    setStep(nextStep);
  };

  const handleGenerateOtp = async (event) => {
    event.preventDefault();
    if (requestBusyRef.current || requesting) return;

    primeSirenAudioContext();
    requestBusyRef.current = true;
    setRequesting(true);
    setStatusMessage('');
    try {
      const res = await authApi.otpRequest({
        identifier: identifier.trim(),
        password,
      });
      const ttl = Number(res.ttlSeconds || OTP_TTL_SECONDS);
      const cooldown = Number(res.resendCooldownSeconds || OTP_RESEND_COOLDOWN_SECONDS);

      setTtlSeconds(ttl);
      setSecondsLeft(ttl);
      setResendCooldown(cooldown);
      setResendsUsed(0);
      setDigits(EMPTY_DIGITS());
      setOtpLocked(false);
      setVerifySuccess(false);
      setDeliveryState(res.deliveryStatus === 'sent' ? 'sent' : 'queued');
      setStatusMessage('Sending your code to Gmail.');
      goToStep(2, 1);
    } catch (err) {
      if (err.status === 423 || err.code === 'ACCOUNT_LOCKDOWN') {
        activateLockdownFromResponse(err);
        return;
      }
      setShakeCount((c) => c + 1);
      const msg = err.message || 'Unable to generate verification code.';
      setStatusMessage(msg);
      showToast(msg, 'error');
      if (err.code === 'OTP_LOCKED') {
        setOtpLocked(true);
      }
      if (err.retryAfterSeconds) {
        setResendCooldown(err.retryAfterSeconds);
      }
    } finally {
      requestBusyRef.current = false;
      setRequesting(false);
    }
  };

  const submitCode = async (codeOverride) => {
    const code = String(codeOverride ?? digits.join('')).trim();
    if (verifyBusyRef.current || verifying || verifySuccess) return;
    if (code.length !== OTP_LENGTH) {
      showToast(`Enter all ${OTP_LENGTH} digits first.`, 'info');
      setShakeCount((c) => c + 1);
      return;
    }

    primeSirenAudioContext();
    verifyBusyRef.current = true;
    setVerifying(true);
    setStatusMessage('');

    try {
      const res = await authApi.otpVerify({
        identifier: identifier.trim(),
        code,
      });

      setVerifySuccess(true);
      setStatusMessage('OTP ZEN verification passed. Opening Dashboard.');
      if (res.user?.tier && res.user.tier !== 'OTP Only') {
        saveKnownTier([res.user.username, res.user.email], res.user.tier);
      }
      setUser(res.user);
      showToast(
        res.user?.signedInViaBackup
          ? 'Welcome back! Signed in with backup email via OTP ZEN.'
          : 'Welcome back! Signed in via OTP ZEN.',
        'success'
      );

      setTimeout(() => {
        navigate(redirectTo, { replace: true });
      }, reduced ? 40 : 240);
    } catch (err) {
      if (err.status === 423 || err.code === 'ACCOUNT_LOCKDOWN') {
        setDigits(EMPTY_DIGITS());
        activateLockdownFromResponse(err);
        return;
      }
      setShakeCount((c) => c + 1);
      const msg = err.message || 'Verification failed.';
      setStatusMessage(msg);
      showToast(msg, 'error');

      if (err.code === 'OTP_LOCKED') {
        setOtpLocked(true);
      }
      if (err.code === 'OTP_EXPIRED') {
        setSecondsLeft(0);
      }

      setDigits(EMPTY_DIGITS());
      setTimeout(() => {
        firstBoxRef.current?.focus();
      }, 60);
    } finally {
      verifyBusyRef.current = false;
      setVerifying(false);
    }
  };

  const handleResend = async () => {
    if (resendBusyRef.current || resending || resendCooldown > 0 || resendsUsed >= OTP_MAX_RESENDS_PER_15M) return;
    primeSirenAudioContext();
    resendBusyRef.current = true;
    setResending(true);
    setStatusMessage('');
    try {
      const res = await authApi.otpResend({
        identifier: identifier.trim(),
      });
      const ttl = Number(res.ttlSeconds || OTP_TTL_SECONDS);
      const cooldown = Number(res.resendCooldownSeconds || OTP_RESEND_COOLDOWN_SECONDS);

      setTtlSeconds(ttl);
      setSecondsLeft(ttl);
      setResendCooldown(cooldown);
      setResendsUsed((n) => n + 1);
      setDigits(EMPTY_DIGITS());
      setDeliveryState(res.deliveryStatus === 'sent' ? 'sent' : 'queued');
      setStatusMessage('Sending a fresh 5-digit verification code.');
      showToast('Sending a fresh OTP ZEN code. Previous codes are now invalid.', 'info');
      firstBoxRef.current?.focus();
    } catch (err) {
      if (err.status === 423 || err.code === 'ACCOUNT_LOCKDOWN') {
        activateLockdownFromResponse(err);
        return;
      }
      setShakeCount((c) => c + 1);
      const msg = err.message || 'Unable to resend code right now.';
      setStatusMessage(msg);
      showToast(msg, 'error');
      if (err.retryAfterSeconds) {
        setResendCooldown(err.retryAfterSeconds);
      }
      if (err.code === 'OTP_LOCKED') {
        setOtpLocked(true);
      }
    } finally {
      resendBusyRef.current = false;
      setResending(false);
    }
  };

  const resendsRemaining = Math.max(0, OTP_MAX_RESENDS_PER_15M - resendsUsed);

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span className="glass-pill inline-flex items-center gap-1.5 px-3 py-1 text-[11px] font-semibold tracking-wider text-[#DCD3FA] uppercase">
          <ShieldCheck className="h-3.5 w-3.5 text-[#B9A7E8]" aria-hidden="true" />
          Step {step} of 2 &middot; {step === 1 ? 'Verify Credentials' : 'Enter Your Code'}
        </span>
        <span className="text-[11px] text-[#B9A7E8]/80">
          Accessible email gateway &middot; No typing speed check
        </span>
      </div>

      <div className="sr-only" aria-live="polite">
        {statusMessage}
      </div>

      <AnimatePresence mode="wait" initial={false} custom={{ dir: stepDir, reduced }}>
        {step === 1 ? (
          <motion.form
            key="otp-step-1"
            custom={{ dir: stepDir, reduced }}
            variants={stepVariants}
            initial="enter"
            animate="center"
            exit="exit"
            onSubmit={handleGenerateOtp}
            className="space-y-4"
            style={{ willChange: reduced ? 'opacity' : 'transform, opacity' }}
          >
            <div className="glass-tile p-3.5 text-xs leading-relaxed text-[#DCD3FA]">
              Enter your primary email, backup email, or username and password to receive a 5-digit
              verification code via Gmail.
            </div>

            <div
              className={`grid grid-cols-1 gap-4 sm:grid-cols-2 ${
                shakeCount > 0 ? 'auth-shake' : ''
              }`}
              key={`cred-wrap-${shakeCount}`}
            >
              <div>
                <label
                  htmlFor="otp-identifier"
                  className="mb-1.5 block text-xs font-medium text-[#B9A7E8]"
                >
                  Username, Primary or Backup Email
                </label>
                <input
                  id="otp-identifier"
                  type="text"
                  required
                  maxLength={120}
                  value={identifier}
                  onChange={(e) => onIdentifierChange(e.target.value)}
                  placeholder="primary email, backup email, or username"
                  className="w-full rounded-xl border border-white/15 bg-[#07050D]/65 px-3.5 py-2.5 text-sm text-[#F5F3FA] placeholder:text-[#B9A7E8]/40 focus:border-[#B9A7E8]/60 focus:outline-none"
                />
              </div>

              <div>
                <label
                  htmlFor="otp-password"
                  className="mb-1.5 block text-xs font-medium text-[#B9A7E8]"
                >
                  Password
                </label>
                <div className="relative">
                  <input
                    id="otp-password"
                    type={showPassword ? 'text' : 'password'}
                    required
                    maxLength={128}
                    value={password}
                    onChange={(e) => onPasswordChange(e.target.value)}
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

            <div className="flex flex-wrap items-center justify-between gap-3 pt-2">
              <button
                type="submit"
                data-cursor="Click"
                disabled={requesting || otpLocked}
                className="glass-pill inline-flex items-center justify-center gap-2 border-[#B9A7E8]/50 bg-[#6B4FBB]/55 px-7 py-3 font-heading text-xs font-semibold tracking-[0.1em] text-[#F5F3FA] uppercase active:scale-[0.97] disabled:opacity-50"
              >
                <Mail className="h-4 w-4" aria-hidden="true" />
                <span>{requesting ? 'Starting OTP...' : 'GENERATE OTP'}</span>
              </button>

              <div className="flex items-center gap-4 text-xs">
                <button
                  type="button"
                  data-cursor="Click"
                  onClick={onOpenForgot}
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
            key="otp-step-2"
            custom={{ dir: stepDir, reduced }}
            variants={stepVariants}
            initial="enter"
            animate="center"
            exit="exit"
            className="space-y-5"
            style={{ willChange: reduced ? 'opacity' : 'transform, opacity' }}
          >
            {/* Non-blocking mail delivery badge ("Sending your code..." / "We could not send...") */}
            {deliveryState === 'queued' && (
              <div className="glass-tile flex items-center gap-2 border-[#B9A7E8]/35 px-3.5 py-2 text-xs text-[#DCD3FA]">
                <RefreshCw className="h-3.5 w-3.5 animate-spin text-[#B9A7E8]" aria-hidden="true" />
                <span>Sending your code... Check your Gmail inbox shortly.</span>
              </div>
            )}
            {deliveryState === 'failed' && (
              <div className="glass-tile flex items-center gap-2 border-[#C4738E]/55 px-3.5 py-2 text-xs text-[#E8B8C8]">
                <AlertTriangle className="h-3.5 w-3.5 shrink-0 text-[#E8B8C8]" aria-hidden="true" />
                <span>We could not send the email. Tap Resend.</span>
              </div>
            )}

            <div
              className={`glass-tile p-4 transition-transform duration-300 ${
                verifySuccess ? '-translate-y-0.5 border-[#B9A7E8]/70 bg-[#6B4FBB]/25' : ''
              }`}
            >
              <div className="mb-4 flex flex-wrap items-center justify-between gap-4">
                <div>
                  <h2 className="font-heading text-base font-bold text-[#F5F3FA] sm:text-lg">
                    Enter your 5-digit verification code
                  </h2>
                  <p className="mt-0.5 text-xs text-[#B9A7E8]/85">
                    Sent to the Gmail registered with{' '}
                    <strong className="text-[#F5F3FA]">{identifier.trim()}</strong>. Paste is
                    supported.
                  </p>
                </div>

                <CountdownRing remainingSeconds={secondsLeft} totalSeconds={ttlSeconds} />
              </div>

              <OtpBoxes
                digits={digits}
                onChange={setDigits}
                disabled={verifying || otpLocked || verifySuccess}
                errorShake={shakeCount}
                successPulse={verifySuccess}
                firstInputRef={firstBoxRef}
                onCompleteSubmit={submitCode}
              />
            </div>

            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex flex-wrap items-center gap-3">
                <button
                  type="button"
                  data-cursor="Click"
                  disabled={
                    verifying ||
                    verifySuccess ||
                    otpLocked ||
                    secondsLeft <= 0 ||
                    digits.join('').length !== OTP_LENGTH
                  }
                  onClick={() => submitCode()}
                  className="glass-pill inline-flex items-center justify-center gap-2 border-[#B9A7E8]/55 bg-[#6B4FBB]/60 px-7 py-3 font-heading text-xs font-semibold tracking-[0.1em] text-[#F5F3FA] uppercase disabled:opacity-50"
                >
                  <CheckCircle2 className="h-4 w-4" aria-hidden="true" />
                  <span>{verifying ? 'Verifying...' : verifySuccess ? 'Verified' : 'VERIFY'}</span>
                </button>

                <button
                  type="button"
                  data-cursor="Click"
                  disabled={
                    resending || resendCooldown > 0 || resendsRemaining <= 0 || otpLocked
                  }
                  onClick={handleResend}
                  className="glass-pill inline-flex items-center gap-2 px-4 py-3 text-xs font-semibold text-[#F5F3FA] disabled:opacity-50"
                >
                  <RefreshCw
                    className={`h-3.5 w-3.5 text-[#B9A7E8] ${resending ? 'animate-spin' : ''}`}
                    aria-hidden="true"
                  />
                  <span>
                    {resending
                      ? 'Resending...'
                      : resendCooldown > 0
                        ? `RESEND (${resendCooldown}s)`
                        : resendsRemaining <= 0
                          ? 'RESEND LIMIT'
                          : `RESEND (${resendsRemaining} left)`}
                  </span>
                </button>
              </div>

              <div className="flex items-center gap-4 text-xs">
                <button
                  type="button"
                  onClick={() => goToStep(1, -1)}
                  className="inline-flex items-center gap-1 font-medium text-[#B9A7E8] hover:text-[#F5F3FA]"
                >
                  <ArrowLeft className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>Back</span>
                </button>
                {canSwitchToKeystroke && (
                  <button
                    type="button"
                    onClick={onSwitchToKeystroke}
                    className="font-medium text-[#F5F3FA] hover:text-[#B9A7E8]"
                  >
                    Use a different method
                  </button>
                )}
              </div>
            </div>
          </motion.div>
        )}
      </AnimatePresence>
    </div>
  );
}
