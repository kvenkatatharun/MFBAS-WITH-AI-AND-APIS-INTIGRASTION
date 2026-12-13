import { memo, useEffect, useMemo, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import { AnimatePresence, motion, useReducedMotion } from 'framer-motion';
import {
  CheckCircle2,
  Eye,
  EyeOff,
  Loader2,
  MailCheck,
  RefreshCw,
  ShieldCheck,
  Trash2,
  X,
} from 'lucide-react';
import {
  BACKUP_CODE_LENGTH,
  BACKUP_CODE_TTL_SECONDS,
  BACKUP_RESEND_COOLDOWN_SECONDS,
} from '../config/rules';
import { useToast } from '../context/ToastContext';
import { recoveryApi } from '../services/recoveryApi';
import CountdownRing from './CountdownRing';
import OtpBoxes from './OtpBoxes';

const STEP_EASE = [0.16, 1, 0.3, 1];
const EMPTY_CODE = () => Array(BACKUP_CODE_LENGTH).fill('');

const slideVariants = {
  enter: ({ dir, reduced }) =>
    reduced ? { opacity: 0 } : { opacity: 0, x: dir >= 0 ? 28 : -28 },
  center: ({ reduced }) =>
    reduced
      ? { opacity: 1, transition: { duration: 0.16 } }
      : { opacity: 1, x: 0, transition: { duration: 0.28, ease: STEP_EASE } },
  exit: ({ dir, reduced }) =>
    reduced
      ? { opacity: 0, transition: { duration: 0.12 } }
      : { opacity: 0, x: dir >= 0 ? -24 : 24, transition: { duration: 0.18, ease: STEP_EASE } },
};

function computeSecondsLeft(expiresAtIso) {
  if (!expiresAtIso) return BACKUP_CODE_TTL_SECONDS;
  const diff = Math.floor((new Date(expiresAtIso).getTime() - Date.now()) / 1000);
  return Math.max(0, Math.min(BACKUP_CODE_TTL_SECONDS, diff));
}

/**
 * Recovery Email (Backup Access) Card
 * - Priority security card placed directly below Profile Hero for MAIN accounts (USER & ADMIN)
 * - Hidden completely for sub accounts (layout gap collapses seamlessly)
 * - Supports 3 sliding states: none, pending verification (5-digit code + ring), and active
 */
const RecoveryEmailCard = memo(function RecoveryEmailCard({
  profile,
  initialRecovery = null,
  onRecoveryUpdated,
}) {
  const { showToast } = useToast();
  const reduced = useReducedMotion();

  const [recovery, setRecovery] = useState(initialRecovery);
  const [editingChange, setEditingChange] = useState(false);
  const [stepDir, setStepDir] = useState(1);
  const [successPulse, setSuccessPulse] = useState(false);

  // Add / Change Form
  const [backupEmailInput, setBackupEmailInput] = useState('');
  const [passwordInput, setPasswordInput] = useState('');
  const [showPw, setShowPw] = useState(false);
  const [submittingRequest, setSubmittingRequest] = useState(false);

  // Pending Verification State (for add / change)
  const [digits, setDigits] = useState(EMPTY_CODE);
  const [verifying, setVerifying] = useState(false);
  const [resending, setResending] = useState(false);
  const [cancelling, setCancelling] = useState(false);
  const [shakeCount, setShakeCount] = useState(0);
  const [secondsLeft, setSecondsLeft] = useState(() =>
    computeSecondsLeft(initialRecovery?.codeExpiresAt)
  );
  const [resendCooldown, setResendCooldown] = useState(
    initialRecovery?.resendCooldownSeconds || 0
  );
  const firstOtpRef = useRef(null);
  const verifyLockRef = useRef(false);

  // Remove Modal State (requires password + 5-digit code sent to Primary or Backup)
  const [removeOpen, setRemoveOpen] = useState(false);
  const [removeStep, setRemoveStep] = useState('request'); // 'request' | 'verify'
  const [removePassword, setRemovePassword] = useState('');
  const [useBackupInbox, setUseBackupInbox] = useState(false);
  const [removeDigits, setRemoveDigits] = useState(EMPTY_CODE);
  const [removeSecondsLeft, setRemoveSecondsLeft] = useState(BACKUP_CODE_TTL_SECONDS);
  const [removeSending, setRemoveSending] = useState(false);
  const [removeVerifying, setRemoveVerifying] = useState(false);
  const [removeShake, setRemoveShake] = useState(0);
  const firstRemoveOtpRef = useRef(null);

  const isSub = (profile?.accountType || 'main') === 'sub';

  // Sync incoming summary recovery snapshot cleanly without synchronous state thrash
  useEffect(() => {
    if (!initialRecovery) return;
    Promise.resolve().then(() => {
      setRecovery(initialRecovery);
      if (initialRecovery.status === 'pending') {
        setSecondsLeft(computeSecondsLeft(initialRecovery.codeExpiresAt));
        setResendCooldown(initialRecovery.resendCooldownSeconds || 0);
      }
    });
  }, [initialRecovery]);

  const applyRecoveryState = (nextState) => {
    setRecovery(nextState);
    if (nextState?.status === 'pending') {
      setSecondsLeft(computeSecondsLeft(nextState.codeExpiresAt));
      setResendCooldown(nextState.resendCooldownSeconds || 0);
    }
    onRecoveryUpdated?.(nextState);
  };

  // Determine current inline card view ('none' | 'pending' | 'active')
  const isRemovePending =
    recovery?.status === 'pending' && recovery?.pendingPurpose === 'remove';
  const isAddOrChangePending =
    recovery?.status === 'pending' && recovery?.pendingPurpose !== 'remove';

  const cardView = useMemo(() => {
    if (isAddOrChangePending) return 'pending';
    if (recovery?.hasBackup && !editingChange) return 'active';
    return 'none';
  }, [editingChange, isAddOrChangePending, recovery?.hasBackup]);

  // Countdown tick for active code windows
  useEffect(() => {
    if (!isAddOrChangePending && !(removeOpen && removeStep === 'verify')) return undefined;
    const id = window.setInterval(() => {
      if (isAddOrChangePending) {
        setSecondsLeft((s) => (s > 0 ? s - 1 : 0));
        setResendCooldown((c) => (c > 0 ? c - 1 : 0));
      }
      if (removeOpen && removeStep === 'verify') {
        setRemoveSecondsLeft((s) => (s > 0 ? s - 1 : 0));
      }
    }, 1000);
    return () => window.clearInterval(id);
  }, [isAddOrChangePending, removeOpen, removeStep]);

  useEffect(() => {
    if (cardView === 'pending') {
      const t = window.setTimeout(() => firstOtpRef.current?.focus(), 200);
      return () => window.clearTimeout(t);
    }
    return undefined;
  }, [cardView]);

  useEffect(() => {
    if (!removeOpen) return undefined;
    const onKey = (e) => {
      if (e.key === 'Escape' && !removeSending && !removeVerifying) {
        setRemoveOpen(false);
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [removeOpen, removeSending, removeVerifying]);

  // Never render Backup Access for sub accounts (layout closes gap seamlessly)
  if (isSub) return null;

  const handleSaveRequest = async (e) => {
    e.preventDefault();
    if (submittingRequest) return;
    setSubmittingRequest(true);
    try {
      const res = await recoveryApi.requestBackup({
        backupEmail: backupEmailInput.trim(),
        password: passwordInput,
      });
      setStepDir(1);
      setDigits(EMPTY_CODE());
      setPasswordInput('');
      setBackupEmailInput('');
      setEditingChange(false);
      applyRecoveryState(res.recovery);
      showToast(res.message || 'Verification code sent to backup email.', 'info');
    } catch (err) {
      showToast(err?.message || 'Could not start backup verification.', 'error');
    } finally {
      setSubmittingRequest(false);
    }
  };

  const submitVerify = async (overrideCode) => {
    const code = (overrideCode || digits.join('')).trim();
    if (verifyLockRef.current || code.length !== BACKUP_CODE_LENGTH) return;
    verifyLockRef.current = true;
    setVerifying(true);
    try {
      const res = await recoveryApi.verifyBackup(code);
      setStepDir(-1);
      setDigits(EMPTY_CODE());
      setEditingChange(false);
      setSuccessPulse(true);
      window.setTimeout(() => setSuccessPulse(false), 620);
      applyRecoveryState(res.recovery);
      showToast(res.message || 'Backup email verified and active.', 'success');
    } catch (err) {
      setShakeCount((c) => c + 1);
      setDigits(EMPTY_CODE());
      showToast(err?.message || 'Verification code did not match.', 'error');
      window.setTimeout(() => firstOtpRef.current?.focus(), 80);
    } finally {
      verifyLockRef.current = false;
      setVerifying(false);
    }
  };

  const handleResend = async () => {
    if (resending || resendCooldown > 0) return;
    setResending(true);
    try {
      const res = await recoveryApi.resendBackup();
      setDigits(EMPTY_CODE());
      setResendCooldown(res.recovery?.resendCooldownSeconds || BACKUP_RESEND_COOLDOWN_SECONDS);
      applyRecoveryState(res.recovery);
      showToast(res.message || 'New backup verification code sent.', 'info');
      firstOtpRef.current?.focus();
    } catch (err) {
      if (err?.retryAfterSeconds) setResendCooldown(err.retryAfterSeconds);
      showToast(err?.message || 'Could not resend code right now.', 'error');
    } finally {
      setResending(false);
    }
  };

  const handleCancelPending = async () => {
    if (cancelling) return;
    setCancelling(true);
    try {
      const res = await recoveryApi.cancelPending();
      setStepDir(-1);
      setDigits(EMPTY_CODE());
      setEditingChange(false);
      applyRecoveryState(res.recovery);
      showToast('Pending backup verification cancelled.', 'info');
    } catch (err) {
      showToast(err?.message || 'Could not cancel verification.', 'error');
    } finally {
      setCancelling(false);
    }
  };

  const openRemoveModal = () => {
    setRemoveStep(isRemovePending ? 'verify' : 'request');
    setRemovePassword('');
    setUseBackupInbox(false);
    setRemoveDigits(EMPTY_CODE());
    setRemoveSecondsLeft(
      isRemovePending ? computeSecondsLeft(recovery?.codeExpiresAt) : BACKUP_CODE_TTL_SECONDS
    );
    setRemoveOpen(true);
  };

  const handleSendRemoveCode = async (e) => {
    e.preventDefault();
    if (removeSending) return;
    setRemoveSending(true);
    try {
      const res = await recoveryApi.requestRemoveBackup({
        password: removePassword,
        useBackupInbox,
      });
      setRemoveStep('verify');
      setRemoveDigits(EMPTY_CODE());
      setRemoveSecondsLeft(BACKUP_CODE_TTL_SECONDS);
      applyRecoveryState(res.recovery);
      showToast(res.message || 'Removal confirmation code sent.', 'info');
      window.setTimeout(() => firstRemoveOtpRef.current?.focus(), 140);
    } catch (err) {
      showToast(err?.message || 'Unable to send removal code.', 'error');
    } finally {
      setRemoveSending(false);
    }
  };

  const handleConfirmRemove = async (e, overrideCode) => {
    if (e) e.preventDefault();
    const code = (overrideCode || removeDigits.join('')).trim();
    if (removeVerifying || code.length !== BACKUP_CODE_LENGTH) return;
    setRemoveVerifying(true);
    try {
      const res = await recoveryApi.verifyRemoveBackup({
        password: removePassword,
        code,
      });
      setRemoveOpen(false);
      setRemovePassword('');
      setRemoveDigits(EMPTY_CODE());
      setEditingChange(false);
      applyRecoveryState(res.recovery);
      showToast(res.message || 'Backup recovery email removed.', 'info');
    } catch (err) {
      setRemoveShake((c) => c + 1);
      setRemoveDigits(EMPTY_CODE());
      showToast(err?.message || 'Could not confirm backup removal.', 'error');
      window.setTimeout(() => firstRemoveOtpRef.current?.focus(), 80);
    } finally {
      setRemoveVerifying(false);
    }
  };

  return (
    <>
      <section
        data-dash-section
        aria-labelledby="recovery-card-heading"
        className={`glass mfbas-hover-lift rounded-[20px] border-[#B9A7E8]/35 p-5 sm:p-6 ${
          successPulse ? 'mfbas-violet-pulse' : ''
        }`}
      >
        {/* Top violet safety highlight bar */}
        <div
          aria-hidden="true"
          className="pointer-events-none absolute top-0 right-6 left-6 h-px bg-gradient-to-r from-transparent via-[#B9A7E8]/60 to-transparent"
        />

        <div className="flex flex-col gap-4 md:flex-row md:items-start md:justify-between">
          <div className="max-w-2xl space-y-2">
            <div className="flex flex-wrap items-center gap-2">
              <span className="glass-pill inline-flex items-center gap-1.5 border-[#B9A7E8]/50 bg-[#6B4FBB]/35 px-3 py-1 text-[11px] font-bold tracking-[0.12em] text-[#DCD3FA] uppercase">
                <ShieldCheck className="h-3.5 w-3.5 text-[#B9A7E8]" aria-hidden="true" />
                <span>BACKUP ACCESS</span>
              </span>

              {recovery?.isActive ? (
                <span className="glass-pill inline-flex items-center gap-1.5 border-[#B9A7E8]/55 bg-[#2A1B4E]/75 px-3 py-1 text-xs font-semibold text-[#F5F3FA]">
                  <span
                    aria-hidden="true"
                    className="mfbas-breathing-dot h-2 w-2 rounded-full bg-[#B9A7E8]"
                  />
                  <span>Active</span>
                </span>
              ) : recovery?.activationPending ? (
                <span className="glass-pill inline-flex items-center gap-1.5 border-[#B9A7E8]/40 px-3 py-1 text-xs font-semibold text-[#DCD3FA]">
                  <span>Activation Scheduled</span>
                </span>
              ) : cardView === 'pending' ? (
                <span className="glass-pill border-[#B9A7E8]/45 px-3 py-1 text-xs font-semibold text-[#DCD3FA]">
                  Waiting for verification
                </span>
              ) : (
                <span className="glass-pill px-3 py-1 text-xs font-medium text-[#B9A7E8]/80">
                  Not configured
                </span>
              )}
            </div>

            <h2 id="recovery-card-heading" className="font-heading text-lg font-bold text-[#F5F3FA]">
              Recovery Email
            </h2>

            <p className="text-sm leading-relaxed text-[#E5DFF5]/90">
              Add a backup Gmail so you can still log in if your primary email is blocked or
              unavailable. OTPs and security alerts will also be sent to this address.
            </p>
            <p className="text-xs font-medium text-[#B9A7E8]">
              This email can be used to log in as backup.
            </p>
          </div>

          {/* Right status / quick trigger when active */}
          {cardView === 'active' && (
            <div className="glass-tile flex flex-col gap-3 rounded-[16px] border-[#B9A7E8]/35 p-4 md:min-w-[300px]">
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-medium text-[#B9A7E8]">Verified Backup</span>
                <span className="font-mono text-sm font-semibold text-[#F5F3FA]">
                  {recovery?.maskedBackupEmail}
                </span>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  data-cursor="Edit"
                  onClick={() => {
                    setStepDir(1);
                    setEditingChange(true);
                  }}
                  className="glass-pill inline-flex min-h-[44px] flex-1 items-center justify-center border-[#B9A7E8]/55 bg-[#6B4FBB]/45 px-4 py-2 text-xs font-bold tracking-wider text-[#F5F3FA] uppercase hover:bg-[#6B4FBB]/65"
                >
                  Change Backup
                </button>
                <button
                  type="button"
                  data-cursor="Click"
                  onClick={openRemoveModal}
                  className="glass-pill inline-flex min-h-[44px] items-center justify-center gap-1.5 border-[#C4738E]/50 bg-[#4A2034]/45 px-4 py-2 text-xs font-semibold text-[#F2DCE2] hover:border-[#E39BB8]/70"
                >
                  <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>REMOVE</span>
                </button>
              </div>
            </div>
          )}
        </div>

        {/* Sliding Inline Steps for Adding / Changing / Verifying */}
        {cardView !== 'active' && (
          <div className="mt-4 overflow-hidden border-t border-white/10 pt-4">
            <AnimatePresence mode="wait" initial={false} custom={{ dir: stepDir, reduced }}>
              {cardView === 'none' ? (
                <motion.form
                  key="recovery-form"
                  custom={{ dir: stepDir, reduced }}
                  variants={slideVariants}
                  initial="enter"
                  animate="center"
                  exit="exit"
                  onSubmit={handleSaveRequest}
                  className="grid grid-cols-1 gap-3 md:grid-cols-12 md:items-end"
                  style={{ willChange: reduced ? 'opacity' : 'transform, opacity' }}
                >
                  <div className="md:col-span-5">
                    <label
                      htmlFor="recovery-backup-email"
                      className="mb-1.5 block text-xs font-medium text-[#B9A7E8]"
                    >
                      Backup Gmail Address
                    </label>
                    <input
                      id="recovery-backup-email"
                      type="email"
                      required
                      maxLength={120}
                      value={backupEmailInput}
                      onChange={(e) => setBackupEmailInput(e.target.value)}
                      placeholder="backup.name@gmail.com"
                      className="min-h-[44px] w-full rounded-xl border border-white/15 bg-[#07050D]/70 px-3.5 py-2.5 text-sm text-[#F5F3FA] placeholder:text-[#B9A7E8]/40 focus:border-[#B9A7E8]/60 focus:outline-none"
                    />
                  </div>

                  <div className="md:col-span-4">
                    <label
                      htmlFor="recovery-account-pw"
                      className="mb-1.5 block text-xs font-medium text-[#B9A7E8]"
                    >
                      Confirm Password
                    </label>
                    <div className="relative">
                      <input
                        id="recovery-account-pw"
                        type={showPw ? 'text' : 'password'}
                        required
                        maxLength={128}
                        value={passwordInput}
                        onChange={(e) => setPasswordInput(e.target.value)}
                        placeholder="Account password"
                        className="min-h-[44px] w-full rounded-xl border border-white/15 bg-[#07050D]/70 px-3.5 py-2.5 pr-11 text-sm text-[#F5F3FA] placeholder:text-[#B9A7E8]/40 focus:border-[#B9A7E8]/60 focus:outline-none"
                      />
                      <button
                        type="button"
                        aria-label={showPw ? 'Hide password' : 'Show password'}
                        onClick={() => setShowPw((v) => !v)}
                        className="absolute inset-y-0 right-1 flex min-w-[40px] items-center justify-center text-[#B9A7E8]/80 hover:text-[#F5F3FA]"
                      >
                        {showPw ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                      </button>
                    </div>
                  </div>

                  <div className="flex flex-wrap items-center gap-2 md:col-span-3">
                    <button
                      type="submit"
                      data-cursor="Click"
                      disabled={submittingRequest}
                      className="glass-pill inline-flex min-h-[44px] flex-1 items-center justify-center gap-2 border-[#B9A7E8]/60 bg-[#6B4FBB]/60 px-5 py-2.5 font-heading text-xs font-bold tracking-wider text-[#F5F3FA] uppercase hover:bg-[#6B4FBB]/80 disabled:opacity-50"
                    >
                      {submittingRequest ? (
                        <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
                      ) : (
                        <MailCheck className="h-3.5 w-3.5" aria-hidden="true" />
                      )}
                      <span>{submittingRequest ? 'Sending...' : 'SAVE'}</span>
                    </button>

                    {editingChange && (
                      <button
                        type="button"
                        onClick={() => {
                          setStepDir(-1);
                          setEditingChange(false);
                        }}
                        className="glass-pill inline-flex min-h-[44px] items-center justify-center px-3.5 py-2 text-xs font-semibold text-[#B9A7E8] hover:text-[#F5F3FA]"
                      >
                        Cancel
                      </button>
                    )}
                  </div>
                </motion.form>
              ) : (
                <motion.div
                  key="recovery-verify"
                  custom={{ dir: stepDir, reduced }}
                  variants={slideVariants}
                  initial="enter"
                  animate="center"
                  exit="exit"
                  className="space-y-4"
                  style={{ willChange: reduced ? 'opacity' : 'transform, opacity' }}
                >
                  <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="text-[#DCD3FA]">
                        Enter the 5-digit code sent to{' '}
                        <strong className="font-mono text-[#F5F3FA]">
                          {recovery?.maskedPendingEmail}
                        </strong>
                      </span>
                    </div>
                    <button
                      type="button"
                      disabled={cancelling}
                      onClick={handleCancelPending}
                      className="inline-flex min-h-[36px] items-center gap-1 text-xs font-medium text-[#E8B8C8] hover:text-[#F5F3FA]"
                    >
                      <X className="h-3.5 w-3.5" aria-hidden="true" />
                      <span>{cancelling ? 'Cancelling...' : 'Cancel'}</span>
                    </button>
                  </div>

                  <div className="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
                    <div className="space-y-3">
                      <OtpBoxes
                        digits={digits}
                        onChange={setDigits}
                        disabled={verifying}
                        errorShake={shakeCount}
                        firstInputRef={firstOtpRef}
                        onCompleteSubmit={(joined) => submitVerify(joined)}
                      />

                      <div className="flex flex-wrap items-center gap-2.5">
                        <button
                          type="button"
                          disabled={verifying || digits.join('').length !== BACKUP_CODE_LENGTH}
                          onClick={() => submitVerify()}
                          className="glass-pill inline-flex min-h-[44px] items-center justify-center gap-2 border-[#B9A7E8]/60 bg-[#6B4FBB]/60 px-5 py-2 text-xs font-bold tracking-wider text-[#F5F3FA] uppercase disabled:opacity-45"
                        >
                          {verifying ? (
                            <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
                          ) : (
                            <CheckCircle2 className="h-3.5 w-3.5" aria-hidden="true" />
                          )}
                          <span>{verifying ? 'Verifying...' : 'Verify Backup'}</span>
                        </button>

                        <button
                          type="button"
                          disabled={resending || resendCooldown > 0}
                          onClick={handleResend}
                          className="glass-pill inline-flex min-h-[44px] items-center gap-1.5 px-4 py-2 text-xs font-semibold text-[#DCD3FA] hover:border-[#B9A7E8]/55 disabled:opacity-50"
                        >
                          <RefreshCw
                            className={`h-3.5 w-3.5 ${resending ? 'animate-spin' : ''}`}
                            aria-hidden="true"
                          />
                          <span>
                            {resendCooldown > 0 ? `Resend (${resendCooldown}s)` : 'Resend'}
                          </span>
                        </button>
                      </div>
                    </div>

                    <CountdownRing
                      remainingSeconds={secondsLeft}
                      totalSeconds={BACKUP_CODE_TTL_SECONDS}
                    />
                  </div>
                </motion.div>
              )}
            </AnimatePresence>
          </div>
        )}
      </section>

      {/* Remove Backup Confirmation Modal (Password + 5-digit Confirmation Code) */}
      {removeOpen &&
        createPortal(
          <div
            role="dialog"
            aria-modal="true"
            aria-labelledby="remove-backup-title"
            className="fixed inset-0 z-[9975] flex items-center justify-center bg-[#07050D]/80 px-4"
          >
            <div className="glass glass-strong w-full max-w-md rounded-[20px] border-[#C4738E]/45 p-6 shadow-2xl">
              <div className="mb-3 flex items-center justify-between gap-2">
                <h3
                  id="remove-backup-title"
                  className="font-heading text-lg font-bold text-[#F5F3FA]"
                >
                  Remove Recovery Email
                </h3>
                <button
                  type="button"
                  aria-label="Close remove backup dialog"
                  onClick={() => setRemoveOpen(false)}
                  className="flex min-h-[40px] min-w-[40px] items-center justify-center rounded-full text-[#B9A7E8] hover:bg-white/10"
                >
                  <X className="h-4 w-4" />
                </button>
              </div>

              {removeStep === 'request' ? (
                <form onSubmit={handleSendRemoveCode} className="space-y-4">
                  <p className="text-xs leading-relaxed text-[#E5DFF5]/85">
                    Removing <strong>{recovery?.maskedBackupEmail}</strong> disables backup login and
                    dual-inbox security alerts. Enter your password to send a 5-digit confirmation
                    code.
                  </p>

                  <div>
                    <label
                      htmlFor="rm-backup-password"
                      className="mb-1.5 block text-xs font-medium text-[#B9A7E8]"
                    >
                      Account Password
                    </label>
                    <input
                      id="rm-backup-password"
                      type="password"
                      required
                      value={removePassword}
                      onChange={(e) => setRemovePassword(e.target.value)}
                      placeholder="Enter account password"
                      className="min-h-[44px] w-full rounded-xl border border-white/15 bg-[#07050D]/75 px-3.5 py-2.5 text-sm text-[#F5F3FA] focus:border-[#C4738E]/60 focus:outline-none"
                    />
                  </div>

                  <label className="flex cursor-pointer items-center gap-2 text-xs text-[#DCD3FA]">
                    <input
                      type="checkbox"
                      checked={useBackupInbox}
                      onChange={(e) => setUseBackupInbox(e.target.checked)}
                      className="h-4 w-4 accent-[#B9A7E8]"
                    />
                    <span>Primary email unavailable? Send code to backup email instead</span>
                  </label>

                  <button
                    type="submit"
                    disabled={removeSending}
                    className="glass-pill min-h-[44px] w-full border-[#C4738E]/60 bg-[#6A2B46]/80 py-2.5 font-heading text-xs font-bold tracking-wider text-[#F5F3FA] uppercase disabled:opacity-50"
                  >
                    {removeSending ? 'Sending Code...' : 'Send Confirmation Code'}
                  </button>
                </form>
              ) : (
                <form onSubmit={(e) => handleConfirmRemove(e)} className="space-y-4">
                  <p className="text-xs leading-relaxed text-[#DCD3FA]">
                    Enter your password and the 5-digit code sent to your{' '}
                    <strong>
                      {recovery?.codeTargetInbox === 'backup' ? 'backup' : 'primary'}
                    </strong>{' '}
                    email to confirm removal.
                  </p>

                  <div>
                    <label
                      htmlFor="rm-verify-password"
                      className="mb-1.5 block text-xs font-medium text-[#B9A7E8]"
                    >
                      Account Password
                    </label>
                    <input
                      id="rm-verify-password"
                      type="password"
                      required
                      value={removePassword}
                      onChange={(e) => setRemovePassword(e.target.value)}
                      placeholder="Confirm account password"
                      className="min-h-[44px] w-full rounded-xl border border-white/15 bg-[#07050D]/75 px-3.5 py-2.5 text-sm text-[#F5F3FA] focus:border-[#C4738E]/60 focus:outline-none"
                    />
                  </div>

                  <OtpBoxes
                    digits={removeDigits}
                    onChange={setRemoveDigits}
                    disabled={removeVerifying}
                    errorShake={removeShake}
                    firstInputRef={firstRemoveOtpRef}
                    onCompleteSubmit={(joined) => handleConfirmRemove(null, joined)}
                  />

                  <CountdownRing
                    remainingSeconds={removeSecondsLeft}
                    totalSeconds={BACKUP_CODE_TTL_SECONDS}
                  />

                  <button
                    type="submit"
                    disabled={removeVerifying || removeDigits.join('').length !== BACKUP_CODE_LENGTH}
                    className="glass-pill min-h-[44px] w-full border-[#C4738E]/60 bg-[#6A2B46]/80 py-2.5 font-heading text-xs font-bold tracking-wider text-[#F5F3FA] uppercase disabled:opacity-45"
                  >
                    {removeVerifying ? 'Removing...' : 'Confirm & Remove Backup'}
                  </button>
                </form>
              )}
            </div>
          </div>,
          document.body
        )}
    </>
  );
});

export default RecoveryEmailCard;
