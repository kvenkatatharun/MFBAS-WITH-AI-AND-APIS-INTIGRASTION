import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import { gsap } from 'gsap';
import {
  CheckCircle2,
  Eye,
  EyeOff,
  KeyRound,
  Loader2,
  Lock,
  Mail,
  Save,
  Shield,
  UserCog,
  X,
} from 'lucide-react';
import { OTP_LENGTH, OTP_TTL_SECONDS, evaluatePasswordStrength } from '../config/rules';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import { setCsrfToken } from '../services/authApi';
import {
  changeProfilePassword,
  confirmEmailChangeOtp,
  patchProfile,
  requestEmailChangeOtp,
} from '../services/avatarApi';
import AvatarUploader from './AvatarUploader';
import CountdownRing from './CountdownRing';
import OtpBoxes from './OtpBoxes';

/**
 * Slide-Over Glass Edit Profile Panel (Right Drawer, 450ms expo.out)
 * - Edits Username, Display Name (optional), Bio (max 120 chars) with optimistic UI + rollback
 * - Displays locked attributes read-only (Role, Tier/Band, Enrolled WPM) with reset hint
 * - Change Password section (current password, new strength meter, confirm, revokes other sessions)
 * - Change Email section (requests 5-digit OTP ZEN sent strictly to NEW email -> confirms via OtpBoxes)
 */
export default function EditProfilePanel({ profile, enrolledWpm, onProfileUpdated, onClose }) {
  const { setUser } = useAuth();
  const { showToast } = useToast();

  const drawerRef = useRef(null);
  const closingRef = useRef(false);
  const firstOtpRef = useRef(null);

  const [reducedMotion] = useState(() =>
    typeof window !== 'undefined' && window.matchMedia
      ? window.matchMedia('(prefers-reduced-motion: reduce)').matches
      : false
  );

  // Editable Profile Details
  const [username, setUsername] = useState(profile?.username || '');
  const [displayName, setDisplayName] = useState(profile?.displayName || '');
  const [bio, setBio] = useState(profile?.bio || '');
  const [savingProfile, setSavingProfile] = useState(false);

  // Change Password
  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [showPasswords, setShowPasswords] = useState(false);
  const [savingPassword, setSavingPassword] = useState(false);

  // Change Email via OTP ZEN ('email_change')
  const [newEmail, setNewEmail] = useState('');
  const [emailStep, setEmailStep] = useState('input'); // 'input' | 'verify'
  const [otpDigits, setOtpDigits] = useState(() => Array(OTP_LENGTH).fill(''));
  const [otpRemainingSec, setOtpRemainingSec] = useState(OTP_TTL_SECONDS);
  const [otpShake, setOtpShake] = useState(0);
  const [sendingEmailOtp, setSendingEmailOtp] = useState(false);
  const [confirmingEmail, setConfirmingEmail] = useState(false);

  const pwStrength = useMemo(() => evaluatePasswordStrength(newPassword), [newPassword]);

  // Body scroll lock while drawer is open
  useEffect(() => {
    const prev = document.body.style.overflow;
    document.body.style.overflow = 'hidden';
    return () => {
      document.body.style.overflow = prev;
    };
  }, []);

  // GSAP Slide-In from Right (450ms expo.out)
  useEffect(() => {
    const el = drawerRef.current;
    if (!el) return undefined;
    const ctx = gsap.context(() => {
      if (reducedMotion) {
        gsap.fromTo(el, { opacity: 0 }, { opacity: 1, duration: 0.16 });
        return;
      }
      gsap.fromTo(
        el,
        { xPercent: 100, opacity: 0.2 },
        { xPercent: 0, opacity: 1, duration: 0.45, ease: 'expo.out' }
      );
    }, drawerRef);
    return () => ctx.revert();
  }, [reducedMotion]);

  const handleClose = useCallback(() => {
    if (closingRef.current) return;
    closingRef.current = true;
    const el = drawerRef.current;
    if (!el || reducedMotion) {
      onClose?.();
      return;
    }
    gsap.to(el, {
      xPercent: 100,
      opacity: 0.2,
      duration: 0.3,
      ease: 'expo.in',
      onComplete: () => onClose?.(),
    });
  }, [onClose, reducedMotion]);

  useEffect(() => {
    const onKeyDown = (e) => {
      if (e.key === 'Escape') handleClose();
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [handleClose]);

  // OTP countdown timer when awaiting email-change confirmation
  useEffect(() => {
    if (emailStep !== 'verify' || otpRemainingSec <= 0) return undefined;
    const id = window.setInterval(() => {
      setOtpRemainingSec((s) => Math.max(0, s - 1));
    }, 1000);
    return () => window.clearInterval(id);
  }, [emailStep, otpRemainingSec]);

  const handleSaveDetails = async (e) => {
    e.preventDefault();
    const trimmedUser = username.trim();
    const trimmedDn = displayName.trim();
    const trimmedBio = bio.trim();

    if (trimmedUser.length < 3 || trimmedUser.length > 24) {
      showToast('Username must be between 3 and 24 characters.', 'error');
      return;
    }
    if (trimmedBio.length > 120) {
      showToast('Bio cannot exceed 120 characters.', 'error');
      return;
    }

    const previousSnapshot = {
      username: profile?.username || '',
      displayName: profile?.displayName || '',
      bio: profile?.bio || '',
    };

    // Optimistic immediate sync to Context + Dashboard header & Sidebar
    const optimisticPatch = {
      username: trimmedUser,
      displayName: trimmedDn,
      bio: trimmedBio,
    };
    setUser((prev) => (prev ? { ...prev, ...optimisticPatch } : prev));
    onProfileUpdated?.(optimisticPatch);
    setSavingProfile(true);

    try {
      const res = await patchProfile(optimisticPatch);
      if (res.csrfToken) setCsrfToken(res.csrfToken);
      if (res.profile) {
        setUser((prev) => (prev ? { ...prev, ...res.profile } : res.profile));
        onProfileUpdated?.(res.profile);
      }
      showToast(res.message || 'Profile updated.', 'success');
    } catch (err) {
      // Exact rollback if backend rejects duplicate username / validation / rate limit
      setUser((prev) => (prev ? { ...prev, ...previousSnapshot } : prev));
      onProfileUpdated?.(previousSnapshot);
      showToast(err?.message || 'Unable to update profile.', 'error');
    } finally {
      setSavingProfile(false);
    }
  };

  const handlePasswordSubmit = async (e) => {
    e.preventDefault();
    if (newPassword !== confirmPassword) {
      showToast('New passwords do not match.', 'error');
      return;
    }
    if (!pwStrength.valid) {
      showToast('New password must be 8+ chars with upper, lower, and a number.', 'error');
      return;
    }
    setSavingPassword(true);
    try {
      const res = await changeProfilePassword({
        currentPassword,
        newPassword,
        confirmPassword,
      });
      if (res.csrfToken) setCsrfToken(res.csrfToken);
      setCurrentPassword('');
      setNewPassword('');
      setConfirmPassword('');
      showToast(
        res.message || 'Password updated. Prior sessions signed out.',
        'success'
      );
    } catch (err) {
      showToast(err?.message || 'Failed to change password.', 'error');
    } finally {
      setSavingPassword(false);
    }
  };

  const handleRequestEmailOtp = async (e) => {
    e.preventDefault();
    const target = newEmail.trim().toLowerCase();
    if (!target || !target.includes('@')) {
      showToast('Enter a valid new email address.', 'error');
      return;
    }
    setSendingEmailOtp(true);
    try {
      const res = await requestEmailChangeOtp(target);
      setOtpDigits(Array(OTP_LENGTH).fill(''));
      setOtpRemainingSec(res.ttlSeconds || OTP_TTL_SECONDS);
      setEmailStep('verify');
      showToast(res.message || `OTP sent to ${target}.`, 'success');
      window.setTimeout(() => firstOtpRef.current?.focus(), 80);
    } catch (err) {
      showToast(err?.message || 'Could not send email verification code.', 'error');
    } finally {
      setSendingEmailOtp(false);
    }
  };

  const submitEmailConfirm = async (codeStr) => {
    const code = (codeStr || otpDigits.join('')).trim();
    if (code.length !== OTP_LENGTH) {
      showToast(`Enter the ${OTP_LENGTH}-digit code from your new email.`, 'error');
      return;
    }
    setConfirmingEmail(true);
    try {
      const res = await confirmEmailChangeOtp({
        newEmail: newEmail.trim().toLowerCase(),
        code,
      });
      if (res.profile) {
        setUser((prev) => (prev ? { ...prev, ...res.profile } : res.profile));
        onProfileUpdated?.(res.profile);
      }
      setEmailStep('input');
      setNewEmail('');
      setOtpDigits(Array(OTP_LENGTH).fill(''));
      showToast(res.message || 'Email address updated.', 'success');
    } catch (err) {
      setOtpShake((n) => n + 1);
      showToast(err?.message || 'Verification code invalid.', 'error');
    } finally {
      setConfirmingEmail(false);
    }
  };

  if (typeof document === 'undefined') return null;

  return createPortal(
    <div
      role="dialog"
      aria-modal="true"
      aria-label="Edit MFBAS Profile"
      onClick={(e) => {
        if (e.target === e.currentTarget) handleClose();
      }}
      className="fixed inset-0 z-[100] flex justify-end bg-[#07050D]/74"
    >
      <div
        ref={drawerRef}
        className="glass glass-strong flex h-full w-full max-w-lg flex-col overflow-hidden rounded-none border-l border-[#B9A7E8]/28 p-5 sm:rounded-l-[24px] sm:p-6"
        style={{ willChange: 'transform, opacity' }}
      >
        {/* Header */}
        <div className="flex shrink-0 items-center justify-between border-b border-white/10 pb-4">
          <div className="flex items-center gap-2.5">
            <span className="flex h-9 w-9 items-center justify-center rounded-xl border border-[#B9A7E8]/40 bg-[#6B4FBB]/30">
              <UserCog className="h-4 w-4 text-[#DCD3FA]" aria-hidden="true" />
            </span>
            <div>
              <p className="text-[10px] font-semibold tracking-[0.16em] text-[#B9A7E8] uppercase">
                Account Settings
              </p>
              <h2 className="font-heading text-lg font-bold text-[#F5F3FA]">Edit Profile</h2>
            </div>
          </div>

          <button
            type="button"
            aria-label="Close edit profile panel"
            onClick={handleClose}
            className="glass-pill inline-flex h-8 w-8 items-center justify-center text-[#B9A7E8] hover:text-[#F5F3FA]"
          >
            <X className="h-4 w-4" aria-hidden="true" />
          </button>
        </div>

        {/* Scrollable Inner Sections (all tiles use gradient + border, NO extra backdrop-filter) */}
        <div className="mt-4 flex-1 space-y-5 overflow-y-auto pr-1">
          {/* 1. Profile Picture Block */}
          <section className="glass-tile p-4">
            <h3 className="mb-3 text-xs font-semibold tracking-[0.1em] text-[#B9A7E8] uppercase">
              Profile Picture
            </h3>
            <AvatarUploader
              compact
              username={username || profile?.username}
              onAvatarChanged={(patch) => onProfileUpdated?.(patch)}
            />
          </section>

          {/* 2. Editable Profile Metadata */}
          <section className="glass-tile p-4">
            <h3 className="mb-3 text-xs font-semibold tracking-[0.1em] text-[#B9A7E8] uppercase">
              Identity Details
            </h3>
            <form onSubmit={handleSaveDetails} className="space-y-3">
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <div>
                  <label htmlFor="edit-username" className="mb-1 block text-xs text-[#B9A7E8]">
                    Username
                  </label>
                  <input
                    id="edit-username"
                    type="text"
                    required
                    minLength={3}
                    maxLength={24}
                    value={username}
                    onChange={(e) => setUsername(e.target.value)}
                    className="w-full rounded-xl border border-white/15 bg-[#07050D]/70 px-3 py-2 text-xs text-[#F5F3FA] focus:border-[#B9A7E8]/60 focus:outline-none"
                  />
                </div>
                <div>
                  <label htmlFor="edit-display-name" className="mb-1 block text-xs text-[#B9A7E8]">
                    Display Name (optional)
                  </label>
                  <input
                    id="edit-display-name"
                    type="text"
                    maxLength={48}
                    value={displayName}
                    onChange={(e) => setDisplayName(e.target.value)}
                    placeholder="Shown on Dashboard"
                    className="w-full rounded-xl border border-white/15 bg-[#07050D]/70 px-3 py-2 text-xs text-[#F5F3FA] placeholder:text-[#B9A7E8]/40 focus:border-[#B9A7E8]/60 focus:outline-none"
                  />
                </div>
              </div>

              <div>
                <div className="mb-1 flex items-center justify-between">
                  <label htmlFor="edit-bio" className="text-xs text-[#B9A7E8]">
                    Short Bio (optional)
                  </label>
                  <span className="text-[10px] font-mono text-[#B9A7E8]/70">
                    {bio.length}/120
                  </span>
                </div>
                <textarea
                  id="edit-bio"
                  rows={2}
                  maxLength={120}
                  value={bio}
                  onChange={(e) => setBio(e.target.value)}
                  placeholder="Biometric security notes or personal status..."
                  className="w-full resize-none rounded-xl border border-white/15 bg-[#07050D]/70 px-3 py-2 text-xs text-[#F5F3FA] placeholder:text-[#B9A7E8]/40 focus:border-[#B9A7E8]/60 focus:outline-none"
                />
              </div>

              <button
                type="submit"
                disabled={savingProfile}
                className="glass-pill inline-flex items-center gap-1.5 border-[#B9A7E8]/55 bg-[#6B4FBB]/45 px-4 py-2 text-xs font-semibold text-[#F5F3FA] hover:bg-[#6B4FBB]/65 disabled:opacity-50"
              >
                {savingProfile ? (
                  <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
                ) : (
                  <Save className="h-3.5 w-3.5 text-[#DCD3FA]" aria-hidden="true" />
                )}
                <span>{savingProfile ? 'Saving...' : 'Save Profile'}</span>
              </button>
            </form>
          </section>

          {/* 3. Locked Biometric Identity (Strictly Read-Only) */}
          <section className="glass-tile p-4">
            <div className="mb-2.5 flex items-center justify-between gap-2">
              <h3 className="flex items-center gap-1.5 text-xs font-semibold tracking-[0.1em] text-[#B9A7E8] uppercase">
                <Lock className="h-3.5 w-3.5" aria-hidden="true" />
                <span>Locked Security Attributes</span>
              </h3>
              <span className="text-[10px] text-[#B9A7E8]/75">
                Change via Reset Keystroke Analysis
              </span>
            </div>
            <div className="grid grid-cols-3 gap-2 text-xs">
              <div className="rounded-xl border border-white/10 bg-[#07050D]/55 p-2.5">
                <div className="text-[10px] text-[#B9A7E8]/70">Role</div>
                <div className="mt-0.5 font-semibold text-[#F5F3FA]">{profile?.role || 'USER'}</div>
              </div>
              <div className="rounded-xl border border-white/10 bg-[#07050D]/55 p-2.5">
                <div className="text-[10px] text-[#B9A7E8]/70">Locked Tier</div>
                <div className="mt-0.5 font-semibold text-[#DCD3FA]">{profile?.tier || 'OTP Only'}</div>
              </div>
              <div className="rounded-xl border border-white/10 bg-[#07050D]/55 p-2.5">
                <div className="text-[10px] text-[#B9A7E8]/70">Enrolled WPM</div>
                <div className="mt-0.5 font-semibold text-[#F5F3FA]">
                  {enrolledWpm ? `${enrolledWpm} WPM` : 'OTP Only'}
                </div>
              </div>
            </div>
          </section>

          {/* 4. Change Password */}
          <section className="glass-tile p-4">
            <div className="mb-3 flex items-center justify-between">
              <h3 className="flex items-center gap-1.5 text-xs font-semibold tracking-[0.1em] text-[#B9A7E8] uppercase">
                <KeyRound className="h-3.5 w-3.5" aria-hidden="true" />
                <span>Change Password</span>
              </h3>
              <button
                type="button"
                onClick={() => setShowPasswords((v) => !v)}
                className="inline-flex items-center gap-1 text-[11px] text-[#B9A7E8] hover:text-[#F5F3FA]"
              >
                {showPasswords ? <EyeOff className="h-3.5 w-3.5" /> : <Eye className="h-3.5 w-3.5" />}
                <span>{showPasswords ? 'Hide' : 'Show'}</span>
              </button>
            </div>
            <form onSubmit={handlePasswordSubmit} className="space-y-3">
              <input
                type={showPasswords ? 'text' : 'password'}
                required
                value={currentPassword}
                onChange={(e) => setCurrentPassword(e.target.value)}
                placeholder="Current password"
                className="w-full rounded-xl border border-white/15 bg-[#07050D]/70 px-3 py-2 text-xs text-[#F5F3FA] placeholder:text-[#B9A7E8]/40 focus:border-[#B9A7E8]/60 focus:outline-none"
              />
              <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
                <input
                  type={showPasswords ? 'text' : 'password'}
                  required
                  minLength={8}
                  value={newPassword}
                  onChange={(e) => setNewPassword(e.target.value)}
                  placeholder="New password"
                  className="w-full rounded-xl border border-white/15 bg-[#07050D]/70 px-3 py-2 text-xs text-[#F5F3FA] placeholder:text-[#B9A7E8]/40 focus:border-[#B9A7E8]/60 focus:outline-none"
                />
                <input
                  type={showPasswords ? 'text' : 'password'}
                  required
                  minLength={8}
                  value={confirmPassword}
                  onChange={(e) => setConfirmPassword(e.target.value)}
                  placeholder="Confirm new password"
                  className="w-full rounded-xl border border-white/15 bg-[#07050D]/70 px-3 py-2 text-xs text-[#F5F3FA] placeholder:text-[#B9A7E8]/40 focus:border-[#B9A7E8]/60 focus:outline-none"
                />
              </div>

              {newPassword && (
                <div className="flex items-center gap-2">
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
              )}

              <button
                type="submit"
                disabled={savingPassword}
                className="glass-pill inline-flex items-center gap-1.5 px-4 py-2 text-xs font-semibold text-[#F5F3FA] hover:border-[#B9A7E8]/55 disabled:opacity-50"
              >
                {savingPassword ? (
                  <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
                ) : (
                  <Shield className="h-3.5 w-3.5 text-[#B9A7E8]" aria-hidden="true" />
                )}
                <span>{savingPassword ? 'Updating...' : 'Update Password'}</span>
              </button>
            </form>
          </section>

          {/* 5. Change Email (OTP ZEN verified at NEW address, notices sent to OLD address) */}
          <section className="glass-tile p-4">
            <h3 className="mb-1 flex items-center gap-1.5 text-xs font-semibold tracking-[0.1em] text-[#B9A7E8] uppercase">
              <Mail className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Change Email Address</span>
            </h3>
            <p className="mb-3 text-[11px] text-[#B9A7E8]/75">
              Current: <strong className="text-[#F5F3FA]">{profile?.email}</strong>
            </p>

            {emailStep === 'input' ? (
              <form onSubmit={handleRequestEmailOtp} className="flex flex-col gap-2.5 sm:flex-row">
                <input
                  type="email"
                  required
                  value={newEmail}
                  onChange={(e) => setNewEmail(e.target.value)}
                  placeholder="Enter new Gmail/email"
                  className="flex-1 rounded-xl border border-white/15 bg-[#07050D]/70 px-3 py-2 text-xs text-[#F5F3FA] placeholder:text-[#B9A7E8]/40 focus:border-[#B9A7E8]/60 focus:outline-none"
                />
                <button
                  type="submit"
                  disabled={sendingEmailOtp}
                  className="glass-pill inline-flex shrink-0 items-center justify-center gap-1.5 border-[#B9A7E8]/50 bg-[#6B4FBB]/40 px-4 py-2 text-xs font-semibold text-[#F5F3FA] disabled:opacity-50"
                >
                  {sendingEmailOtp && <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />}
                  <span>Send Verification OTP</span>
                </button>
              </form>
            ) : (
              <div className="space-y-3">
                <p className="text-xs text-[#DCD3FA]">
                  Enter the 5-digit code sent to <strong>{newEmail.trim().toLowerCase()}</strong>:
                </p>

                <OtpBoxes
                  digits={otpDigits}
                  onChange={setOtpDigits}
                  disabled={confirmingEmail}
                  errorShake={otpShake}
                  firstInputRef={firstOtpRef}
                  onCompleteSubmit={submitEmailConfirm}
                />

                <CountdownRing remainingSeconds={otpRemainingSec} totalSeconds={OTP_TTL_SECONDS} />

                <div className="flex flex-wrap items-center gap-2">
                  <button
                    type="button"
                    disabled={confirmingEmail}
                    onClick={() => submitEmailConfirm()}
                    className="glass-pill inline-flex items-center gap-1.5 border-[#B9A7E8]/55 bg-[#6B4FBB]/50 px-4 py-2 text-xs font-semibold text-[#F5F3FA] disabled:opacity-50"
                  >
                    {confirmingEmail ? (
                      <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
                    ) : (
                      <CheckCircle2 className="h-3.5 w-3.5 text-[#DCD3FA]" aria-hidden="true" />
                    )}
                    <span>Confirm New Email</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => setEmailStep('input')}
                    className="text-xs text-[#B9A7E8] hover:text-[#F5F3FA]"
                  >
                    Change address
                  </button>
                </div>
              </div>
            )}
          </section>
        </div>
      </div>
    </div>,
    document.body
  );
}
