import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import { gsap } from 'gsap';
import {
  Eye,
  EyeOff,
  KeyRound,
  Loader2,
  Mail,
  Shield,
  Sparkles,
  UserPlus,
  X,
} from 'lucide-react';
import { evaluatePasswordStrength } from '../../config/rules';
import { useToast } from '../../context/ToastContext';

/**
 * Shared Sliding Glass Add Account Panel
 * - Phone (<640px): full-screen (100dvh) bottom glass sheet sliding up from bottom + safe-area inset padding
 * - Tablet/iPad/Desktop (>=640px): 420px right-hand glass drawer sliding in (450ms expo.out)
 * - Fields stagger in (40ms transform + opacity), focused inputs scroll cleanly above phone keyboards
 * - Submits Role, Username, Optional Display Name, Email, Password + Confirm (plus optional main password)
 */
export default function AddAccountPanel({ permissions, onSubmitCreate, onClose }) {
  const { showToast } = useToast();
  const drawerRef = useRef(null);
  const fieldsWrapRef = useRef(null);
  const closingRef = useRef(false);

  const [reducedMotion] = useState(() =>
    typeof window !== 'undefined' && window.matchMedia
      ? window.matchMedia('(prefers-reduced-motion: reduce)').matches
      : false
  );

  const defaultRole = permissions.allowedTargetRoles[0] || 'USER';
  const [role, setRole] = useState(defaultRole);
  const [username, setUsername] = useState('');
  const [displayName, setDisplayName] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [mainPassword, setMainPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [pulseSuccess, setPulseSuccess] = useState(false);

  const pwStrength = useMemo(() => evaluatePasswordStrength(password), [password]);
  const passwordsMatch = !confirmPassword || password === confirmPassword;

  // Lock page scroll while panel is mounted
  useEffect(() => {
    const prev = document.body.style.overflow;
    document.body.style.overflow = 'hidden';
    return () => {
      document.body.style.overflow = prev;
    };
  }, []);

  // GSAP Slide Entrance (bottom sheet on mobile, right drawer on tablet/desktop, 450ms expo.out + 40ms stagger)
  useEffect(() => {
    const el = drawerRef.current;
    const fieldsHost = fieldsWrapRef.current;
    if (!el) return undefined;

    const isMobileSheet = typeof window !== 'undefined' && window.innerWidth < 640;
    const ctx = gsap.context(() => {
      if (reducedMotion) {
        gsap.fromTo(el, { opacity: 0 }, { opacity: 1, duration: 0.16 });
        return;
      }

      gsap.fromTo(
        el,
        isMobileSheet ? { yPercent: 100, opacity: 0.25 } : { xPercent: 100, opacity: 0.25 },
        isMobileSheet
          ? { yPercent: 0, opacity: 1, duration: 0.45, ease: 'expo.out' }
          : { xPercent: 0, opacity: 1, duration: 0.45, ease: 'expo.out' }
      );

      if (fieldsHost) {
        const staggerTargets = fieldsHost.querySelectorAll('[data-add-stagger]');
        if (staggerTargets.length) {
          gsap.fromTo(
            staggerTargets,
            { y: 12, opacity: 0 },
            {
              y: 0,
              opacity: 1,
              duration: 0.34,
              stagger: 0.04,
              ease: 'expo.out',
              clearProps: 'transform,opacity',
            }
          );
        }
      }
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
    const isMobileSheet = typeof window !== 'undefined' && window.innerWidth < 640;
    gsap.to(el, {
      ...(isMobileSheet ? { yPercent: 100 } : { xPercent: 100 }),
      opacity: 0.2,
      duration: 0.28,
      ease: 'expo.in',
      onComplete: () => onClose?.(),
    });
  }, [onClose, reducedMotion]);

  useEffect(() => {
    const onKey = (e) => {
      if (e.key === 'Escape') handleClose();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [handleClose]);

  const scrollFieldIntoView = (e) => {
    if (typeof e?.currentTarget?.scrollIntoView === 'function') {
      window.setTimeout(() => {
        e.currentTarget?.scrollIntoView?.({ block: 'center', behavior: 'smooth' });
      }, 120);
    }
  };

  const handleSubmit = async (e) => {
    e.preventDefault();
    if (submitting) return;

    if (!pwStrength.valid) {
      showToast('Password needs 8+ characters with upper, lower, and a number.', 'error');
      return;
    }
    if (password !== confirmPassword) {
      showToast('Passwords do not match.', 'error');
      return;
    }

    setSubmitting(true);
    const payload = {
      role: activeRole,
      username: username.trim(),
      display_name: displayName.trim(),
      email: email.trim().toLowerCase(),
      password,
      ...(permissions.requirePasswordOnAdd ? { mainPassword } : {}),
    };

    try {
      await onSubmitCreate?.(payload);
      setPulseSuccess(true);
      window.setTimeout(() => {
        handleClose();
      }, reducedMotion ? 80 : 280);
    } catch {
      setSubmitting(false);
    }
  };

  const lockedRoleOnly = permissions.allowedTargetRoles.length === 1;
  const activeRole = lockedRoleOnly ? permissions.allowedTargetRoles[0] : role;

  return createPortal(
    <div className="fixed inset-0 z-[9970] flex items-end justify-end sm:items-stretch">
      <div
        aria-hidden="true"
        onClick={handleClose}
        className="fixed inset-0 bg-[#07050D]/75 transition-opacity"
      />

      <div
        ref={drawerRef}
        role="dialog"
        aria-modal="true"
        aria-labelledby="add-account-title"
        className={`glass glass-strong relative z-10 flex h-[100dvh] w-full flex-col overflow-hidden rounded-t-2xl border-t border-white/15 bg-[#120B24]/95 shadow-2xl sm:w-[420px] sm:rounded-none sm:border-t-0 sm:border-l sm:border-white/15 ${
          pulseSuccess ? 'ring-2 ring-[#B9A7E8]/75' : ''
        }`}
      >
        {/* Top Fixed Header */}
        <div className="flex shrink-0 items-center justify-between border-b border-white/10 px-5 py-4">
          <div className="flex items-center gap-2.5">
            <span className="glass-pill flex h-9 w-9 items-center justify-center rounded-full">
              <UserPlus className="h-4 w-4 text-[#B9A7E8]" aria-hidden="true" />
            </span>
            <div>
              <h2 id="add-account-title" className="font-heading text-base font-bold text-[#F5F3FA]">
                Add Sub Account
              </h2>
              <p className="text-[11px] text-[#B9A7E8]/80">
                OTP ZEN enabled · Optional desktop keystroke
              </p>
            </div>
          </div>
          <button
            type="button"
            aria-label="Close Add Account panel"
            onClick={handleClose}
            className="glass-pill flex min-h-[44px] min-w-[44px] items-center justify-center rounded-full text-[#DCD3FA] hover:border-[#B9A7E8]/60"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {/* Scrollable Body (respects iPhone safe-area bottom + soft keyboards) */}
        <form
          ref={fieldsWrapRef}
          onSubmit={handleSubmit}
          className="flex flex-1 flex-col gap-4 overflow-y-auto px-5 pt-5 pb-[calc(1.25rem+env(safe-area-inset-bottom))]"
        >
          {/* Role Selector (strictly shows primary account role only when sameRoleOnly is true) */}
          <div data-add-stagger className="glass-tile p-3.5">
            <div className="mb-2 flex items-center justify-between gap-2">
              <span className="inline-flex items-center gap-1.5 text-xs font-semibold tracking-wider text-[#B9A7E8] uppercase">
                <Shield className="h-3.5 w-3.5" aria-hidden="true" />
                Account Role
              </span>
              {lockedRoleOnly && (
                <span className="text-[10px] text-[#B9A7E8]/80">
                  Matches primary {activeRole}
                </span>
              )}
            </div>

            {lockedRoleOnly ? (
              <div className="flex min-h-[44px] items-center justify-between rounded-xl border border-[#B9A7E8]/65 bg-[#6B4FBB]/45 px-3.5 text-xs font-bold tracking-wider text-[#F5F3FA] uppercase">
                <span>{activeRole}</span>
                <span className="text-[10px] font-medium tracking-normal text-[#DCD3FA] normal-case">
                  Inherited from primary account
                </span>
              </div>
            ) : (
              <div className="grid grid-cols-2 gap-2">
                {permissions.allowedTargetRoles.map((option) => {
                  const selected = activeRole === option;
                  return (
                    <button
                      key={option}
                      type="button"
                      onClick={() => setRole(option)}
                      className={`min-h-[44px] rounded-xl border text-xs font-semibold tracking-wider uppercase transition-transform duration-150 ${
                        selected
                          ? 'border-[#B9A7E8]/70 bg-[#6B4FBB]/55 text-[#F5F3FA]'
                          : 'border-white/10 bg-[#07050D]/55 text-[#B9A7E8] hover:border-white/25'
                      }`}
                    >
                      {option}
                    </button>
                  );
                })}
              </div>
            )}
          </div>

          <div data-add-stagger>
            <label htmlFor="sub-username" className="mb-1.5 block text-xs font-medium text-[#B9A7E8]">
              Username
            </label>
            <input
              id="sub-username"
              type="text"
              inputMode="text"
              autoComplete="username"
              required
              minLength={3}
              maxLength={24}
              value={username}
              onFocus={scrollFieldIntoView}
              onChange={(e) => setUsername(e.target.value)}
              placeholder="e.g. sub_member_1"
              className="min-h-[44px] w-full rounded-xl border border-white/15 bg-[#07050D]/70 px-3.5 py-2.5 text-sm text-[#F5F3FA] placeholder:text-[#B9A7E8]/40 focus:border-[#B9A7E8]/60 focus:outline-none"
            />
          </div>

          <div data-add-stagger>
            <label htmlFor="sub-display-name" className="mb-1.5 block text-xs font-medium text-[#B9A7E8]">
              Display Name <span className="text-[#B9A7E8]/55">(optional)</span>
            </label>
            <input
              id="sub-display-name"
              type="text"
              inputMode="text"
              autoComplete="name"
              maxLength={48}
              value={displayName}
              onFocus={scrollFieldIntoView}
              onChange={(e) => setDisplayName(e.target.value)}
              placeholder="Friendly name shown on Dashboard"
              className="min-h-[44px] w-full rounded-xl border border-white/15 bg-[#07050D]/70 px-3.5 py-2.5 text-sm text-[#F5F3FA] placeholder:text-[#B9A7E8]/40 focus:border-[#B9A7E8]/60 focus:outline-none"
            />
          </div>

          <div data-add-stagger>
            <label htmlFor="sub-email" className="mb-1.5 block text-xs font-medium text-[#B9A7E8]">
              Email Address
            </label>
            <div className="relative">
              <Mail
                className="pointer-events-none absolute top-1/2 left-3.5 h-4 w-4 -translate-y-1/2 text-[#B9A7E8]/60"
                aria-hidden="true"
              />
              <input
                id="sub-email"
                type="email"
                inputMode="email"
                autoComplete="email"
                required
                maxLength={120}
                value={email}
                onFocus={scrollFieldIntoView}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="member@gmail.com"
                className="min-h-[44px] w-full rounded-xl border border-white/15 bg-[#07050D]/70 py-2.5 pr-3.5 pl-10 text-sm text-[#F5F3FA] placeholder:text-[#B9A7E8]/40 focus:border-[#B9A7E8]/60 focus:outline-none"
              />
            </div>
          </div>

          <div data-add-stagger className="space-y-3">
            <div>
              <div className="mb-1.5 flex items-center justify-between">
                <label htmlFor="sub-password" className="text-xs font-medium text-[#B9A7E8]">
                  Password
                </label>
                <button
                  type="button"
                  onClick={() => setShowPassword((s) => !s)}
                  className="inline-flex min-h-[28px] items-center gap-1 text-[11px] text-[#B9A7E8] hover:text-[#F5F3FA]"
                >
                  {showPassword ? <EyeOff className="h-3.5 w-3.5" /> : <Eye className="h-3.5 w-3.5" />}
                  <span>{showPassword ? 'Hide' : 'Show'}</span>
                </button>
              </div>
              <input
                id="sub-password"
                type={showPassword ? 'text' : 'password'}
                autoComplete="new-password"
                required
                minLength={8}
                maxLength={128}
                value={password}
                onFocus={scrollFieldIntoView}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="Min 8 chars, upper/lower/digit"
                className="min-h-[44px] w-full rounded-xl border border-white/15 bg-[#07050D]/70 px-3.5 py-2.5 text-sm text-[#F5F3FA] placeholder:text-[#B9A7E8]/40 focus:border-[#B9A7E8]/60 focus:outline-none"
              />
              {password && (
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
              )}
            </div>

            <div>
              <label htmlFor="sub-confirm-password" className="mb-1.5 block text-xs font-medium text-[#B9A7E8]">
                Confirm Password
              </label>
              <input
                id="sub-confirm-password"
                type={showPassword ? 'text' : 'password'}
                autoComplete="new-password"
                required
                minLength={8}
                maxLength={128}
                value={confirmPassword}
                onFocus={scrollFieldIntoView}
                onChange={(e) => setConfirmPassword(e.target.value)}
                placeholder="Re-enter sub account password"
                className={`min-h-[44px] w-full rounded-xl border bg-[#07050D]/70 px-3.5 py-2.5 text-sm text-[#F5F3FA] placeholder:text-[#B9A7E8]/40 focus:outline-none ${
                  passwordsMatch ? 'border-white/15 focus:border-[#B9A7E8]/60' : 'border-[#C4738E]/70'
                }`}
              />
              {!passwordsMatch && (
                <p className="mt-1 text-[11px] text-[#E8B8C8]">Passwords do not match.</p>
              )}
            </div>
          </div>

          {permissions.requirePasswordOnAdd && (
            <div data-add-stagger>
              <label htmlFor="sub-main-password" className="mb-1.5 block text-xs font-medium text-[#B9A7E8]">
                Main Account Password
              </label>
              <input
                id="sub-main-password"
                type="password"
                autoComplete="current-password"
                required
                value={mainPassword}
                onFocus={scrollFieldIntoView}
                onChange={(e) => setMainPassword(e.target.value)}
                placeholder="Confirm your current main password"
                className="min-h-[44px] w-full rounded-xl border border-[#B9A7E8]/35 bg-[#07050D]/70 px-3.5 py-2.5 text-sm text-[#F5F3FA] focus:border-[#B9A7E8]/65 focus:outline-none"
              />
            </div>
          )}

          <div
            data-add-stagger
            className="glass-tile flex items-start gap-2.5 border-[#B9A7E8]/30 p-3 text-xs leading-relaxed text-[#DCD3FA]"
          >
            <KeyRound className="mt-0.5 h-4 w-4 shrink-0 text-[#B9A7E8]" aria-hidden="true" />
            <span>
              This account signs in with <strong>OTP ZEN</strong>. It can add a Keystroke profile later from a desktop or laptop.
            </span>
          </div>

          <div data-add-stagger className="mt-auto pt-2">
            <button
              type="submit"
              disabled={submitting || !passwordsMatch}
              className="glass-pill flex min-h-[48px] w-full items-center justify-center gap-2 border-[#B9A7E8]/65 bg-[#6B4FBB]/70 px-5 py-3 font-heading text-xs font-bold tracking-[0.14em] text-[#F5F3FA] uppercase transition-transform hover:scale-[1.01] disabled:cursor-not-allowed disabled:opacity-50"
            >
              {submitting ? (
                <>
                  <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
                  <span>Creating Account...</span>
                </>
              ) : (
                <>
                  <Sparkles className="h-4 w-4 text-[#DCD3FA]" aria-hidden="true" />
                  <span>CREATE ACCOUNT</span>
                </>
              )}
            </button>
          </div>
        </form>
      </div>
    </div>,
    document.body
  );
}
