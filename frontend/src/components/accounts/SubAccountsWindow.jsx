import { useCallback, useEffect, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import { gsap } from 'gsap';
import { Loader2, ShieldAlert, UserPlus, Users, X } from 'lucide-react';
import SubAccountCard from './SubAccountCard';

/**
 * Shared Linked Sub Accounts Modal Window
 * - Full-height sheet (100dvh) on mobile; centered glass dialog on tablet/desktop
 * - Single backdrop-filter on modal shell; inner SubAccountCards use .glass-tile
 * - 2 skeleton cards while loading, empty state CTA, 1-column mobile / 2-column tablet & desktop grid
 * - One-hand accessible Remove confirm modal requiring typed sub username + main password
 */
export default function SubAccountsWindow({
  items,
  loading,
  slotsLabel,
  canAdd,
  canRemove,
  switchingId = null,
  onOpenAdd,
  onLoginSubAccount,
  onConfirmRemove,
  onClose,
}) {
  const modalRef = useRef(null);
  const gridRef = useRef(null);
  const closingRef = useRef(false);

  const [reducedMotion] = useState(() =>
    typeof window !== 'undefined' && window.matchMedia
      ? window.matchMedia('(prefers-reduced-motion: reduce)').matches
      : false
  );

  const [removeTarget, setRemoveTarget] = useState(null);
  const [confirmUsername, setConfirmUsername] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [removing, setRemoving] = useState(false);

  useEffect(() => {
    const prev = document.body.style.overflow;
    document.body.style.overflow = 'hidden';
    return () => {
      document.body.style.overflow = prev;
    };
  }, []);

  useEffect(() => {
    const el = modalRef.current;
    const grid = gridRef.current;
    if (!el) return undefined;

    const ctx = gsap.context(() => {
      if (reducedMotion) {
        gsap.fromTo(el, { opacity: 0 }, { opacity: 1, duration: 0.16 });
        return;
      }
      gsap.fromTo(
        el,
        { scale: 0.96, opacity: 0, rotateX: 4, transformPerspective: 1000 },
        { scale: 1, opacity: 1, rotateX: 0, duration: 0.45, ease: 'expo.out', clearProps: 'transform' }
      );
      if (grid) {
        const cards = grid.querySelectorAll('[data-sub-card]');
        if (cards.length) {
          gsap.fromTo(
            cards,
            { y: 12, opacity: 0 },
            { y: 0, opacity: 1, duration: 0.35, stagger: 0.05, ease: 'expo.out', clearProps: 'transform,opacity' }
          );
        }
      }
    }, modalRef);

    return () => ctx.revert();
  }, [reducedMotion, loading]);

  const handleClose = useCallback(() => {
    if (closingRef.current) return;
    closingRef.current = true;
    const el = modalRef.current;
    if (!el || reducedMotion) {
      onClose?.();
      return;
    }
    gsap.to(el, {
      scale: 0.96,
      opacity: 0,
      duration: 0.22,
      ease: 'expo.in',
      onComplete: () => onClose?.(),
    });
  }, [onClose, reducedMotion]);

  useEffect(() => {
    const onKey = (e) => {
      if (e.key === 'Escape') {
        if (removeTarget) {
          setRemoveTarget(null);
        } else {
          handleClose();
        }
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [handleClose, removeTarget]);

  const handleOpenRemove = (acc) => {
    setRemoveTarget(acc);
    setConfirmUsername('');
    setConfirmPassword('');
  };

  const handleSubmitRemove = async (e) => {
    e.preventDefault();
    if (!removeTarget || removing) return;
    setRemoving(true);
    try {
      await onConfirmRemove?.(removeTarget, {
        username: confirmUsername.trim(),
        password: confirmPassword,
      });
      setRemoveTarget(null);
      setConfirmUsername('');
      setConfirmPassword('');
    } catch {
      // Toast already surfaced cleanly; keep dialog open so user can retry
    } finally {
      setRemoving(false);
    }
  };

  return createPortal(
    <div className="fixed inset-0 z-[9965] flex items-center justify-center sm:p-5">
      <div
        aria-hidden="true"
        onClick={handleClose}
        className="fixed inset-0 bg-[#07050D]/80"
      />

      <div
        ref={modalRef}
        role="dialog"
        aria-modal="true"
        aria-labelledby="sub-accounts-modal-title"
        className="glass glass-strong relative z-10 flex h-[100dvh] w-full flex-col overflow-hidden sm:h-auto sm:max-h-[88dvh] sm:max-w-3xl sm:rounded-2xl"
      >
        <div className="flex shrink-0 items-center justify-between gap-3 border-b border-white/10 px-5 py-4">
          <div className="flex items-center gap-2.5 min-w-0">
            <span className="glass-pill flex h-9 w-9 shrink-0 items-center justify-center rounded-full">
              <Users className="h-4 w-4 text-[#B9A7E8]" aria-hidden="true" />
            </span>
            <div className="min-w-0">
              <h2
                id="sub-accounts-modal-title"
                className="truncate font-heading text-base font-bold text-[#F5F3FA] sm:text-lg"
              >
                SUB ACCOUNTS
              </h2>
              <p className="text-[11px] text-[#B9A7E8]/80">{slotsLabel || 'Linked accounts'}</p>
            </div>
          </div>

          <button
            type="button"
            aria-label="Close sub accounts window"
            onClick={handleClose}
            className="glass-pill flex min-h-[44px] min-w-[44px] items-center justify-center rounded-full text-[#DCD3FA] hover:border-[#B9A7E8]/60"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="flex-1 overflow-y-auto p-5 pb-[calc(1.25rem+env(safe-area-inset-bottom))]">
          {loading ? (
            <div className="grid grid-cols-1 gap-4 md:grid-cols-2" aria-busy="true">
              {[0, 1].map((idx) => (
                <div
                  key={idx}
                  className="glass-tile flex animate-pulse flex-col gap-4 p-4"
                >
                  <div className="flex items-center gap-3">
                    <div className="h-14 w-14 rounded-full bg-white/10" />
                    <div className="flex-1 space-y-2">
                      <div className="h-4 w-32 rounded bg-white/15" />
                      <div className="h-3 w-24 rounded bg-white/10" />
                    </div>
                  </div>
                  <div className="h-10 rounded-xl bg-white/10" />
                </div>
              ))}
            </div>
          ) : items.length === 0 ? (
            <div className="glass-tile flex flex-col items-center justify-center gap-3 px-6 py-12 text-center">
              <span className="glass-pill flex h-12 w-12 items-center justify-center rounded-full">
                <Users className="h-5 w-5 text-[#B9A7E8]" aria-hidden="true" />
              </span>
              <p className="font-heading text-sm font-semibold text-[#F5F3FA]">
                No sub accounts yet. Add up to 2.
              </p>
              <p className="max-w-sm text-xs text-[#B9A7E8]/80">
                Sub accounts sign in independently with Email, Password, and OTP ZEN, and keep their own Dashboard, avatar, analytics, and lockdowns.
              </p>
              {canAdd && (
                <button
                  type="button"
                  onClick={() => {
                    handleClose();
                    onOpenAdd?.();
                  }}
                  className="glass-pill mt-2 inline-flex min-h-[44px] items-center gap-2 border-[#B9A7E8]/55 bg-[#6B4FBB]/55 px-5 py-2 text-xs font-bold tracking-wider text-[#F5F3FA] uppercase"
                >
                  <UserPlus className="h-4 w-4" aria-hidden="true" />
                  <span>+ ADD ACCOUNT</span>
                </button>
              )}
            </div>
          ) : (
            <div ref={gridRef} className="grid grid-cols-1 gap-4 md:grid-cols-2">
              {items.map((acc, idx) => (
                <SubAccountCard
                  key={acc.id}
                  account={acc}
                  slotNumber={acc.slotNumber || idx + 1}
                  canRemove={canRemove}
                  isSwitching={switchingId === acc.id}
                  onRequestLogin={onLoginSubAccount}
                  onRequestRemove={handleOpenRemove}
                />
              ))}
            </div>
          )}
        </div>

        {/* One-Hand Accessible Remove Sub-Account Confirmation Modal */}
        {removeTarget && (
          <div className="fixed inset-0 z-30 flex items-end justify-center bg-[#07050D]/80 p-4 sm:items-center">
            <div
              role="alertdialog"
              aria-modal="true"
              aria-labelledby="remove-sub-title"
              className="glass-tile w-full max-w-md border-[#C4738E]/50 bg-[#1A0D1B]/95 p-5 shadow-2xl"
            >
              <div className="mb-3 flex items-center justify-between gap-2">
                <h3 id="remove-sub-title" className="flex items-center gap-2 font-heading text-base font-bold text-[#F5F3FA]">
                  <ShieldAlert className="h-4 w-4 text-[#E8B8C8]" aria-hidden="true" />
                  <span>Remove Sub Account</span>
                </h3>
                <button
                  type="button"
                  aria-label="Cancel removal"
                  onClick={() => setRemoveTarget(null)}
                  className="flex min-h-[40px] min-w-[40px] items-center justify-center rounded-full text-[#B9A7E8] hover:bg-white/10"
                >
                  <X className="h-4 w-4" />
                </button>
              </div>

              <p className="mb-4 text-xs leading-relaxed text-[#E8B8C8]/90">
                Permanently deletes sub account <strong>{removeTarget.username}</strong> along with its Storage avatar, OTP codes, analytics, and Auth login. Confirm sub username and your <strong>main account password</strong>.
              </p>

              <form onSubmit={handleSubmitRemove} className="space-y-3">
                <input
                  type="text"
                  autoComplete="off"
                  required
                  value={confirmUsername}
                  onChange={(e) => setConfirmUsername(e.target.value)}
                  placeholder={`Type "${removeTarget.username}"`}
                  className="min-h-[44px] w-full rounded-xl border border-white/15 bg-[#07050D]/75 px-3.5 py-2.5 text-sm text-[#F5F3FA] focus:border-[#C4738E]/60 focus:outline-none"
                />
                <input
                  type="password"
                  autoComplete="current-password"
                  required
                  value={confirmPassword}
                  onChange={(e) => setConfirmPassword(e.target.value)}
                  placeholder="Enter your main account password"
                  className="min-h-[44px] w-full rounded-xl border border-white/15 bg-[#07050D]/75 px-3.5 py-2.5 text-sm text-[#F5F3FA] focus:border-[#C4738E]/60 focus:outline-none"
                />
                <div className="flex flex-col-reverse gap-2 pt-1 sm:flex-row sm:justify-end">
                  <button
                    type="button"
                    onClick={() => setRemoveTarget(null)}
                    className="glass-pill min-h-[44px] px-4 py-2 text-xs font-semibold text-[#DCD3FA]"
                  >
                    Cancel
                  </button>
                  <button
                    type="submit"
                    disabled={removing}
                    className="glass-pill inline-flex min-h-[44px] items-center justify-center gap-2 border-[#C4738E]/60 bg-[#6A2B46]/85 px-5 py-2 text-xs font-bold tracking-wider text-[#F5F3FA] uppercase disabled:opacity-50"
                  >
                    {removing && <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />}
                    <span>{removing ? 'Removing...' : 'Confirm Remove'}</span>
                  </button>
                </div>
              </form>
            </div>
          </div>
        )}
      </div>
    </div>,
    document.body
  );
}
