import { X } from 'lucide-react';
import GlassCard from '../GlassCard';

/**
 * Shared Delete Account Confirmation Modal
 * Reused identically by Primary Dashboards (USER & ADMIN) and Sub-Account Dashboards.
 */
export default function DeleteAccountModal({
  open,
  onClose,
  username,
  submitting,
  delUsername,
  onUsernameChange,
  delPassword,
  onPasswordChange,
  onSubmit,
  switchedFromPrimary = false,
}) {
  if (!open) return null;

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="del-modal-title"
      className="fixed inset-0 z-50 flex items-center justify-center bg-[#07050D]/80 px-4"
    >
      <GlassCard variant="strong" hoverScale={1.01} maxTilt={2} className="w-full max-w-md border-[#C4738E]/45 p-6">
        <div className="mb-3 flex items-center justify-between">
          <h2 id="del-modal-title" className="font-heading text-lg font-bold text-[#F5F3FA]">
            Confirm Account Deletion
          </h2>
          <button
            type="button"
            aria-label="Close delete modal"
            onClick={onClose}
            className="rounded-full p-1 text-[#B9A7E8] hover:bg-white/10"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <p className="mb-4 text-xs text-[#E8B8C8]/90">
          This action is irreversible. Enter username (<strong>{username}</strong>)
          {switchedFromPrimary
            ? ' and this sub account password (or your primary password) to permanently purge its rows, avatar, and auth record.'
            : ' and password to purge every database row and auth user.'}
        </p>

        <form onSubmit={onSubmit} className="space-y-3">
          <input
            type="text"
            required
            value={delUsername}
            onChange={(e) => onUsernameChange(e.target.value)}
            placeholder="Type exact username"
            className="w-full rounded-xl border border-white/15 bg-[#07050D]/70 px-3.5 py-2.5 text-sm text-[#F5F3FA] focus:border-[#C4738E]/60 focus:outline-none"
          />
          <input
            type="password"
            required
            value={delPassword}
            onChange={(e) => onPasswordChange(e.target.value)}
            placeholder={switchedFromPrimary ? 'Enter sub or primary password' : 'Enter your password'}
            className="w-full rounded-xl border border-white/15 bg-[#07050D]/70 px-3.5 py-2.5 text-sm text-[#F5F3FA] focus:border-[#C4738E]/60 focus:outline-none"
          />
          <button
            type="submit"
            disabled={submitting}
            className="glass-pill w-full border-[#C4738E]/60 bg-[#6A2B46]/80 py-2.5 font-heading text-xs font-semibold tracking-wider text-[#F5F3FA] uppercase disabled:opacity-50"
          >
            {submitting ? 'Deleting Account...' : 'Permanently Delete Account'}
          </button>
        </form>
      </GlassCard>
    </div>
  );
}
