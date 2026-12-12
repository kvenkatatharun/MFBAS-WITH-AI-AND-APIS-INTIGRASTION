import { CalendarClock, Clock, Loader2, LogIn, Shield, Trash2 } from 'lucide-react';
import AvatarRings from '../AvatarRings';
import UserAvatar from '../UserAvatar';

function formatShortDate(raw) {
  if (!raw) return 'Never';
  try {
    return new Intl.DateTimeFormat(undefined, {
      dateStyle: 'medium',
      timeStyle: 'short',
    }).format(new Date(raw));
  } catch {
    return new Date(raw).toLocaleString();
  }
}

function getStatusPillStyle(status) {
  if (status === 'Locked') {
    return 'border-[#C4738E]/55 bg-[#4A2034]/65 text-[#F2DCE2]';
  }
  if (status === 'Active') {
    return 'border-[#B9A7E8]/60 bg-[#6B4FBB]/45 text-[#F5F3FA]';
  }
  return 'border-white/20 bg-[#1A1230]/80 text-[#DCD3FA]';
}

/**
 * Shared Linked Sub-Account Card
 * - Renders identically across USER and ADMIN Dashboards
 * - Compact rotating rings around avatar (initials fallback cleanly handled)
 * - Pure CSS GPU zoom-in/out on hover (1 -> 1.03, 250ms, transform only; no backdrop-filter)
 * - Touch-friendly >=44px Remove button (never hover-only) with ellipsis truncation
 */
export default function SubAccountCard({
  account,
  slotNumber = 1,
  canRemove = true,
  isSwitching = false,
  onRequestLogin,
  onRequestRemove,
}) {
  const isPending = Boolean(account?._optimistic);
  const statusLabel = isPending ? 'Creating...' : account?.status || 'Keystroke not set';
  const isLocked = statusLabel === 'Locked';
  const resolvedSlot = account?.slotNumber || slotNumber;

  return (
    <article
      data-sub-card
      data-cursor="Inspect"
      className="glass-tile group flex flex-col justify-between gap-4 p-4 transition-transform duration-250 ease-out hover:scale-[1.03]"
    >
      <div className="flex items-start gap-3">
        <AvatarRings mode="compact" status={account?.status === 'Locked' ? 'error' : 'idle'}>
          <UserAvatar
            src={account?.avatarUrl || null}
            username={account?.username}
            size="fill"
            className="text-sm sm:text-base"
          />
        </AvatarRings>

        <div className="min-w-0 flex-1 space-y-1.5">
          <div className="flex flex-wrap items-center gap-1.5">
            <h3 className="truncate font-heading text-sm font-bold text-[#F5F3FA]">
              {account?.displayName || account?.username}
            </h3>
            <span className="glass-pill inline-flex shrink-0 items-center gap-1 px-2 py-0.5 text-[10px] font-semibold tracking-wider text-[#B9A7E8] uppercase">
              <Shield className="h-2.5 w-2.5" aria-hidden="true" />
              {account?.role || 'USER'}
            </span>
          </div>

          <p className="truncate text-[11px] text-[#B9A7E8]/80">@{account?.username}</p>

          <div className="flex flex-wrap items-center gap-1.5">
            <span className="glass-pill px-2 py-0.5 text-[10px] font-semibold text-[#DCD3FA]">
              Sub Account {resolvedSlot}
            </span>
            <span
              className={`inline-flex items-center rounded-full border px-2.5 py-0.5 text-[10px] font-semibold tracking-wide ${getStatusPillStyle(
                statusLabel
              )}`}
            >
              {statusLabel}
            </span>
          </div>
        </div>
      </div>

      <div className="space-y-1.5 border-t border-white/10 pt-3 text-[11px] text-[#B9A7E8]/80">
        <div className="flex items-center justify-between gap-2">
          <span className="inline-flex items-center gap-1 shrink-0">
            <CalendarClock className="h-3 w-3" aria-hidden="true" />
            <span>Created</span>
          </span>
          <span className="truncate text-right text-[#E5DFF5]">
            {formatShortDate(account?.createdAt)}
          </span>
        </div>
        <div className="flex items-center justify-between gap-2">
          <span className="inline-flex items-center gap-1 shrink-0">
            <Clock className="h-3 w-3" aria-hidden="true" />
            <span>Last login</span>
          </span>
          <span className="truncate text-right text-[#E5DFF5]">
            {account?.lastLoginAt ? formatShortDate(account.lastLoginAt) : 'Never signed in'}
          </span>
        </div>
      </div>

      {!isPending && (
        <div className="flex flex-col gap-2 sm:flex-row">
          <button
            type="button"
            data-cursor="Click"
            disabled={isLocked || isSwitching}
            onClick={() => onRequestLogin?.(account, resolvedSlot)}
            className="glass-pill inline-flex min-h-[44px] flex-1 items-center justify-center gap-1.5 border-[#B9A7E8]/60 bg-[#6B4FBB]/60 px-4 py-2 text-xs font-bold tracking-wider text-[#F5F3FA] uppercase transition-colors hover:border-[#DCD3FA]/75 hover:bg-[#6B4FBB]/80 disabled:cursor-not-allowed disabled:opacity-45"
          >
            {isSwitching ? (
              <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
            ) : (
              <LogIn className="h-3.5 w-3.5" aria-hidden="true" />
            )}
            <span>{isSwitching ? 'Entering...' : 'LOGIN'}</span>
          </button>

          {canRemove && (
            <button
              type="button"
              data-cursor="Click"
              disabled={isSwitching}
              onClick={() => onRequestRemove?.(account)}
              className="glass-pill inline-flex min-h-[44px] flex-1 items-center justify-center gap-1.5 border-[#C4738E]/50 bg-[#4A2034]/45 px-4 py-2 text-xs font-semibold text-[#F2DCE2] transition-colors hover:border-[#E39BB8]/70 hover:bg-[#5E2842]/70 disabled:opacity-45"
            >
              <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Remove</span>
            </button>
          )}
        </div>
      )}
    </article>
  );
}
