import { memo } from 'react';
import { Link, NavLink } from 'react-router-dom';
import { ArrowLeft, LayoutDashboard, Loader2, LogIn, LogOut, Shield, ShieldCheck, UserPlus } from 'lucide-react';
import RiskStatusBlock from '../RiskStatusBlock';
import UserAvatar from '../UserAvatar';

/**
 * Sticky Single-Row Dashboard Top Bar
 * - Left: Back to MFBAS link
 * - Middle: MFBAS AUTH title & subtitle + compact Register/Login/Dashboard nav on desktop
 * - Right: Session pill (username, role badge, method badge, backup login pill if active, breathing dot) + Sign Out
 */
const TopBar = memo(function TopBar({
  profile,
  avatarUrl,
  authMethodLabel,
  switchedFromPrimary = false,
  subSlot = null,
  returningPrimary = false,
  onLogout,
  onReturnPrimary,
}) {
  const navPillClass = ({ isActive }) =>
    `inline-flex min-h-[34px] items-center gap-1 rounded-full px-2.5 text-[11px] font-semibold transition-colors ${
      isActive ? 'bg-[#6B4FBB]/55 text-[#F5F3FA]' : 'text-[#B9A7E8]/80 hover:text-[#F5F3FA]'
    }`;

  return (
    <header
      data-dash-topbar
      className="glass glass-strong sticky top-3 z-30 flex flex-wrap items-center justify-between gap-3 rounded-[20px] px-4 py-3 sm:px-5"
    >
      {/* Left: Back to MFBAS */}
      <Link
        to="/"
        data-cursor="Click"
        className="glass-pill inline-flex min-h-[44px] shrink-0 items-center gap-1.5 px-3.5 text-xs font-semibold text-[#DCD3FA] hover:border-[#B9A7E8]/55 hover:text-[#F5F3FA]"
      >
        <ArrowLeft className="h-3.5 w-3.5 text-[#B9A7E8]" aria-hidden="true" />
        <span className="hidden sm:inline">Back to MFBAS</span>
        <span className="sm:hidden">Home</span>
      </Link>

      {/* Middle: MFBAS AUTH wordmark + compact desktop navigation */}
      <div className="flex items-center gap-3 min-w-0">
        <div className="flex items-center gap-2">
          <span className="glass-pill hidden h-8 w-8 shrink-0 items-center justify-center rounded-full sm:flex">
            <Shield className="h-4 w-4 text-[#B9A7E8]" aria-hidden="true" />
          </span>
          <div className="min-w-0">
            <div className="truncate font-heading text-xs font-bold tracking-[0.14em] text-[#F5F3FA] sm:text-sm">
              MFBAS AUTH
            </div>
            <div className="hidden truncate text-[11px] text-[#B9A7E8]/75 sm:block">
              Biometric + API Security
            </div>
          </div>
        </div>

        <nav
          aria-label="Dashboard quick navigation"
          className="glass-tile hidden items-center gap-1 rounded-full p-1 lg:flex"
        >
          <NavLink to="/auth/register" className={navPillClass}>
            <UserPlus className="h-3 w-3" aria-hidden="true" />
            <span>Register</span>
          </NavLink>
          <NavLink to="/auth/login" className={navPillClass}>
            <LogIn className="h-3 w-3" aria-hidden="true" />
            <span>Login</span>
          </NavLink>
          <NavLink to="/auth/dashboard" className={navPillClass}>
            <LayoutDashboard className="h-3 w-3" aria-hidden="true" />
            <span>Dashboard</span>
          </NavLink>
        </nav>
      </div>

      {/* Right: Live Risk Pill + Session Pill + Sign Out / Return to Primary */}
      <div className="flex flex-wrap items-center gap-2 sm:gap-2.5">
        <RiskStatusBlock
          variant="topbar"
          isAuthenticated={Boolean(profile?.id || profile?.username)}
        />
        <div className="glass-tile flex items-center gap-2 rounded-full px-2.5 py-1.5">
          <UserAvatar src={avatarUrl} username={profile?.username} size="sm" />
          <div className="hidden min-w-0 sm:block">
            <div className="truncate text-[11px] font-medium text-[#B9A7E8]/85">
              Signed in as{' '}
              <strong className="text-[#F5F3FA]">
                {profile?.displayName || profile?.username}
              </strong>
            </div>
            <div className="flex items-center gap-1.5 text-[10px] text-[#DCD3FA]/80">
              <span className="font-semibold uppercase">{profile?.role || 'USER'}</span>
              <span>&middot;</span>
              <span>{authMethodLabel}</span>
              {subSlot && (
                <>
                  <span>&middot;</span>
                  <span>Sub Account {subSlot}</span>
                </>
              )}
            </div>
          </div>

          <span className="inline-flex items-center gap-1.5 rounded-full bg-[#2A1B4E]/80 px-2 py-0.5 text-[10px] font-semibold text-[#DCD3FA]">
            <span
              aria-hidden="true"
              className="mfbas-breathing-dot h-2 w-2 rounded-full bg-[#B9A7E8]"
            />
            <span className="hidden md:inline">Session active</span>
          </span>
        </div>

        {profile?.signedInViaBackup && (
          <span className="glass-pill hidden items-center gap-1 border-[#B9A7E8]/55 bg-[#6B4FBB]/40 px-2.5 py-1 text-[10px] font-semibold text-[#F5F3FA] xl:inline-flex">
            <ShieldCheck className="h-3 w-3 text-[#DCD3FA]" aria-hidden="true" />
            <span>Signed in with backup email</span>
          </span>
        )}

        {switchedFromPrimary ? (
          <button
            type="button"
            data-cursor="Click"
            disabled={returningPrimary}
            onClick={onReturnPrimary}
            className="glass-pill inline-flex min-h-[44px] items-center gap-1.5 border-[#B9A7E8]/55 bg-[#6B4FBB]/50 px-3.5 text-xs font-semibold text-[#F5F3FA] hover:border-[#DCD3FA]/70 disabled:opacity-55"
          >
            {returningPrimary ? (
              <Loader2 className="h-3.5 w-3.5 animate-spin text-[#DCD3FA]" aria-hidden="true" />
            ) : (
              <ArrowLeft className="h-3.5 w-3.5 text-[#DCD3FA]" aria-hidden="true" />
            )}
            <span className="hidden sm:inline">
              {returningPrimary ? 'Returning...' : 'Sign Out · Return to Primary'}
            </span>
            <span className="sm:hidden">{returningPrimary ? '...' : 'Return'}</span>
          </button>
        ) : (
          <button
            type="button"
            data-cursor="Click"
            onClick={onLogout}
            className="glass-pill inline-flex min-h-[44px] items-center gap-1.5 px-3.5 text-xs font-semibold text-[#F5F3FA] hover:border-[#B9A7E8]/55"
          >
            <LogOut className="h-3.5 w-3.5 text-[#B9A7E8]" aria-hidden="true" />
            <span>Sign Out</span>
          </button>
        )}
      </div>
    </header>
  );
});

export default TopBar;
