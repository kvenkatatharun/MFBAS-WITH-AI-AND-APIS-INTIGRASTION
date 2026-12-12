import { Activity, ArrowLeft, CheckCircle2, Link2, Loader2, LogOut, ShieldAlert, Trash2, UserCog } from 'lucide-react';
import AvatarUploader from '../AvatarUploader';
import GlassCard from '../GlassCard';
import RecentAttemptsList from '../RecentAttemptsList';

/**
 * Shared Dedicated Sub-Account Dashboard (rendered identically for BOTH ADMIN & USER sub accounts)
 * Includes strictly the core sub-account sections:
 *  1. Profile Updates (Avatar upload, drag/drop, Live Selfie + Edit Profile drawer) & Sign Out -> Return to Primary
 *  2. Recent Login Attempts & Primary <-> Sub Account 1/2 Shift Logs (with date, time, and permanent Delete)
 *  3. Danger Zone (Delete Sub Account)
 */
export default function SubAccountDashboard({
  profile,
  summary,
  loading,
  authMethodLabel,
  returningPrimary,
  deletingAttempts,
  onReturnPrimary,
  onLogout,
  onOpenEditProfile,
  onAvatarChanged,
  onDeleteAttempts,
  onOpenDeleteAccount,
}) {
  const switchedFromPrimary = Boolean(profile?.switchedFromPrimary);
  const subSlot = profile?.subSlot;
  const parentUsername = profile?.parentUsername || summary?.accountsSummary?.parentUsername || 'Primary';

  return (
    <div className="space-y-6">
      {/* Header Welcome + Profile Photo + Live Selfie Card */}
      <GlassCard
        variant="strong"
        hoverScale={1.02}
        maxTilt={5}
        style={{ contain: 'layout style' }}
        className="overflow-visible p-5 sm:p-6"
      >
        <span className="pointer-events-none absolute inset-0 overflow-hidden rounded-[inherit]" aria-hidden="true">
          <span className="glass-sheen-bar" />
        </span>

        {/* Top status strip + Sign Out / Return to Primary */}
        <div className="mb-4 flex flex-wrap items-center justify-between gap-3 border-b border-white/10 pb-3.5">
          <div className="flex flex-wrap items-center gap-2">
            <span className="glass-pill px-2.5 py-0.5 text-[10px] font-semibold tracking-[0.14em] text-[#B9A7E8] uppercase">
              {profile?.role || 'USER'}
            </span>
            <span className="glass-pill border-[#B9A7E8]/55 bg-[#6B4FBB]/40 px-2.5 py-0.5 text-[10px] font-bold tracking-[0.1em] text-[#F5F3FA] uppercase">
              {subSlot ? `Sub Account ${subSlot}` : 'Sub Account'}
            </span>
            <span className="glass-pill inline-flex items-center gap-1 px-2.5 py-0.5 text-[10px] font-semibold text-[#DCD3FA]">
              <Link2 className="h-3 w-3 text-[#B9A7E8]" aria-hidden="true" />
              <span>Linked to @{parentUsername}</span>
            </span>
            <span className="inline-flex items-center gap-1 text-xs text-[#B9A7E8]/80">
              <CheckCircle2 className="h-3.5 w-3.5" aria-hidden="true" />
              {switchedFromPrimary ? 'Primary Switch Active' : `Method: ${authMethodLabel}`}
            </span>
          </div>

          {switchedFromPrimary ? (
            <button
              type="button"
              data-cursor="Click"
              disabled={returningPrimary}
              onClick={onReturnPrimary}
              className="glass-pill inline-flex min-h-[40px] items-center gap-2 border-[#B9A7E8]/55 bg-[#6B4FBB]/45 px-4 py-1.5 text-xs font-semibold text-[#F5F3FA] hover:border-[#DCD3FA]/70 disabled:opacity-55"
            >
              {returningPrimary ? (
                <Loader2 className="h-3.5 w-3.5 animate-spin text-[#DCD3FA]" aria-hidden="true" />
              ) : (
                <ArrowLeft className="h-3.5 w-3.5 text-[#DCD3FA]" aria-hidden="true" />
              )}
              <span>{returningPrimary ? 'Returning...' : 'Sign Out · Return to Primary'}</span>
            </button>
          ) : (
            <button
              type="button"
              data-cursor="Click"
              onClick={onLogout}
              className="glass-pill inline-flex min-h-[40px] items-center gap-2 px-4 py-1.5 text-xs font-semibold text-[#F5F3FA] hover:border-[#B9A7E8]/55"
            >
              <LogOut className="h-3.5 w-3.5 text-[#B9A7E8]" aria-hidden="true" />
              <span>Sign Out</span>
            </button>
          )}
        </div>

        {/* Profile Photo (Upload + Drag/Drop + Live Selfie) & Profile Updates CTA */}
        <div className="flex flex-col gap-5 lg:flex-row lg:items-center lg:justify-between">
          <AvatarUploader username={profile?.username} onAvatarChanged={onAvatarChanged} />

          <div className="flex-1 space-y-3 lg:pl-2">
            <div>
              <h1 className="font-heading text-2xl font-bold text-[#F5F3FA] sm:text-3xl">
                Welcome, {profile?.displayName || profile?.username}
              </h1>
              <p className="text-xs font-medium text-[#DCD3FA]/85">
                @{profile?.username} &middot; Sub Account workspace ({profile?.role || 'USER'})
              </p>
              {profile?.bio && (
                <p className="mt-1 max-w-xl text-xs text-[#E5DFF5]/85">{profile.bio}</p>
              )}
              <p className="mt-1 text-xs text-[#B9A7E8]/80">
                Last activity:{' '}
                {profile?.last_login_at
                  ? new Date(profile.last_login_at).toLocaleString()
                  : 'Just now'}
              </p>
            </div>

            <div className="flex flex-wrap items-center gap-2.5">
              <button
                type="button"
                data-cursor="Edit"
                onClick={onOpenEditProfile}
                className="glass-pill inline-flex min-h-[42px] items-center gap-1.5 border-[#B9A7E8]/45 px-4 py-2 text-xs font-semibold text-[#F5F3FA] hover:border-[#DCD3FA]/65"
              >
                <UserCog className="h-3.5 w-3.5 text-[#B9A7E8]" aria-hidden="true" />
                <span>Edit profile</span>
              </button>
            </div>
          </div>
        </div>
      </GlassCard>

      {/* Recent Login Attempts & Primary <-> Sub Account 1/2 Shift Logs */}
      <GlassCard className="p-5 sm:p-6">
        <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
          <div>
            <span className="flex items-center gap-1.5 text-xs font-medium tracking-[0.12em] text-[#B9A7E8] uppercase">
              <Activity className="h-3.5 w-3.5" aria-hidden="true" />
              Recent Login Attempts &amp; Account Switches
            </span>
            <p className="mt-0.5 text-[11px] text-[#B9A7E8]/75">
              Tracks Primary &rarr; Sub Account 1 / 2 shifts and logins with exact date &amp; time.
            </p>
          </div>

          <button
            type="button"
            data-cursor="Click"
            aria-label="Delete all recent login attempts permanently"
            disabled={deletingAttempts || !(summary?.recentAttempts || []).length}
            onClick={onDeleteAttempts}
            className="glass-pill inline-flex min-h-[38px] items-center gap-1.5 border-[#C4738E]/50 bg-[#4A2034]/60 px-3 py-1 text-[11px] font-semibold text-[#F5F3FA] hover:border-[#E8B8C8]/70 disabled:cursor-not-allowed disabled:opacity-40"
          >
            <Trash2 className="h-3.5 w-3.5 text-[#E8B8C8]" aria-hidden="true" />
            <span>{deletingAttempts ? 'Deleting...' : 'Delete'}</span>
          </button>
        </div>

        <RecentAttemptsList attempts={summary?.recentAttempts || []} loading={loading} />
      </GlassCard>

      {/* Danger Zone: Delete Sub Account */}
      <GlassCard variant="tile" hoverScale={1.02} maxTilt={4} className="border-[#C4738E]/35 p-5 sm:p-6">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="flex items-center gap-2 font-heading text-lg font-semibold text-[#F5F3FA]">
              <ShieldAlert className="h-4.5 w-4.5 text-[#E8B8C8]" aria-hidden="true" />
              <span>Danger Zone</span>
            </h2>
            <p className="mt-1 text-xs text-[#E8B8C8]/80">
              Permanently deletes this sub account, profile updates, uploaded photo, switch history, and Supabase Auth user.
            </p>
          </div>
          <button
            type="button"
            data-cursor="Click"
            onClick={onOpenDeleteAccount}
            className="glass-pill inline-flex min-h-[44px] items-center gap-2 border-[#C4738E]/50 bg-[#4A2034]/65 px-4 py-2 text-xs font-semibold text-[#F5F3FA]"
          >
            <Trash2 className="h-3.5 w-3.5 text-[#E8B8C8]" aria-hidden="true" />
            <span>DELETE ACCOUNT</span>
          </button>
        </div>
      </GlassCard>
    </div>
  );
}
