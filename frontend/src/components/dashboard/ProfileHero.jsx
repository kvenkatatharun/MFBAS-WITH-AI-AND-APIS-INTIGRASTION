import { memo } from 'react';
import { CheckCircle2, Link2, ShieldCheck, UserCog } from 'lucide-react';
import AnalyticsButton from '../AnalyticsButton';
import AvatarUploader from '../AvatarUploader';
import GlassCard from '../GlassCard';
import VaultNavStack from './VaultNavStack';

/**
 * Full-Width Dashboard Profile Hero Card
 * - Left cluster: AvatarUploader + Greeting, Role/Method badges, Analytics & Edit Profile buttons
 * - Right cluster: Animated Interactive Security Triangle Hub (FILE VAULT top, ABAC left, RISK right)
 * - Shared identically by both MAIN and SUB dashboards across USER & ADMIN
 */
const ProfileHero = memo(function ProfileHero({
  profile,
  authMethodLabel,
  onAvatarChanged,
  onOpenAnalytics,
  onOpenEditProfile,
  showAnalytics = true,
  isSubAccount = false,
  parentUsername = null,
  subSlot = null,
}) {
  return (
    <section data-dash-section>
      <GlassCard
        variant="strong"
        hoverScale={1.015}
        maxTilt={4}
        style={{ contain: 'layout style' }}
        className="overflow-visible rounded-[20px] p-5 sm:p-6"
      >
        <span
          className="pointer-events-none absolute inset-0 overflow-hidden rounded-[inherit]"
          aria-hidden="true"
        >
          <span className="glass-sheen-bar" />
        </span>

        {/* Unified 2-zone Hero: Left Identity + Avatar | Right Security Triangle Hub */}
        <div className="flex flex-col items-center gap-6 lg:flex-row lg:items-center lg:justify-between">
          <div className="flex w-full flex-1 flex-col items-center gap-6 md:flex-row md:items-center">
            <div className="flex shrink-0 flex-col items-center">
              <AvatarUploader username={profile?.username} onAvatarChanged={onAvatarChanged} />
            </div>

            <div className="flex w-full flex-1 flex-col items-center space-y-3 text-center md:items-start md:text-left">
              <div className="flex flex-wrap items-center justify-center gap-2 md:justify-start">
                <span className="glass-pill px-2.5 py-0.5 text-[11px] font-semibold tracking-[0.12em] text-[#B9A7E8] uppercase">
                  {profile?.role || 'USER'}
                </span>
                <span className="glass-pill px-2.5 py-0.5 text-[11px] font-semibold text-[#DCD3FA] uppercase">
                  Method: {authMethodLabel}
                </span>
                {isSubAccount && (
                  <span className="glass-pill inline-flex items-center gap-1 border-[#B9A7E8]/55 bg-[#6B4FBB]/35 px-2.5 py-0.5 text-[11px] font-semibold text-[#F5F3FA]">
                    <Link2 className="h-3 w-3 text-[#B9A7E8]" aria-hidden="true" />
                    <span>
                      {subSlot ? `Sub Account ${subSlot}` : 'Sub Account'} &middot; @{parentUsername}
                    </span>
                  </span>
                )}
                {profile?.signedInViaBackup && (
                  <span className="glass-pill inline-flex items-center gap-1 border-[#B9A7E8]/55 bg-[#6B4FBB]/45 px-2.5 py-0.5 text-[11px] font-semibold text-[#F5F3FA]">
                    <ShieldCheck className="h-3 w-3 text-[#DCD3FA]" aria-hidden="true" />
                    <span>Signed in with backup email</span>
                  </span>
                )}
                <span className="inline-flex items-center gap-1 text-xs text-[#B9A7E8]/80">
                  <CheckCircle2 className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>MFBAS Session Active</span>
                </span>
              </div>

              <div>
                <h1 className="font-heading text-2xl font-bold text-[#F5F3FA] sm:text-3xl">
                  Welcome, {profile?.displayName || profile?.username}
                </h1>
                {profile?.displayName && (
                  <p className="text-sm font-medium text-[#DCD3FA]/85">@{profile.username}</p>
                )}
                {profile?.bio && (
                  <p className="mt-1 max-w-xl text-sm text-[#E5DFF5]/85">{profile.bio}</p>
                )}
                <p className="mt-1 text-xs text-[#B9A7E8]/75">
                  Last verified login:{' '}
                  {profile?.last_login_at
                    ? new Date(profile.last_login_at).toLocaleString()
                    : 'Just now'}
                </p>
              </div>

              {/* Action row: ANALYTICS (primary) + Edit profile (secondary) */}
              <div className="flex flex-wrap items-center justify-center gap-3 pt-1 md:justify-start">
                {showAnalytics && <AnalyticsButton onClick={onOpenAnalytics} />}
                <button
                  type="button"
                  data-cursor="Edit"
                  onClick={onOpenEditProfile}
                  className="glass-pill inline-flex min-h-[44px] items-center gap-2 border-[#B9A7E8]/45 px-4 py-2 text-xs font-semibold text-[#F5F3FA] hover:border-[#DCD3FA]/65"
                >
                  <UserCog className="h-4 w-4 text-[#B9A7E8]" aria-hidden="true" />
                  <span>Edit profile</span>
                </button>
              </div>
            </div>
          </div>

          {/* Right Side: Interactive Triangle Security Modules Hub */}
          <div className="w-full shrink-0 lg:w-[370px] xl:w-[395px]">
            <VaultNavStack profile={profile} />
          </div>
        </div>
      </GlassCard>
    </section>
  );
});

export default ProfileHero;
