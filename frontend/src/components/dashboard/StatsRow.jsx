import { memo, useEffect, useState } from 'react';
import {
  Clock,
  Compass,
  KeyRound,
  Lock,
  MailCheck,
  Shield,
  ShieldCheck,
  Sparkles,
} from 'lucide-react';
import { KEYSTROKE_MATCH_THRESHOLD, getTierByName } from '../../config/rules';

const TIER_ICON_MAP = {
  KeyRound,
  ShieldCheck,
  Shield,
  Compass,
  Sparkles,
  Clock,
  MailCheck,
};

function useCountUp(targetValue, { enabled = true, decimals = 0, durationMs = 680 } = {}) {
  const numericTarget = Number.isFinite(Number(targetValue)) ? Number(targetValue) : 0;
  const reduced =
    typeof window !== 'undefined' &&
    window.matchMedia?.('(prefers-reduced-motion: reduce)').matches;
  const shouldAnimate = Boolean(enabled && !reduced && numericTarget > 0);
  const [display, setDisplay] = useState(() => (shouldAnimate ? 0 : numericTarget));

  useEffect(() => {
    if (!shouldAnimate) {
      let cancelled = false;
      const rafSync = window.requestAnimationFrame(() => {
        if (!cancelled) setDisplay(numericTarget);
      });
      return () => {
        cancelled = true;
        window.cancelAnimationFrame(rafSync);
      };
    }

    let rafId = 0;
    const t0 = performance.now();
    const tick = (now) => {
      const progress = Math.min(1, (now - t0) / durationMs);
      const eased = 1 - Math.pow(1 - progress, 3);
      const val = numericTarget * eased;
      setDisplay(decimals > 0 ? Number(val.toFixed(decimals)) : Math.round(val));
      if (progress < 1) {
        rafId = window.requestAnimationFrame(tick);
      }
    };
    rafId = window.requestAnimationFrame(tick);
    return () => window.cancelAnimationFrame(rafId);
  }, [decimals, durationMs, numericTarget, shouldAnimate]);

  return shouldAnimate ? display : numericTarget;
}

/**
 * Row 4: Equal-Height 3-Card Biometric Stats Strip
 * Uses CSS auto-fit + clamp() grid, glass-tile surfaces (0 extra backdrop-filters), and count-up once on load.
 */
const StatsRow = memo(function StatsRow({ profile, summary, loading }) {
  const enrollmentStatus = profile?.enrollmentStatus || 'full';
  const isOtpOnlyAccount = enrollmentStatus === 'otp_only' || profile?.tier === 'OTP Only';
  const tierMeta = getTierByName(profile?.tier);
  const TierIcon = TIER_ICON_MAP[tierMeta.icon] || ShieldCheck;

  const enrolledRaw = !loading && !isOtpOnlyAccount ? Number(summary?.enrolledWpm || 0) : 0;
  const floorRaw = !isOtpOnlyAccount
    ? Number(summary?.securityStatus?.mfaThreshold || KEYSTROKE_MATCH_THRESHOLD)
    : 0;

  const animatedWpm = useCountUp(enrolledRaw, { enabled: !loading && !isOtpOnlyAccount, decimals: 1 });
  const animatedFloor = useCountUp(floorRaw, { enabled: !loading && !isOtpOnlyAccount, decimals: 0 });

  return (
    <section data-dash-section aria-label="Biometric speed and rhythm metrics" className="mfbas-stats-grid">
      {/* 1. Locked Speed Band */}
      <article className="glass-tile mfbas-hover-lift flex h-full flex-col justify-between gap-3 rounded-[20px] p-5 sm:p-6">
        <div className="flex items-center justify-between gap-2">
          <span className="text-xs font-semibold tracking-[0.1em] text-[#B9A7E8] uppercase">
            {isOtpOnlyAccount ? 'Keystroke Profile Status' : 'Locked Speed Band'}
          </span>
          <span className="glass-pill inline-flex items-center gap-1 px-2.5 py-0.5 text-[11px] font-semibold text-[#F5F3FA]">
            <Lock className="h-3 w-3 text-[#B9A7E8]" aria-hidden="true" />
            <span>{isOtpOnlyAccount ? 'OTP Only' : 'Locked'}</span>
          </span>
        </div>

        <div className="flex items-center gap-3.5">
          <div
            className="glass-pill flex h-12 w-12 shrink-0 items-center justify-center rounded-full"
            style={{ backgroundColor: tierMeta.badgeBg }}
          >
            <TierIcon className="h-6 w-6" style={{ color: tierMeta.accent }} aria-hidden="true" />
          </div>
          <div className="min-w-0">
            <div className="truncate font-heading text-xl font-bold" style={{ color: tierMeta.accent }}>
              {isOtpOnlyAccount ? 'Pending Desktop Enrollment' : profile?.tier}
            </div>
            <div className="text-sm text-[#E5DFF5]/80">{tierMeta.description}</div>
          </div>
        </div>

        <div className="border-t border-white/10 pt-2.5 text-xs text-[#DCD3FA]/85">
          {!isOtpOnlyAccount && summary?.profile?.allowedLow ? (
            <span>
              Login window:{' '}
              <strong>
                {summary.profile.allowedHigh
                  ? `${summary.profile.allowedLow}–${summary.profile.allowedHigh} WPM`
                  : `${summary.profile.allowedLow}+ WPM`}
              </strong>
            </span>
          ) : (
            <span>Enroll 3 desktop rounds anytime to lock your band.</span>
          )}
        </div>
      </article>

      {/* 2. Enrolled Speed (Best 2) */}
      <article className="glass-tile mfbas-hover-lift flex h-full flex-col justify-between gap-3 rounded-[20px] p-5 sm:p-6">
        <span className="text-xs font-semibold tracking-[0.1em] text-[#B9A7E8] uppercase">
          Enrolled Speed (Best 2)
        </span>

        <div className="font-heading text-3xl font-bold text-[#F5F3FA]">
          {loading ? '...' : isOtpOnlyAccount ? 'OTP ZEN' : `${animatedWpm} WPM`}
        </div>

        <p className="border-t border-white/10 pt-2.5 text-sm text-[#E5DFF5]/75">
          {isOtpOnlyAccount
            ? 'Mobile & tablet onboarding bypasses typing capture.'
            : 'Computed server-side from your top two enrollment rounds.'}
        </p>
      </article>

      {/* 3. Rhythm Match Floor */}
      <article className="glass-tile mfbas-hover-lift flex h-full flex-col justify-between gap-3 rounded-[20px] p-5 sm:p-6">
        <span className="text-xs font-semibold tracking-[0.1em] text-[#B9A7E8] uppercase">
          Rhythm Match Floor
        </span>

        <div className="font-heading text-3xl font-bold text-[#F5F3FA]">
          {isOtpOnlyAccount ? 'Desktop Only' : `${animatedFloor}%`}
        </div>

        <p className="border-t border-white/10 pt-2.5 text-sm text-[#E5DFF5]/75">
          Scale-invariant keystroke timing similarity threshold.
        </p>
      </article>
    </section>
  );
});

export default StatsRow;
