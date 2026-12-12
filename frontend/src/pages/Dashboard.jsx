import { Suspense, lazy, useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { gsap } from 'gsap';
import { ScrollTrigger } from 'gsap/ScrollTrigger';
import {
  Activity,
  CheckCircle2,
  Clock,
  Compass,
  KeyRound,
  Lock,
  LogOut,
  MailCheck,
  RotateCcw,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Trash2,
  UserCog,
} from 'lucide-react';
import AnalyticsButton from '../components/AnalyticsButton'; // Opens lazy Biometric Analytics modal
import AvatarUploader from '../components/AvatarUploader'; // Dashboard profile avatar + rings + dropzone + selfie
import AccountsCard from '../components/accounts/AccountsCard'; // Shared main/sub ACCOUNTS panel for USER & ADMIN
import DeleteAccountModal from '../components/accounts/DeleteAccountModal';
import SubAccountDashboard from '../components/accounts/SubAccountDashboard';
import GlassCard from '../components/GlassCard';
import KeystrokePhraseBox from '../components/KeystrokePhraseBox';
import RecentAttemptsList from '../components/RecentAttemptsList';

const AnalyticsWindow = lazy(() => import('../components/AnalyticsWindow')); // Lazy chunk loaded only when clicked
const EditProfilePanel = lazy(() => import('../components/EditProfilePanel')); // Lazy right-hand slide drawer
import {
  ENROLL_SAMPLES,
  KEYSTROKE_MATCH_THRESHOLD,
  MIN_ELIGIBLE_WPM,
  SUB_ACCOUNT_CASCADE_ON_MAIN_DELETE,
  clearKnownTier,
  getTierByName,
  saveKnownTier,
} from '../config/rules';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import useKeystroke from '../hooks/useKeystroke';
import { accountsApi } from '../services/accountsApi';
import { authApi } from '../services/authApi';
import { triggerDeviceNotice, useDeviceCapability } from '../utils/device';

const TIER_ICON_MAP = {
  KeyRound,
  ShieldCheck,
  Shield,
  Compass,
  Sparkles,
  Clock,
  MailCheck,
};

/**
 * Protected MFBAS Security Dashboard (/auth/dashboard)
 * - Sub-300ms optimistic Sign Out + background keepalive server logout
 * - Unmount cleanup aborts in-flight fetches, stops intervals/GSAP timelines
 * - Fresh 3-round Reset Keystroke Analysis recomputing enrolled_wpm & band
 * - Ordered full-cleanup Delete Account modal with retryable failure handling
 */
export default function Dashboard() {
  const { user } = useAuth();
  // Keying by user.id guarantees clean state reset and summary reload on Primary <-> Sub Account switches
  return <DashboardWorkspace key={user?.id || 'anon'} />;
}

function DashboardWorkspace() {
  const navigate = useNavigate();
  const { user, setUser, clearLocalAuth, logout } = useAuth();
  const { showToast } = useToast();
  const { supportsKeystroke } = useDeviceCapability();

  const [summary, setSummary] = useState(null);
  const [loading, setLoading] = useState(true);
  const [returningPrimary, setReturningPrimary] = useState(false);
  const summaryAbortRef = useRef(null);

  // 3-Round Keystroke Reset Re-Enrollment drawer
  const [showResetBox, setShowResetBox] = useState(false);
  const [resetPassword, setResetPassword] = useState('');
  const [resetPhraseReady, setResetPhraseReady] = useState(false);
  const [resetSamples, setResetSamples] = useState([]);
  const [resetSubmitting, setResetSubmitting] = useState(false);

  // Delete Account modal
  const [deleteOpen, setDeleteOpen] = useState(false);
  const [delUsername, setDelUsername] = useState('');
  const [delPassword, setDelPassword] = useState('');
  const [delSubmitting, setDelSubmitting] = useState(false);
  const [deletingAttempts, setDeletingAttempts] = useState(false);
  const [analyticsOpen, setAnalyticsOpen] = useState(false); // Controls lazy AnalyticsWindow mount state
  const [editProfileOpen, setEditProfileOpen] = useState(false); // Controls lazy EditProfilePanel slide drawer

  const completedResetWpms = useMemo(() => resetSamples.map((s) => s.wpm), [resetSamples]);

  const resetKeystroke = useKeystroke({
    completedWpms: completedResetWpms,
    onEligibilityChange: useCallback((ok) => setResetPhraseReady(ok), []),
  });

  const loadSummary = useCallback(() => {
    summaryAbortRef.current?.abort();
    const controller = new AbortController();
    summaryAbortRef.current = controller;

    authApi
      .getDashboardSummary({ signal: controller.signal })
      .then((data) => {
        if (!controller.signal.aborted) setSummary(data);
      })
      .catch((err) => {
        if (!controller.signal.aborted && err?.code !== 'ABORTED') {
          showToast(err.message || 'Unable to load dashboard.', 'error');
        }
      })
      .finally(() => {
        if (!controller.signal.aborted) setLoading(false);
      });
  }, [showToast]);

  useEffect(() => {
    loadSummary();
    return () => {
      // Stop in-flight requests and any active GSAP/ScrollTrigger animations on Dashboard leave
      summaryAbortRef.current?.abort();
      gsap.killTweensOf('*');
      ScrollTrigger.getAll().forEach((st) => st.kill());
    };
  }, [loadSummary]);

  // Optimistic <300ms Sign Out: clear state synchronously, notify user, redirect immediately
  const handleLogout = () => {
    summaryAbortRef.current?.abort();
    setSummary(null);
    logout();
    showToast('Signed out', 'info');
    navigate('/', { replace: true });
  };

  const resetRound = Math.min(ENROLL_SAMPLES, resetSamples.length + 1);
  const isFinalResetRound = resetSamples.length + 1 >= ENROLL_SAMPLES;

  const handleResetKeystrokeSubmit = async (event) => {
    event.preventDefault();
    const snap = await resetKeystroke.getSnapshot();

    if (!snap.isExact) {
      showToast('Phrase not exact, try again.', 'error');
      return;
    }
    if (snap.wpm < MIN_ELIGIBLE_WPM) {
      showToast(`Round ${resetRound} under 65 WPM. Try this round a bit faster.`, 'error');
      resetKeystroke.resetKeystrokes();
      return;
    }

    const nextSamples = [
      ...resetSamples,
      // Include totalKeyPresses for encrypted Keystroke ID accuracy analytics
      {
        phrase: snap.phrase,
        wpm: snap.wpm,
        events: snap.events,
        totalKeyPresses: snap.totalKeyPresses,
      },
    ];

    if (nextSamples.length < ENROLL_SAMPLES) {
      setResetSamples(nextSamples);
      resetKeystroke.resetKeystrokes();
      showToast(
        `Reset round ${nextSamples.length} of ${ENROLL_SAMPLES} saved (${snap.wpm} WPM).`,
        'info'
      );
      return;
    }

    setResetSubmitting(true);
    try {
      const payload =
        ENROLL_SAMPLES === 1
          ? {
              password: resetPassword,
              phrase: nextSamples[0].phrase,
              wpm: nextSamples[0].wpm,
              events: nextSamples[0].events,
              totalKeyPresses: nextSamples[0].totalKeyPresses,
              challengeNonce: snap.challengeNonce,
            }
          : {
              password: resetPassword,
              samples: nextSamples,
              challengeNonce: snap.challengeNonce,
            };

      const res = await authApi.resetKeystroke(payload);

      showToast(res.message, 'success');
      if (user) {
        saveKnownTier([user.username, user.email], res.tier);
      }
      setUser((prev) =>
        prev
          ? { ...prev, tier: res.tier, enrollmentStatus: res.enrollmentStatus || 'full' }
          : prev
      );
      setShowResetBox(false);
      setResetPassword('');
      setResetSamples([]);
      resetKeystroke.resetKeystrokes();
      loadSummary();
    } catch (err) {
      showToast(err.message || 'Failed to reset keystroke analysis.', 'error');
      if (err.code === 'BELOW_MFBAS' || err.code === 'INVALID_KEYSTROKES' || err.code === 'TOO_SLOW') {
        setResetSamples([]);
      }
      resetKeystroke.resetKeystrokes();
    } finally {
      setResetSubmitting(false);
    }
  };

  const handleDeleteAttempts = async () => {
    if (deletingAttempts || !(summary?.recentAttempts || []).length) return;
    setDeletingAttempts(true);
    try {
      const res = await authApi.deleteLoginAttempts();
      setSummary((prev) => (prev ? { ...prev, recentAttempts: [] } : prev));
      showToast(res.message || 'Your records deleted permanently', 'success');
    } catch (err) {
      showToast(err.message || 'Failed to delete login attempt records.', 'error');
    } finally {
      setDeletingAttempts(false);
    }
  };

  const handleReturnPrimary = async () => {
    if (returningPrimary) return;
    setReturningPrimary(true);
    summaryAbortRef.current?.abort();
    try {
      const res = await accountsApi.returnToPrimary();
      if (res?.user) {
        setUser(res.user);
      }
      showToast(res?.message || 'Returned to primary account.', 'success');
    } catch (err) {
      setReturningPrimary(false);
      showToast(err?.message || 'Unable to return to primary account.', 'error');
    }
  };

  const handleDeleteAccount = async (event) => {
    event.preventDefault();
    setDelSubmitting(true);
    try {
      const res = await authApi.deleteAccount({
        username: delUsername.trim(),
        password: delPassword,
      });

      const currentProfile = summary?.profile || user;
      if (currentProfile) {
        clearKnownTier([currentProfile.username, currentProfile.email]);
      }
      summaryAbortRef.current?.abort();
      setDelSubmitting(false);

      if (res?.returnedToPrimary && res?.user) {
        setDeleteOpen(false);
        setUser(res.user);
        showToast(res.message || 'Sub account deleted. Returned to primary account.', 'success');
        return;
      }

      clearLocalAuth();
      showToast('Account deleted', 'success');
      navigate('/', { replace: true });
    } catch (err) {
      setDelSubmitting(false);
      // Report step failure clearly while keeping modal open so user can retry immediately
      showToast(err.message || 'Account deletion failed. Please retry.', 'error');
    }
  };

  const profile = summary?.profile || user;
  const isSubAccountView = (profile?.accountType || 'main') === 'sub';
  const authMethodRaw =
    summary?.securityStatus?.authMethod || profile?.authMethod || user?.authMethod || 'keystroke';
  const authMethodLabel =
    authMethodRaw === 'primary_switch'
      ? 'Primary Switch'
      : authMethodRaw === 'otp_zen'
        ? 'OTP ZEN'
        : 'Keystroke Analysis';
  const enrollmentStatus = profile?.enrollmentStatus || 'full';
  const isOtpOnlyAccount = enrollmentStatus === 'otp_only' || profile?.tier === 'OTP Only';
  const tierMeta = getTierByName(profile?.tier);
  const TierIcon = TIER_ICON_MAP[tierMeta.icon] || ShieldCheck;

  const handleProfilePatch = (patch) =>
    setSummary((prev) => (prev ? { ...prev, profile: { ...prev.profile, ...patch } } : prev));

  return (
    <div className="space-y-6">
      {isSubAccountView ? (
        <SubAccountDashboard
          profile={profile}
          summary={summary}
          loading={loading}
          authMethodLabel={authMethodLabel}
          returningPrimary={returningPrimary}
          deletingAttempts={deletingAttempts}
          onReturnPrimary={handleReturnPrimary}
          onLogout={handleLogout}
          onOpenEditProfile={() => setEditProfileOpen(true)}
          onAvatarChanged={handleProfilePatch}
          onDeleteAttempts={handleDeleteAttempts}
          onOpenDeleteAccount={() => setDeleteOpen(true)}
        />
      ) : (
        <>
      {/* Header Welcome Card (contain: layout style prevents contain:paint from clipping Change photo menu) */}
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

        {/* Top status strip + Sign Out */}
        <div className="mb-4 flex flex-wrap items-center justify-between gap-3 border-b border-white/10 pb-3.5">
          <div className="flex flex-wrap items-center gap-2">
            <span className="glass-pill px-2.5 py-0.5 text-[10px] font-semibold tracking-[0.14em] text-[#B9A7E8] uppercase">
              {profile?.role || 'USER'}
            </span>
            <span className="glass-pill px-2.5 py-0.5 text-[10px] font-semibold tracking-[0.1em] text-[#DCD3FA] uppercase">
              Method: {authMethodLabel}
            </span>
            <span className="inline-flex items-center gap-1 text-xs text-[#B9A7E8]/80">
              <CheckCircle2 className="h-3.5 w-3.5" aria-hidden="true" />
              MFBAS Session Active
            </span>
          </div>

          <button
            type="button"
            data-cursor="Click"
            onClick={handleLogout}
            className="glass-pill inline-flex items-center gap-2 px-4 py-1.5 text-xs font-semibold text-[#F5F3FA] hover:border-[#B9A7E8]/55"
          >
            <LogOut className="h-3.5 w-3.5 text-[#B9A7E8]" aria-hidden="true" />
            <span>Sign Out</span>
          </button>
        </div>

        {/* Main Profile Row: Left Avatar/Dropzone/Rings + Right Welcome & Actions */}
        <div className="flex flex-col gap-5 lg:flex-row lg:items-center lg:justify-between">
          <AvatarUploader
            username={profile?.username}
            onAvatarChanged={(patch) =>
              setSummary((prev) =>
                prev ? { ...prev, profile: { ...prev.profile, ...patch } } : prev
              )
            }
          />

          <div className="flex-1 space-y-3 lg:pl-2">
            <div>
              <h1 className="font-heading text-2xl font-bold text-[#F5F3FA] sm:text-3xl">
                Welcome, {profile?.displayName || profile?.username}
              </h1>
              {profile?.displayName && (
                <p className="text-xs font-medium text-[#DCD3FA]/85">@{profile.username}</p>
              )}
              {profile?.bio && (
                <p className="mt-1 max-w-xl text-xs text-[#E5DFF5]/85">{profile.bio}</p>
              )}
              <p className="mt-1 text-xs text-[#B9A7E8]/80">
                Last verified login:{' '}
                {profile?.last_login_at
                  ? new Date(profile.last_login_at).toLocaleString()
                  : 'Just now'}
              </p>
            </div>

            <div className="flex flex-wrap items-center gap-2.5">
              <AnalyticsButton onClick={() => setAnalyticsOpen(true)} />
              <button
                type="button"
                data-cursor="Edit"
                onClick={() => setEditProfileOpen(true)}
                className="glass-pill inline-flex items-center gap-1.5 border-[#B9A7E8]/45 px-3.5 py-2 text-xs font-semibold text-[#F5F3FA] hover:border-[#DCD3FA]/65"
              >
                <UserCog className="h-3.5 w-3.5 text-[#B9A7E8]" aria-hidden="true" />
                <span>Edit profile</span>
              </button>
            </div>
          </div>
        </div>
      </GlassCard>

      {/* Band Lock + Recent Login Attempts Grid */}
      <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
        <GlassCard className="p-5 sm:p-6 lg:col-span-5">
          <div className="mb-4 flex items-center justify-between">
            <span className="text-xs font-medium tracking-[0.12em] text-[#B9A7E8] uppercase">
              {isOtpOnlyAccount ? 'Keystroke Profile Status' : 'Locked Speed Band'}
            </span>
            <span className="glass-pill inline-flex items-center gap-1 px-2.5 py-0.5 text-[10px] font-semibold text-[#F5F3FA]">
              <Lock className="h-3 w-3 text-[#B9A7E8]" aria-hidden="true" />
              {isOtpOnlyAccount ? 'OTP Only' : 'Locked'}
            </span>
          </div>

          <div
            className="glass-tile flex items-center gap-4 p-4"
            style={{ backgroundColor: tierMeta.badgeBg }}
          >
            <div className="glass-pill flex h-12 w-12 shrink-0 items-center justify-center rounded-full">
              <TierIcon className="h-6 w-6" style={{ color: tierMeta.accent }} aria-hidden="true" />
            </div>
            <div>
              <div className="font-heading text-xl font-bold" style={{ color: tierMeta.accent }}>
                {isOtpOnlyAccount ? 'Pending Desktop Enrollment' : profile?.tier}
              </div>
              <div className="text-xs text-[#F5F3FA]/80">{tierMeta.description}</div>
              {!isOtpOnlyAccount && summary?.profile?.allowedLow && (
                <div className="mt-1 text-[11px] text-[#DCD3FA]/85">
                  Login window:{' '}
                  {summary.profile.allowedHigh
                    ? `${summary.profile.allowedLow}–${summary.profile.allowedHigh} WPM`
                    : `${summary.profile.allowedLow}+ WPM`}
                </div>
              )}
            </div>
          </div>

          <div className="mt-4 grid grid-cols-2 gap-3 text-xs">
            <div className="glass-tile p-3">
              <div className="text-[#B9A7E8]/75">Enrolled Speed (Best 2)</div>
              <div className="mt-0.5 font-heading text-lg font-bold text-[#F5F3FA]">
                {loading
                  ? '...'
                  : isOtpOnlyAccount
                    ? 'OTP ZEN'
                    : `${summary?.enrolledWpm || 0} WPM`}
              </div>
            </div>
            <div className="glass-tile p-3">
              <div className="text-[#B9A7E8]/75">Rhythm Match Floor</div>
              <div className="mt-0.5 font-heading text-lg font-bold text-[#F5F3FA]">
                {isOtpOnlyAccount
                  ? 'Desktop Only'
                  : `${summary?.securityStatus?.mfaThreshold || KEYSTROKE_MATCH_THRESHOLD}%`}
              </div>
            </div>
          </div>
        </GlassCard>

        {/* Security Status + Responsive Recent Login Attempts (Latest 10) */}
        <GlassCard className="flex flex-col justify-between p-5 sm:p-6 lg:col-span-7">
          <div>
            <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
              <span className="flex items-center gap-1.5 text-xs font-medium tracking-[0.12em] text-[#B9A7E8] uppercase">
                <Activity className="h-3.5 w-3.5" aria-hidden="true" />
                Recent Login Attempts
              </span>
              <div className="flex items-center gap-2.5">
                <span className="text-[11px] text-[#B9A7E8]/75">
                  {authMethodLabel} &middot; AES-256-GCM
                </span>
                <button
                  type="button"
                  data-cursor="Click"
                  aria-label="Delete all recent login attempts permanently"
                  disabled={deletingAttempts || !(summary?.recentAttempts || []).length}
                  onClick={handleDeleteAttempts}
                  className="glass-pill inline-flex items-center gap-1.5 border-[#C4738E]/50 bg-[#4A2034]/60 px-2.5 py-1 text-[11px] font-semibold text-[#F5F3FA] hover:border-[#E8B8C8]/70 disabled:cursor-not-allowed disabled:opacity-40"
                >
                  <Trash2 className="h-3.5 w-3.5 text-[#E8B8C8]" aria-hidden="true" />
                  <span>{deletingAttempts ? 'Deleting...' : 'Delete'}</span>
                </button>
              </div>
            </div>

            <RecentAttemptsList attempts={summary?.recentAttempts || []} loading={loading} />
          </div>
        </GlassCard>
      </div>

      {/* Shared ACCOUNTS Panel (mounted identically in both USER and ADMIN Dashboards) */}
      <AccountsCard profile={profile} initialSummary={summary?.accountsSummary} />

      {/* Add or Reset Keystroke Analysis (Desktop / Laptop Only) */}
      <GlassCard variant="tile" hoverScale={1.02} maxTilt={4} className="p-5 sm:p-6">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <div className="mb-1 flex flex-wrap items-center gap-2">
              <h2 className="font-heading text-lg font-semibold text-[#F5F3FA]">
                {isOtpOnlyAccount ? 'Add Keystroke Profile' : 'Reset Keystroke Analysis'}
              </h2>
              <span className="glass-pill px-2.5 py-0.5 text-[10px] font-medium text-[#B9A7E8]">
                {supportsKeystroke ? '3-Round Enrollment' : 'Available on desktop and laptop'}
              </span>
            </div>
            <p className="text-xs text-[#B9A7E8]/80">
              {isOtpOnlyAccount
                ? 'Enroll 3 typing rounds on a desktop or laptop to unlock Keystroke Analysis and lock your 5-WPM band.'
                : 'Your enrolled speed and band stay locked after login. Re-enroll 3 fresh rounds after password confirmation to recompute your enrolled WPM and band.'}
            </p>
          </div>

          <div className="flex flex-col items-start gap-1 sm:items-end">
            <button
              type="button"
              data-cursor="Click"
              disabled={!supportsKeystroke}
              onClick={() => {
                if (!supportsKeystroke) {
                  triggerDeviceNotice();
                  return;
                }
                setShowResetBox((v) => !v);
                setResetSamples([]);
              }}
              className="glass-pill inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold text-[#F5F3FA] disabled:cursor-not-allowed disabled:opacity-50"
            >
              <RotateCcw className="h-3.5 w-3.5 text-[#B9A7E8]" aria-hidden="true" />
              <span>
                {showResetBox
                  ? 'Cancel'
                  : isOtpOnlyAccount
                    ? 'ADD KEYSTROKE PROFILE'
                    : 'RESET KEYSTROKE ANALYSIS'}
              </span>
            </button>
            {!supportsKeystroke && (
              <span className="text-[11px] text-[#B9A7E8]/80">
                Available on desktop and laptop
              </span>
            )}
          </div>
        </div>

        {supportsKeystroke && showResetBox && (
          <form onSubmit={handleResetKeystrokeSubmit} className="mt-5 space-y-4 border-t border-white/10 pt-5">
            <div>
              <label
                htmlFor="reset-ks-password"
                className="mb-1.5 block text-xs font-medium text-[#B9A7E8]"
              >
                Confirm Current Password
              </label>
              <input
                id="reset-ks-password"
                type="password"
                required
                value={resetPassword}
                onChange={(e) => setResetPassword(e.target.value)}
                placeholder="Enter current password"
                className="w-full max-w-sm rounded-xl border border-white/15 bg-[#07050D]/70 px-3.5 py-2.5 text-sm text-[#F5F3FA] focus:border-[#B9A7E8]/60 focus:outline-none"
              />
            </div>

            {ENROLL_SAMPLES > 1 && (
              <div className="flex flex-wrap items-center gap-2 text-xs">
                {Array.from({ length: ENROLL_SAMPLES }, (_, idx) => {
                  const done = idx < resetSamples.length;
                  return (
                    <span
                      key={idx}
                      className={`glass-pill inline-flex items-center gap-1 px-2.5 py-0.5 text-[11px] font-semibold ${
                        done ? 'border-[#B9A7E8]/60 bg-[#6B4FBB]/45 text-[#F5F3FA]' : 'text-[#B9A7E8]/65'
                      }`}
                    >
                      {done ? `Round ${idx + 1} (${resetSamples[idx].wpm} WPM)` : `Round ${idx + 1}`}
                    </span>
                  );
                })}
              </div>
            )}

            <KeystrokePhraseBox
              idPrefix="dashboard-reset"
              title="Complete 3 rounds to recompute your enrolled WPM and band:"
              roundLabel={ENROLL_SAMPLES > 1 ? `Round ${resetRound} of ${ENROLL_SAMPLES}` : ''}
              showEstimate={ENROLL_SAMPLES > 1}
              keystroke={resetKeystroke}
              disabled={resetSubmitting}
            />

            <button
              type="submit"
              disabled={!resetPhraseReady || resetSubmitting}
              className="glass-pill border-[#B9A7E8]/50 bg-[#6B4FBB]/55 px-6 py-2.5 font-heading text-xs font-semibold tracking-wider text-[#F5F3FA] uppercase disabled:opacity-45"
            >
              {resetSubmitting
                ? 'Updating Template...'
                : isFinalResetRound
                  ? 'Confirm & Recompute Band'
                  : `Capture Round ${resetRound} of ${ENROLL_SAMPLES}`}
            </button>
          </form>
        )}
      </GlassCard>

      {/* Danger Zone: Delete Account */}
      <GlassCard variant="tile" hoverScale={1.02} maxTilt={4} className="border-[#C4738E]/35 p-5 sm:p-6">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="flex items-center gap-2 font-heading text-lg font-semibold text-[#F5F3FA]">
              <ShieldAlert className="h-4.5 w-4.5 text-[#E8B8C8]" aria-hidden="true" />
              <span>Danger Zone</span>
            </h2>
            <p className="mt-1 text-xs text-[#E8B8C8]/80">
              Permanently deletes your keystroke template, audit logs, password resets, profile,
              {SUB_ACCOUNT_CASCADE_ON_MAIN_DELETE && (profile?.accountType || 'main') !== 'sub'
                ? ' linked sub accounts, '
                : ' '}
              and Supabase Auth user.
            </p>
          </div>
          <button
            type="button"
            data-cursor="Click"
            onClick={() => setDeleteOpen(true)}
            className="glass-pill inline-flex items-center gap-2 border-[#C4738E]/50 bg-[#4A2034]/65 px-4 py-2 text-xs font-semibold text-[#F5F3FA]"
          >
            <Trash2 className="h-3.5 w-3.5 text-[#E8B8C8]" aria-hidden="true" />
            <span>DELETE ACCOUNT</span>
          </button>
        </div>
      </GlassCard>
        </>
      )}

      {/* Shared Delete Account Glass Confirmation Modal (Primary & Sub Account) */}
      <DeleteAccountModal
        open={deleteOpen}
        onClose={() => setDeleteOpen(false)}
        username={profile?.username}
        submitting={delSubmitting}
        delUsername={delUsername}
        onUsernameChange={setDelUsername}
        delPassword={delPassword}
        onPasswordChange={setDelPassword}
        onSubmit={handleDeleteAccount}
        switchedFromPrimary={Boolean(profile?.switchedFromPrimary)}
      />

      {/* Lazy-Loaded Biometric Analytics Modal (Primary only, unmounts cleanly when closed) */}
      {analyticsOpen && !isSubAccountView && (
        <Suspense fallback={null}>
          <AnalyticsWindow onClose={() => setAnalyticsOpen(false)} />
        </Suspense>
      )}

      {/* Lazy-Loaded Sliding Edit Profile Drawer */}
      {editProfileOpen && (
        <Suspense fallback={null}>
          <EditProfilePanel
            profile={profile}
            enrolledWpm={summary?.enrolledWpm}
            onProfileUpdated={handleProfilePatch}
            onClose={() => setEditProfileOpen(false)}
          />
        </Suspense>
      )}
    </div>
  );
}
