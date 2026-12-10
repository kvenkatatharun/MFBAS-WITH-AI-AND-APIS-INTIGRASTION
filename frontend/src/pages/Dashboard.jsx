import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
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
  RotateCcw,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Trash2,
  X,
} from 'lucide-react';
import GlassCard from '../components/GlassCard';
import KeystrokePhraseBox from '../components/KeystrokePhraseBox';
import {
  ENROLL_SAMPLES,
  KEYSTROKE_MATCH_THRESHOLD,
  MIN_ELIGIBLE_WPM,
  clearKnownTier,
  getTierByName,
  saveKnownTier,
} from '../config/rules';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import useKeystroke from '../hooks/useKeystroke';
import { authApi } from '../services/authApi';

const TIER_ICON_MAP = {
  KeyRound,
  ShieldCheck,
  Shield,
  Compass,
  Sparkles,
  Clock,
};

/**
 * Protected MFBAS Security Dashboard (/auth/dashboard)
 * - Sub-300ms optimistic Sign Out + background keepalive server logout
 * - Unmount cleanup aborts in-flight fetches, stops intervals/GSAP timelines
 * - Fresh 3-round Reset Keystroke Analysis recomputing enrolled_wpm & band
 * - Ordered full-cleanup Delete Account modal with retryable failure handling
 */
export default function Dashboard() {
  const navigate = useNavigate();
  const { user, setUser, clearLocalAuth, logout } = useAuth();
  const { showToast } = useToast();

  const [summary, setSummary] = useState(null);
  const [loading, setLoading] = useState(true);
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
      { phrase: snap.phrase, wpm: snap.wpm, events: snap.events },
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
      setUser((prev) => (prev ? { ...prev, tier: res.tier } : prev));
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

  const handleDeleteAccount = async (event) => {
    event.preventDefault();
    setDelSubmitting(true);
    try {
      await authApi.deleteAccount({
        username: delUsername.trim(),
        password: delPassword,
      });

      const currentProfile = summary?.profile || user;
      if (currentProfile) {
        clearKnownTier([currentProfile.username, currentProfile.email]);
      }
      summaryAbortRef.current?.abort();
      clearLocalAuth();
      setDelSubmitting(false);
      showToast('Account deleted', 'success');
      navigate('/', { replace: true });
    } catch (err) {
      setDelSubmitting(false);
      // Report step failure clearly while keeping modal open so user can retry immediately
      showToast(err.message || 'Account deletion failed. Please retry.', 'error');
    }
  };

  const profile = summary?.profile || user;
  const authMethodRaw =
    summary?.securityStatus?.authMethod || profile?.authMethod || user?.authMethod || 'keystroke';
  const authMethodLabel = authMethodRaw === 'otp_zen' ? 'OTP ZEN' : 'Keystroke Analysis';
  const tierMeta = getTierByName(profile?.tier);
  const TierIcon = TIER_ICON_MAP[tierMeta.icon] || ShieldCheck;

  return (
    <div className="space-y-6">
      {/* Header Welcome Card */}
      <GlassCard variant="strong" hoverScale={1.02} maxTilt={5} className="glass-sheen-host p-6">
        <span className="glass-sheen-bar" aria-hidden="true" />
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <div className="mb-1.5 flex flex-wrap items-center gap-2">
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
            <h1 className="font-heading text-2xl font-bold text-[#F5F3FA] sm:text-3xl">
              Welcome, {profile?.username}
            </h1>
            <p className="mt-1 text-xs text-[#B9A7E8]/80">
              Last verified login:{' '}
              {profile?.last_login_at
                ? new Date(profile.last_login_at).toLocaleString()
                : 'Just now'}
            </p>
          </div>

          <button
            type="button"
            data-cursor="Click"
            onClick={handleLogout}
            className="glass-pill inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold text-[#F5F3FA] hover:border-[#B9A7E8]/55"
          >
            <LogOut className="h-3.5 w-3.5 text-[#B9A7E8]" aria-hidden="true" />
            <span>Sign Out</span>
          </button>
        </div>
      </GlassCard>

      {/* Band Lock + Security Status Grid */}
      <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
        <GlassCard className="p-5 sm:p-6">
          <div className="mb-4 flex items-center justify-between">
            <span className="text-xs font-medium tracking-[0.12em] text-[#B9A7E8] uppercase">
              Locked Speed Band
            </span>
            <span className="glass-pill inline-flex items-center gap-1 px-2.5 py-0.5 text-[10px] font-semibold text-[#F5F3FA]">
              <Lock className="h-3 w-3 text-[#B9A7E8]" aria-hidden="true" />
              Locked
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
                {profile?.tier}
              </div>
              <div className="text-xs text-[#F5F3FA]/80">{tierMeta.description}</div>
              {summary?.profile?.allowedLow && (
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
                {loading ? '...' : `${summary?.enrolledWpm || 0} WPM`}
              </div>
            </div>
            <div className="glass-tile p-3">
              <div className="text-[#B9A7E8]/75">Rhythm Match Floor</div>
              <div className="mt-0.5 font-heading text-lg font-bold text-[#F5F3FA]">
                {summary?.securityStatus?.mfaThreshold || KEYSTROKE_MATCH_THRESHOLD}%
              </div>
            </div>
          </div>
        </GlassCard>

        {/* Security Status + Recent Login Attempts */}
        <GlassCard className="flex flex-col justify-between p-5 sm:p-6">
          <div>
            <div className="mb-3 flex items-center justify-between">
              <span className="flex items-center gap-1.5 text-xs font-medium tracking-[0.12em] text-[#B9A7E8] uppercase">
                <Activity className="h-3.5 w-3.5" aria-hidden="true" />
                Recent Login Attempts
              </span>
              <span className="text-[11px] text-[#B9A7E8]/75">
                {authMethodLabel} &middot; AES-256-GCM
              </span>
            </div>

            <div className="max-h-44 space-y-2 overflow-y-auto pr-1">
              {(summary?.recentAttempts || []).map((att) => (
                <div
                  key={att.id}
                  className="glass-tile flex items-center justify-between gap-2 px-3 py-2 text-xs"
                >
                  <div className="min-w-0">
                    <div className="truncate font-medium text-[#F5F3FA]">{att.reason}</div>
                    <div className="text-[10px] text-[#B9A7E8]/70">
                      IP {att.ip} &middot; {new Date(att.created_at).toLocaleString()}
                    </div>
                  </div>
                  <span
                    className={`glass-pill shrink-0 px-2 py-0.5 text-[10px] font-semibold ${
                      att.success ? 'text-[#DCD3FA]' : 'border-[#C4738E]/50 text-[#E8B8C8]'
                    }`}
                  >
                    {att.success ? 'PASS' : 'DENY'}
                  </span>
                </div>
              ))}
              {!loading && !(summary?.recentAttempts || []).length && (
                <p className="text-xs text-[#B9A7E8]/70">No recent login attempts logged.</p>
              )}
            </div>
          </div>
        </GlassCard>
      </div>

      {/* Reset Keystroke Analysis (3-Round Re-Enrollment) */}
      <GlassCard className="p-5 sm:p-6">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <div className="mb-1 flex items-center gap-2">
              <h2 className="font-heading text-lg font-semibold text-[#F5F3FA]">
                Reset Keystroke Analysis
              </h2>
              <span className="glass-pill px-2.5 py-0.5 text-[10px] font-medium text-[#B9A7E8]">
                3-Round Re-Enrollment
              </span>
            </div>
            <p className="text-xs text-[#B9A7E8]/80">
              Your enrolled speed and band stay locked after login. Re-enroll 3 fresh rounds after
              password confirmation to recompute your enrolled WPM and band.
            </p>
          </div>

          <button
            type="button"
            data-cursor="Click"
            onClick={() => {
              setShowResetBox((v) => !v);
              setResetSamples([]);
            }}
            className="glass-pill inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold text-[#F5F3FA]"
          >
            <RotateCcw className="h-3.5 w-3.5 text-[#B9A7E8]" aria-hidden="true" />
            <span>{showResetBox ? 'Cancel Reset' : 'RESET KEYSTROKE ANALYSIS'}</span>
          </button>
        </div>

        {showResetBox && (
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
      <GlassCard className="border-[#C4738E]/35 p-5 sm:p-6">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="flex items-center gap-2 font-heading text-lg font-semibold text-[#F5F3FA]">
              <ShieldAlert className="h-4.5 w-4.5 text-[#E8B8C8]" aria-hidden="true" />
              <span>Danger Zone</span>
            </h2>
            <p className="mt-1 text-xs text-[#E8B8C8]/80">
              Permanently deletes your keystroke template, audit logs, password resets, profile, and
              Supabase Auth user.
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

      {/* Delete Account Glass Confirmation Modal */}
      {deleteOpen && (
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
                onClick={() => setDeleteOpen(false)}
                className="rounded-full p-1 text-[#B9A7E8] hover:bg-white/10"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
            <p className="mb-4 text-xs text-[#E8B8C8]/90">
              This action is irreversible. Enter your username (<strong>{profile?.username}</strong>)
              and password to purge every database row and auth user.
            </p>
            <form onSubmit={handleDeleteAccount} className="space-y-3">
              <input
                type="text"
                required
                value={delUsername}
                onChange={(e) => setDelUsername(e.target.value)}
                placeholder="Type your username"
                className="w-full rounded-xl border border-white/15 bg-[#07050D]/70 px-3.5 py-2.5 text-sm text-[#F5F3FA] focus:border-[#C4738E]/60 focus:outline-none"
              />
              <input
                type="password"
                required
                value={delPassword}
                onChange={(e) => setDelPassword(e.target.value)}
                placeholder="Enter your password"
                className="w-full rounded-xl border border-white/15 bg-[#07050D]/70 px-3.5 py-2.5 text-sm text-[#F5F3FA] focus:border-[#C4738E]/60 focus:outline-none"
              />
              <button
                type="submit"
                disabled={delSubmitting}
                className="glass-pill w-full border-[#C4738E]/60 bg-[#6A2B46]/80 py-2.5 font-heading text-xs font-semibold tracking-wider text-[#F5F3FA] uppercase disabled:opacity-50"
              >
                {delSubmitting ? 'Deleting Account...' : 'Permanently Delete Account'}
              </button>
            </form>
          </GlassCard>
        </div>
      )}
    </div>
  );
}
