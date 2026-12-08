import { useCallback, useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  Activity,
  CheckCircle2,
  Clock,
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
import { MIN_ELIGIBLE_WPM, getTierByName } from '../config/rules';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import useKeystroke from '../hooks/useKeystroke';
import { authApi } from '../services/authApi';

const TIER_ICON_MAP = {
  KeyRound,
  ShieldCheck,
  Shield,
  Sparkles,
  Clock,
};

/**
 * Protected MFBAS Security Dashboard (/auth/dashboard)
 */
export default function Dashboard() {
  const navigate = useNavigate();
  const { user, setUser, logout } = useAuth();
  const { showToast } = useToast();

  const [summary, setSummary] = useState(null);
  const [loading, setLoading] = useState(true);

  // Keystroke Reset Re-Enrollment drawer
  const [showResetBox, setShowResetBox] = useState(false);
  const [resetPassword, setResetPassword] = useState('');
  const [resetEligible, setResetEligible] = useState(false);
  const [resetSubmitting, setResetSubmitting] = useState(false);

  // Delete Account modal
  const [deleteOpen, setDeleteOpen] = useState(false);
  const [delUsername, setDelUsername] = useState('');
  const [delPassword, setDelPassword] = useState('');
  const [delSubmitting, setDelSubmitting] = useState(false);

  const resetKeystroke = useKeystroke({
    onEligibilityChange: useCallback((ok) => setResetEligible(ok), []),
  });

  const loadSummary = useCallback(async () => {
    try {
      const data = await authApi.getDashboardSummary();
      setSummary(data);
    } catch (err) {
      showToast(err.message || 'Unable to load dashboard.', 'error');
    } finally {
      setLoading(false);
    }
  }, [showToast]);

  useEffect(() => {
    let active = true;
    authApi
      .getDashboardSummary()
      .then((data) => {
        if (active) setSummary(data);
      })
      .catch((err) => {
        if (active) showToast(err.message || 'Unable to load dashboard.', 'error');
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [showToast]);

  const handleLogout = async () => {
    await logout();
    showToast('Signed out safely.', 'info');
    navigate('/auth/login');
  };

  const handleResetKeystrokeSubmit = async (event) => {
    event.preventDefault();
    const snap = await resetKeystroke.getSnapshot();

    if (!snap.isExact) {
      showToast('Phrase not exact, try again', 'error');
      return;
    }
    if (snap.wpm < MIN_ELIGIBLE_WPM) {
      showToast('Speed too low: minimum 65 WPM required', 'error');
      return;
    }

    setResetSubmitting(true);
    try {
      const res = await authApi.resetKeystroke({
        password: resetPassword,
        phrase: snap.phrase,
        wpm: snap.wpm,
        events: snap.events,
        challengeNonce: snap.challengeNonce,
      });

      showToast(res.message, 'success');
      setUser((prev) => (prev ? { ...prev, tier: res.tier } : prev));
      setShowResetBox(false);
      setResetPassword('');
      resetKeystroke.resetKeystrokes();
      loadSummary();
    } catch (err) {
      showToast(err.message || 'Failed to reset keystroke analysis.', 'error');
      resetKeystroke.refreshChallenge();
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
      await logout();
      showToast('Account permanently deleted.', 'success');
      navigate('/');
    } catch (err) {
      showToast(err.message || 'Account deletion failed.', 'error');
    } finally {
      setDelSubmitting(false);
    }
  };

  const profile = summary?.profile || user;
  const tierMeta = getTierByName(profile?.tier);
  const TierIcon = TIER_ICON_MAP[tierMeta.icon] || ShieldCheck;

  return (
    <div className="space-y-6">
      {/* Header Welcome Card */}
      <GlassCard variant="strong" hoverScale={1.02} maxTilt={2} className="p-6">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <div className="mb-1.5 flex items-center gap-2">
              <span className="glass-pill px-2.5 py-0.5 text-[10px] font-semibold tracking-[0.14em] text-[#B9A7E8] uppercase">
                {profile?.role || 'USER'}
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

      {/* Tier Lock + Security Status Grid */}
      <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
        <GlassCard className="p-5 sm:p-6">
          <div className="mb-4 flex items-center justify-between">
            <span className="text-xs font-medium tracking-[0.12em] text-[#B9A7E8] uppercase">
              Locked Biometric Tier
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
            </div>
          </div>

          <div className="mt-4 grid grid-cols-2 gap-3 text-xs">
            <div className="glass-tile p-3">
              <div className="text-[#B9A7E8]/75">Enrolled Speed</div>
              <div className="mt-0.5 font-heading text-lg font-bold text-[#F5F3FA]">
                {loading ? '...' : `${summary?.enrolledWpm || 0} WPM`}
              </div>
            </div>
            <div className="glass-tile p-3">
              <div className="text-[#B9A7E8]/75">Match Threshold</div>
              <div className="mt-0.5 font-heading text-lg font-bold text-[#F5F3FA]">
                {summary?.securityStatus?.mfaThreshold || 80}%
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
              <span className="text-[11px] text-[#B9A7E8]/75">AES-256-GCM Protected</span>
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

      {/* Reset Keystroke Analysis (Marked for Future Development) */}
      <GlassCard className="p-5 sm:p-6">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <div className="mb-1 flex items-center gap-2">
              <h2 className="font-heading text-lg font-semibold text-[#F5F3FA]">
                Reset Keystroke Analysis
              </h2>
              <span className="glass-pill px-2.5 py-0.5 text-[10px] font-medium text-[#B9A7E8]">
                Future Development Module
              </span>
            </div>
            <p className="text-xs text-[#B9A7E8]/80">
              Your tier remains locked after login. Re-enroll a fresh typing sample after password
              re-confirmation to unlock and recompute your tier (reserved here for future continuous-adaptation upgrades).
            </p>
          </div>

          <button
            type="button"
            data-cursor="Click"
            onClick={() => setShowResetBox((v) => !v)}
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

            <KeystrokePhraseBox
              idPrefix="dashboard-reset"
              title="Type the phrase again to re-enroll and recompute your tier:"
              keystroke={resetKeystroke}
              disabled={resetSubmitting}
            />

            <button
              type="submit"
              disabled={!resetEligible || resetSubmitting}
              className="glass-pill border-[#B9A7E8]/50 bg-[#6B4FBB]/55 px-6 py-2.5 font-heading text-xs font-semibold tracking-wider text-[#F5F3FA] uppercase disabled:opacity-45"
            >
              {resetSubmitting ? 'Updating Template...' : 'Confirm & Recompute Tier'}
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
              Permanently deletes your encrypted keystroke template, profile, and Supabase Auth account.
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
              and password to permanently purge all data.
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
