import { Suspense, lazy, useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { gsap } from 'gsap';
import { ScrollTrigger } from 'gsap/ScrollTrigger';
import RecoveryEmailCard from '../components/RecoveryEmailCard';
import DeleteAccountModal from '../components/accounts/DeleteAccountModal';
import SubAccountDashboard from '../components/accounts/SubAccountDashboard';
import CardGrid from '../components/dashboard/CardGrid';
import DangerZone from '../components/dashboard/DangerZone';
import DashboardShell from '../components/dashboard/DashboardShell';
import LoginAttemptsCard from '../components/dashboard/LoginAttemptsCard';
import ProfileHero from '../components/dashboard/ProfileHero';
import StatsRow from '../components/dashboard/StatsRow';
import TopBar from '../components/dashboard/TopBar';

const AnalyticsWindow = lazy(() => import('../components/AnalyticsWindow')); // Lazy chunk loaded only when clicked
const EditProfilePanel = lazy(() => import('../components/EditProfilePanel')); // Lazy right-hand slide drawer
import {
  ENROLL_SAMPLES,
  MIN_ELIGIBLE_WPM,
  clearKnownTier,
  saveKnownTier,
} from '../config/rules';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import useKeystroke from '../hooks/useKeystroke';
import { accountsApi } from '../services/accountsApi';
import { authApi } from '../services/authApi';
import { triggerDeviceNotice, useDeviceCapability } from '../utils/device';

/**
 * Protected MFBAS Security Dashboard (/auth/dashboard)
 * Layout top-to-bottom (shared identically for USER & ADMIN):
 *   1. Sticky TopBar
 *   2. ProfileHero (Avatar/Drag-Drop/Selfie + Welcome + ANALYTICS & Edit profile)
 *   3. RecoveryEmailCard (Priority backup access — Main accounts only)
 *   4. StatsRow (Locked Speed Band, Enrolled Speed, Rhythm Match Floor)
 *   5. CardGrid (Accounts + Reset Keystroke Analysis)
 *   6. LoginAttemptsCard (Scrollable table / stacked mobile cards + Delete)
 *   7. DangerZone (Calm account deletion)
 */
export default function Dashboard() {
  const { user } = useAuth();
  // Keying by user.id guarantees clean state reset and summary reload on Primary <-> Sub Account switches
  return <DashboardWorkspace key={user?.id || 'anon'} />;
}

function DashboardWorkspace() {
  const navigate = useNavigate();
  const { user, avatarUrl, setUser, clearLocalAuth, logout } = useAuth();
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
  const [analyticsOpen, setAnalyticsOpen] = useState(false);
  const [editProfileOpen, setEditProfileOpen] = useState(false);
  const summarySeqRef = useRef(0);

  const completedResetWpms = useMemo(() => resetSamples.map((s) => s.wpm), [resetSamples]);

  const resetKeystroke = useKeystroke({
    completedWpms: completedResetWpms,
    onEligibilityChange: useCallback((ok) => setResetPhraseReady(ok), []),
  });

  const loadSummary = useCallback(() => {
    const seq = ++summarySeqRef.current;
    summaryAbortRef.current?.abort();
    const controller = new AbortController();
    summaryAbortRef.current = controller;

    authApi
      .getDashboardSummary({ signal: controller.signal })
      .then((data) => {
        if (!controller.signal.aborted && seq === summarySeqRef.current) setSummary(data);
      })
      .catch((err) => {
        if (!controller.signal.aborted && seq === summarySeqRef.current && err?.code !== 'ABORTED') {
          showToast(err.message || 'Unable to load dashboard.', 'error');
        }
      })
      .finally(() => {
        if (!controller.signal.aborted && seq === summarySeqRef.current) setLoading(false);
      });
  }, [showToast]);

  useEffect(() => {
    loadSummary();
    return () => {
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
      if (
        err.code === 'BELOW_MFBAS' ||
        err.code === 'INVALID_KEYSTROKES' ||
        err.code === 'TOO_SLOW'
      ) {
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

  const handleProfilePatch = useCallback(
    (patch) =>
      setSummary((prev) => (prev ? { ...prev, profile: { ...prev.profile, ...patch } } : prev)),
    []
  );

  const handleRecoveryUpdated = useCallback(
    (nextRecovery) =>
      setSummary((prev) => (prev ? { ...prev, recovery: nextRecovery } : prev)),
    []
  );

  return (
    <>
      {isSubAccountView ? (
        <SubAccountDashboard
          profile={profile}
          avatarUrl={avatarUrl}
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
        <DashboardShell
          topBar={
            <TopBar
              profile={profile}
              avatarUrl={avatarUrl}
              authMethodLabel={authMethodLabel}
              onLogout={handleLogout}
            />
          }
        >
          {/* 2. Profile Hero (Full Width) */}
          <ProfileHero
            profile={profile}
            authMethodLabel={authMethodLabel}
            onAvatarChanged={handleProfilePatch}
            onOpenAnalytics={() => setAnalyticsOpen(true)}
            onOpenEditProfile={() => setEditProfileOpen(true)}
            showAnalytics
          />

          {/* 3. Recovery Email (Priority Security Card — right under Hero) */}
          <RecoveryEmailCard
            profile={profile}
            initialRecovery={summary?.recovery}
            onRecoveryUpdated={handleRecoveryUpdated}
          />

          {/* 4. Stats Row (Locked Speed Band, Enrolled Speed, Rhythm Match Floor) */}
          <StatsRow profile={profile} summary={summary} loading={loading} />

          {/* 5. Two-Column Action Grid (Accounts + Reset Keystroke Analysis) */}
          <CardGrid
            profile={profile}
            accountsSummary={summary?.accountsSummary}
            isSubAccount={false}
            isOtpOnlyAccount={isOtpOnlyAccount}
            supportsKeystroke={supportsKeystroke}
            showResetBox={showResetBox}
            onToggleResetBox={() => {
              setShowResetBox((v) => !v);
              setResetSamples([]);
            }}
            onDesktopNotice={triggerDeviceNotice}
            resetPassword={resetPassword}
            onResetPasswordChange={setResetPassword}
            resetSamples={resetSamples}
            resetRound={resetRound}
            isFinalResetRound={isFinalResetRound}
            resetPhraseReady={resetPhraseReady}
            resetSubmitting={resetSubmitting}
            resetKeystroke={resetKeystroke}
            onResetKeystrokeSubmit={handleResetKeystrokeSubmit}
          />

          {/* 6. Recent Login Attempts (Scrollable inner table / mobile stacked cards) */}
          <LoginAttemptsCard
            attempts={summary?.recentAttempts || []}
            loading={loading}
            authMethodLabel={authMethodLabel}
            deletingAttempts={deletingAttempts}
            onDeleteAttempts={handleDeleteAttempts}
          />

          {/* 7. Danger Zone (Calm account deletion) */}
          <DangerZone isSubAccount={false} onOpenDelete={() => setDeleteOpen(true)} />
        </DashboardShell>
      )}

      {/* Shared Delete Account Glass Confirmation Modal */}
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

      {/* Lazy-Loaded Biometric Analytics Modal */}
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
    </>
  );
}
