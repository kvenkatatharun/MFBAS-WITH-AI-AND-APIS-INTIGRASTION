import DangerZone from '../dashboard/DangerZone';
import DashboardShell from '../dashboard/DashboardShell';
import LoginAttemptsCard from '../dashboard/LoginAttemptsCard';
import ProfileHero from '../dashboard/ProfileHero';
import TopBar from '../dashboard/TopBar';

/**
 * Shared Dedicated Sub-Account Dashboard (rendered identically for BOTH ADMIN & USER sub accounts)
 * Reuses the unified Dashboard layout components while omitting Main-only sections (Recovery, Analytics, Reset, Accounts).
 */
export default function SubAccountDashboard({
  profile,
  avatarUrl,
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
  const parentUsername =
    profile?.parentUsername || summary?.accountsSummary?.parentUsername || 'Primary';

  return (
    <DashboardShell
      topBar={
        <TopBar
          profile={profile}
          avatarUrl={avatarUrl}
          authMethodLabel={authMethodLabel}
          switchedFromPrimary={switchedFromPrimary}
          subSlot={subSlot}
          returningPrimary={returningPrimary}
          onLogout={onLogout}
          onReturnPrimary={onReturnPrimary}
        />
      }
    >
      <ProfileHero
        profile={profile}
        authMethodLabel={authMethodLabel}
        onAvatarChanged={onAvatarChanged}
        onOpenEditProfile={onOpenEditProfile}
        showAnalytics={false}
        isSubAccount
        parentUsername={parentUsername}
        subSlot={subSlot}
      />

      <LoginAttemptsCard
        attempts={summary?.recentAttempts || []}
        loading={loading}
        authMethodLabel={authMethodLabel}
        subtitle="Tracks Primary -> Sub Account 1 / 2 shifts and logins with exact date & time."
        deletingAttempts={deletingAttempts}
        onDeleteAttempts={onDeleteAttempts}
      />

      <DangerZone isSubAccount onOpenDelete={onOpenDeleteAccount} />
    </DashboardShell>
  );
}
