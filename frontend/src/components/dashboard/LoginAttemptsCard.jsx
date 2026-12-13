import { memo } from 'react';
import { Activity, Trash2 } from 'lucide-react';
import GlassCard from '../GlassCard';
import RecentAttemptsList from '../RecentAttemptsList';

/**
 * Row 6: Full-Width Recent Login Attempts Card
 * - Header displays title, "{method} · AES-256-GCM" security badge, and permanent Delete action
 * - Scrollable inner table/stacked mobile cards wrapped cleanly inside
 */
const LoginAttemptsCard = memo(function LoginAttemptsCard({
  attempts = [],
  loading = false,
  authMethodLabel = 'Keystroke Analysis',
  subtitle = '',
  deletingAttempts = false,
  onDeleteAttempts,
}) {
  return (
    <section data-dash-section>
      <GlassCard variant="default" hoverScale={1.01} maxTilt={2} className="rounded-[20px] p-5 sm:p-6">
        <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="flex items-center gap-2 font-heading text-lg font-bold text-[#F5F3FA]">
              <Activity className="h-4.5 w-4.5 text-[#B9A7E8]" aria-hidden="true" />
              <span>Recent Login Attempts</span>
            </h2>
            {subtitle && <p className="mt-0.5 text-sm text-[#B9A7E8]/80">{subtitle}</p>}
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
            <span className="glass-pill px-3 py-1 text-xs font-medium text-[#DCD3FA]">
              {authMethodLabel} &middot; AES-256-GCM
            </span>
            <button
              type="button"
              data-cursor="Click"
              aria-label="Delete all recent login attempts permanently"
              disabled={deletingAttempts || !attempts.length}
              onClick={onDeleteAttempts}
              className="glass-pill inline-flex min-h-[44px] items-center gap-1.5 border-[#C4738E]/50 bg-[#4A2034]/60 px-4 py-2 text-xs font-semibold text-[#F5F3FA] hover:border-[#E8B8C8]/70 disabled:cursor-not-allowed disabled:opacity-40"
            >
              <Trash2 className="h-3.5 w-3.5 text-[#E8B8C8]" aria-hidden="true" />
              <span>{deletingAttempts ? 'Deleting...' : 'Delete'}</span>
            </button>
          </div>
        </div>

        <RecentAttemptsList attempts={attempts} loading={loading} />
      </GlassCard>
    </section>
  );
});

export default LoginAttemptsCard;
