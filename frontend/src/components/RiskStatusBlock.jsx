import { memo, useSyncExternalStore } from 'react';
import { useLocation, useNavigate } from 'react-router-dom';
import { ArrowDownRight, ArrowUpRight, Lock, Minus, Shield, ShieldAlert } from 'lucide-react';
import { getRiskBandMeta } from '../config/rules';
import { useToast } from '../context/ToastContext';
import { getRiskSnapshot, subscribeRisk } from '../utils/riskStore';

/**
 * Compact Live Risk Status Block (Phase A)
 * - Subscribes cleanly via useSyncExternalStore (no parent tree re-renders)
 * - Uses GPU transform (scaleX) & opacity only; zero extra backdrop-filter panels
 * - Supports 3 responsive surfaces:
 *   - 'sidebar': desktop auth sidebar footer block
 *   - 'mobile': compact strip in the mobile bottom glass tab bar
 *   - 'topbar': pill inside the sticky Dashboard/Vault/ABAC/Risk top bar
 */
const RiskStatusBlock = memo(function RiskStatusBlock({
  variant = 'sidebar',
  isAuthenticated = false,
}) {
  const risk = useSyncExternalStore(subscribeRisk, getRiskSnapshot, getRiskSnapshot);
  const navigate = useNavigate();
  const location = useLocation();
  const { showToast } = useToast();

  const bandMeta = getRiskBandMeta(risk.scoreInt);
  const rawDelta = Number(risk.latestChange?.delta ?? risk.delta ?? 0);
  const hasDelta = Number.isFinite(rawDelta) && Math.abs(rawDelta) >= 0.05;
  const formattedDelta = Number.isInteger(Math.abs(rawDelta))
    ? Math.abs(rawDelta)
    : Number(Math.abs(rawDelta).toFixed(1));

  const isOnRiskRoute = location.pathname.includes('/dashboard/risk');
  const scaleRatio = Math.max(0.02, Math.min(1, (risk.score || 0) / 100));

  const DeltaIcon =
    !hasDelta ? Minus : rawDelta > 0 ? ArrowUpRight : ArrowDownRight;
  const deltaLabel = !hasDelta
    ? '0'
    : `${rawDelta > 0 ? '+' : '-'}${formattedDelta}`;
  const deltaColor = !hasDelta
    ? 'text-[#B9A7E8]/75'
    : rawDelta > 0
      ? 'text-[#F3CBD9]'
      : 'text-[#DCD3FA]';

  const handleOpenRisk = () => {
    if (!isAuthenticated) {
      showToast('Login and pass MFBAS verification to unlock Risk Analysis', 'info');
      return;
    }
    navigate('/auth/dashboard/risk');
  };

  if (variant === 'topbar') {
    if (!isAuthenticated) return null;
    return (
      <button
        type="button"
        data-cursor="Click"
        onClick={handleOpenRisk}
        aria-label={`Risk score ${risk.scoreInt} out of 100, ${bandMeta.label}. Open Risk Analysis.`}
        className={`glass-tile inline-flex min-h-[40px] items-center gap-2 rounded-full border px-3 py-1 text-left transition-transform duration-200 hover:scale-[1.03] ${
          isOnRiskRoute
            ? 'border-[#DCD3FA]/70 bg-[#6B4FBB]/45'
            : `${bandMeta.border} ${bandMeta.bg}`
        }`}
      >
        <Shield className={`h-3.5 w-3.5 shrink-0 ${bandMeta.text}`} aria-hidden="true" />
        <span className="text-[11px] font-semibold tracking-wide text-[#F5F3FA]">
          Risk {risk.scoreInt}
        </span>
        <span className={`hidden text-[10px] font-semibold uppercase sm:inline ${bandMeta.text}`}>
          {bandMeta.label}
        </span>
        <span className={`inline-flex items-center gap-0.5 text-[10px] font-semibold ${deltaColor}`}>
          <DeltaIcon className="h-3 w-3" aria-hidden="true" />
          <span>{deltaLabel}</span>
        </span>
      </button>
    );
  }

  if (variant === 'mobile') {
    if (!isAuthenticated) return null;
    return (
      <button
        type="button"
        onClick={handleOpenRisk}
        aria-label={`Risk score ${risk.scoreInt} out of 100, ${bandMeta.label}. Open Risk Analysis.`}
        className={`mb-1.5 flex min-h-[38px] w-full items-center justify-between gap-2 rounded-xl border px-3 py-1.5 text-left transition-colors ${
          isOnRiskRoute
            ? 'border-[#DCD3FA]/65 bg-[#6B4FBB]/40'
            : `${bandMeta.border} bg-[#160F29]/85`
        }`}
      >
        <div className="flex min-w-0 items-center gap-2">
          <ShieldAlert className={`h-3.5 w-3.5 shrink-0 ${bandMeta.text}`} aria-hidden="true" />
          <span className="text-[11px] font-semibold text-[#F5F3FA]">
            Risk {risk.scoreInt}/100
          </span>
          <span
            className={`rounded-full border px-1.5 py-0.5 text-[9px] font-bold tracking-wider uppercase ${bandMeta.border} ${bandMeta.bg} ${bandMeta.text}`}
          >
            {bandMeta.label}
          </span>
        </div>
        <div className="flex shrink-0 items-center gap-1.5">
          <span className={`inline-flex items-center gap-0.5 text-[10px] font-semibold ${deltaColor}`}>
            <DeltaIcon className="h-3 w-3" aria-hidden="true" />
            <span>{deltaLabel}</span>
          </span>
          <span className="text-[10px] font-semibold text-[#B9A7E8]">View</span>
        </div>
      </button>
    );
  }

  // Default: Desktop Left Glass Sidebar card
  if (!isAuthenticated) {
    return (
      <button
        type="button"
        data-cursor="Click"
        onClick={handleOpenRisk}
        className="glass-tile mt-4 flex w-full items-center justify-between gap-2.5 rounded-2xl border border-[#B9A7E8]/20 bg-[#140E24]/75 px-3.5 py-3 text-left transition-transform duration-200 hover:scale-[1.02]"
      >
        <div className="min-w-0">
          <div className="flex items-center gap-1.5 text-[11px] font-semibold tracking-[0.12em] text-[#B9A7E8] uppercase">
            <Shield className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
            <span>Risk Status</span>
          </div>
          <p className="mt-1 text-[11px] text-[#B9A7E8]/70">
            Sign in to stream live risk score
          </p>
        </div>
        <Lock className="h-3.5 w-3.5 shrink-0 text-[#C4738E]" aria-hidden="true" />
      </button>
    );
  }

  return (
    <button
      type="button"
      data-cursor="Click"
      onClick={handleOpenRisk}
      className={`glass-tile mt-4 w-full rounded-2xl border p-3.5 text-left transition-transform duration-200 hover:scale-[1.02] ${
        isOnRiskRoute
          ? 'border-[#DCD3FA]/65 bg-[#2A1B4E]/85'
          : `${bandMeta.border} bg-[#140E24]/85`
      }`}
    >
      <div className="flex items-center justify-between gap-2">
        <span className="flex items-center gap-1.5 text-[10px] font-semibold tracking-[0.14em] text-[#B9A7E8] uppercase">
          <Shield className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
          <span>Risk Score</span>
        </span>
        <span
          className={`rounded-full border px-2 py-0.5 text-[9px] font-bold tracking-[0.1em] uppercase ${bandMeta.border} ${bandMeta.bg} ${bandMeta.text}`}
        >
          {bandMeta.label}
        </span>
      </div>

      <div className="mt-2 flex items-baseline justify-between gap-2">
        <div className="flex items-baseline gap-1">
          <span className="font-heading text-2xl font-bold text-[#F5F3FA]">
            {risk.loading && !risk.initialized ? '—' : risk.scoreInt}
          </span>
          <span className="text-[11px] text-[#B9A7E8]/70">/100</span>
        </div>
        <span className={`inline-flex items-center gap-0.5 text-[11px] font-semibold ${deltaColor}`}>
          <DeltaIcon className="h-3.5 w-3.5" aria-hidden="true" />
          <span>{deltaLabel}</span>
        </span>
      </div>

      {/* GPU scaleX meter bar (no width animation) */}
      <div
        aria-hidden="true"
        className="mt-2 h-1.5 w-full overflow-hidden rounded-full bg-[#2A1B4E]/75"
      >
        <div
          className="h-full w-full origin-left rounded-full transition-transform duration-300"
          style={{
            backgroundColor: bandMeta.bar,
            transform: `scaleX(${scaleRatio})`,
          }}
        />
      </div>

      <p className="mt-2 truncate text-[11px] text-[#DCD3FA]/80">
        {risk.latestChange?.label || 'Monitoring authentication & vault telemetry'}
      </p>
    </button>
  );
});

export default RiskStatusBlock;
