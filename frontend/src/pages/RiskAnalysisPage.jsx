import { Suspense, lazy, useCallback, useEffect, useMemo, useRef, useState, useSyncExternalStore } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  Activity,
  ArrowDownRight,
  ArrowLeft,
  ArrowUpRight,
  Brain,
  ChevronLeft,
  ChevronRight,
  Clock,
  Filter,
  Globe,
  Laptop,
  Lock,
  Mail,
  Minus,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
  Smartphone,
  Sparkles,
  Tablet,
  Users,
  X,
} from 'lucide-react';
import DashboardShell from '../components/dashboard/DashboardShell';
import TopBar from '../components/dashboard/TopBar';
import { getRiskPermissions } from '../config/permissions';
import { RISK_BANDS, getRiskBandMeta } from '../config/rules';
import { useToast } from '../context/ToastContext';
import { useDashboardChrome } from '../hooks/useDashboardChrome';
import { vaultApi } from '../services/vaultApi';
import { getRiskSnapshot, ingestRiskPayload, refreshRiskSummary, subscribeRisk } from '../utils/riskStore';

const RiskTriangle3D = lazy(() => import('../components/RiskTriangle3D'));

const SOURCE_OPTIONS = [
  { key: 'all', label: 'All Sources' },
  { key: 'keystroke', label: 'Keystroke' },
  { key: 'otp_zen', label: 'OTP ZEN' },
  { key: 'clamav', label: 'ClamAV' },
  { key: 'abac', label: 'ABAC Vault' },
  { key: 'auth', label: 'Auth' },
  { key: 'context', label: 'Device / Context' },
  { key: 'correlation', label: 'Correlation' },
  { key: 'lockdown', label: 'Lockdown' },
];

const SEVERITY_OPTIONS = [
  { key: 'all', label: 'All Severities' },
  { key: 'info', label: 'Info' },
  { key: 'low', label: 'Low' },
  { key: 'moderate', label: 'Moderate' },
  { key: 'elevated', label: 'Elevated' },
  { key: 'high', label: 'High' },
  { key: 'critical', label: 'Critical' },
];

const RANGE_OPTIONS = [
  { key: 'all', label: 'All' },
  { key: '24h', label: '24h' },
  { key: '7d', label: '7d' },
  { key: '30d', label: '30d' },
];

function formatTimestamp(isoStr) {
  if (!isoStr) return 'Just now';
  try {
    return new Date(isoStr).toLocaleString(undefined, {
      month: 'short',
      day: 'numeric',
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
    });
  } catch {
    return String(isoStr);
  }
}

function DeviceClassIcon({ deviceClass }) {
  if (deviceClass === 'mobile') return <Smartphone className="h-3.5 w-3.5 text-[#B9A7E8]" aria-hidden="true" />;
  if (deviceClass === 'tablet') return <Tablet className="h-3.5 w-3.5 text-[#B9A7E8]" aria-hidden="true" />;
  return <Laptop className="h-3.5 w-3.5 text-[#B9A7E8]" aria-hidden="true" />;
}

/**
 * Unified Phase A + Phase B + Phase C Risk Analysis Dashboard (/auth/dashboard/risk)
 * - Identically mounts in USER & ADMIN phases (role extras gated strictly by permissions.js + backend)
 * - Features lazy-loaded 3D Security Triangle hero, Gemini AI Risk Explainer, IPinfo/Device Context,
 *   Multi-Signal Correlations, Sub-Account isolation cards, Admin overview, Ledger filters & Drill-down.
 */
export default function RiskAnalysisPage() {
  const navigate = useNavigate();
  const { showToast } = useToast();
  const chrome = useDashboardChrome();
  const risk = useSyncExternalStore(subscribeRisk, getRiskSnapshot, getRiskSnapshot);
  const perms = useMemo(() => getRiskPermissions(chrome.user), [chrome.user]);

  const [refreshing, setRefreshing] = useState(false);
  const [testingMail, setTestingMail] = useState(false);

  // Phase B Gemini AI Explanation state
  const [aiExplain, setAiExplain] = useState(null);
  const [aiLoading, setAiLoading] = useState(false);

  // Phase C Context posture & Admin overview state
  const [contextPosture, setContextPosture] = useState(null);
  const [adminOverview, setAdminOverview] = useState(null);

  // Filters, Pagination & Event Drill-Down Modal state
  const [sourceFilter, setSourceFilter] = useState('all');
  const [severityFilter, setSeverityFilter] = useState('all');
  const [rangeFilter, setRangeFilter] = useState('all');
  const [searchText, setSearchText] = useState('');
  const [debouncedSearch, setDebouncedSearch] = useState('');
  const [page, setPage] = useState(1);
  const [filteredLedger, setFilteredLedger] = useState(null);
  const [loadingLedger, setLoadingLedger] = useState(false);
  const [selectedEvent, setSelectedEvent] = useState(null);

  const ledgerAbortRef = useRef(null);

  // Debounce search text cleanly before querying backend
  useEffect(() => {
    const timer = window.setTimeout(() => {
      setDebouncedSearch(searchText.trim());
      setPage(1);
    }, 280);
    return () => window.clearTimeout(timer);
  }, [searchText]);

  // Load Phase C Device/IPinfo posture (+ ADMIN aggregate overview if role=ADMIN)
  const loadAuxTelemetry = useCallback(async (signal) => {
    try {
      const requests = [vaultApi.getRiskContext({ signal })];
      if (perms.canViewOrgAdminRiskOverview) {
        requests.push(vaultApi.getAdminRiskOverview({ signal }));
      }
      const [ctxRes, admRes] = await Promise.allSettled(requests);
      if (ctxRes.status === 'fulfilled' && ctxRes.value?.context) {
        setContextPosture(ctxRes.value.context);
      }
      if (admRes && admRes.status === 'fulfilled' && admRes.value?.overview) {
        setAdminOverview(admRes.value.overview);
      }
    } catch {
      // Ignore transient cancel/aborts silently
    }
  }, [perms.canViewOrgAdminRiskOverview]);

  useEffect(() => {
    const controller = new AbortController();
    Promise.resolve().then(() => {
      if (!controller.signal.aborted) {
        void loadAuxTelemetry(controller.signal);
      }
    });
    return () => controller.abort();
  }, [loadAuxTelemetry, risk.version]);

  // Query filtered/paginated ledger whenever filters change or ledger updates
  const loadFilteredLedger = useCallback(async (externalSignal) => {
    ledgerAbortRef.current?.abort();
    const controller = externalSignal ? null : new AbortController();
    const activeSignal = externalSignal || controller.signal;
    ledgerAbortRef.current = controller;
    setLoadingLedger(true);
    try {
      const res = await vaultApi.getRiskSummary({
        source: sourceFilter,
        severity: severityFilter,
        range: rangeFilter,
        q: debouncedSearch,
        page,
        limit: 12,
        filtered: true,
        signal: activeSignal,
      });
      if (activeSignal.aborted) return;
      if (res?.filteredLedger) {
        setFilteredLedger(res.filteredLedger);
      }
      ingestRiskPayload(res, { notifyDelta: false });
    } catch (err) {
      if (err?.code !== 'ABORTED') {
        showToast(err?.message || 'Could not filter risk ledger.', 'error');
      }
    } finally {
      if (!activeSignal.aborted) {
        setLoadingLedger(false);
      }
    }
  }, [debouncedSearch, page, rangeFilter, severityFilter, showToast, sourceFilter]);

  useEffect(() => {
    const controller = new AbortController();
    Promise.resolve().then(() => {
      if (!controller.signal.aborted) {
        void loadFilteredLedger(controller.signal);
      }
    });
    return () => {
      controller.abort();
      ledgerAbortRef.current?.abort();
    };
  }, [loadFilteredLedger, risk.version]);

  useEffect(() => {
    if (!selectedEvent) return undefined;
    const onKey = (ev) => {
      if (ev.key === 'Escape') setSelectedEvent(null);
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [selectedEvent]);

  const handleExplainPosture = async (forceRefresh = false) => {
    if (aiLoading) return;
    setAiLoading(true);
    try {
      const res = await vaultApi.explainRisk({ refresh: forceRefresh });
      if (res?.explanation) {
        setAiExplain(res.explanation);
        showToast(
          res.explanation.provider === 'gemini'
            ? 'Gemini AI risk explanation ready.'
            : 'Deterministic security posture summary generated.',
          'info'
        );
      }
    } catch (err) {
      showToast(err?.message || 'Unable to generate risk explanation.', 'error');
    } finally {
      setAiLoading(false);
    }
  };

  const handleManualRefresh = async () => {
    if (refreshing) return;
    setRefreshing(true);
    try {
      await Promise.all([
        refreshRiskSummary({ force: true, notifyDelta: true }),
        loadFilteredLedger(),
        loadAuxTelemetry(),
      ]);
      showToast('Risk Engine telemetry synchronized.', 'info');
    } finally {
      setRefreshing(false);
    }
  };

  const handleTestGmailAlert = async () => {
    if (testingMail) return;
    setTestingMail(true);
    try {
      const res = await vaultApi.testRiskEmail({ sendTest: true });
      const mail = res?.mail || {};
      if (mail.testDelivered) {
        showToast(
          `Gmail verified: test security report sent to ${mail.recipientMasked} (${mail.latencyMs}ms). Check Inbox/Spam.`,
          'success'
        );
      } else {
        showToast(mail.error || 'Gmail delivery check failed.', 'error');
      }
    } catch (err) {
      showToast(err?.message || 'Unable to verify Gmail service.', 'error');
    } finally {
      setTestingMail(false);
    }
  };

  const bandMeta = getRiskBandMeta(risk.scoreInt);
  const scoreRatio = Math.max(0.02, Math.min(1, (risk.score || 0) / 100));
  const recoveryPct = useMemo(() => {
    const cap = Number(risk.recoveryCap24h || 15);
    if (cap <= 0) return 0;
    return Math.max(0, Math.min(1, Number(risk.recoveryUsed24h || 0) / cap));
  }, [risk.recoveryCap24h, risk.recoveryUsed24h]);

  const displayedEvents = filteredLedger?.events || risk.recentEvents || [];
  const totalPages = filteredLedger?.totalPages || 1;
  const totalEvents = filteredLedger?.total ?? displayedEvents.length;

  return (
    <DashboardShell
      topBar={
        <TopBar
          profile={chrome.user}
          avatarUrl={chrome.avatarUrl}
          authMethodLabel={chrome.authMethodLabel}
          switchedFromPrimary={chrome.switchedFromPrimary}
          subSlot={chrome.subSlot}
          returningPrimary={chrome.returningPrimary}
          onLogout={chrome.handleLogout}
          onReturnPrimary={chrome.handleReturnToPrimary}
        />
      }
    >
      {/* Hero Section: Animated 3D Security Triangle + Quantitative Risk Metrics */}
      <section className="glass glass-strong rounded-[22px] p-5 sm:p-6">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="min-w-0">
            <button
              type="button"
              onClick={() => navigate('/auth/dashboard')}
              className="glass-pill mb-3 inline-flex min-h-[38px] items-center gap-1.5 px-3 text-xs font-semibold text-[#DCD3FA] hover:border-[#B9A7E8]/55"
            >
              <ArrowLeft className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Back to Dashboard</span>
            </button>
            <h1 className="font-heading text-xl font-bold tracking-[0.12em] text-[#F5F3FA] uppercase sm:text-2xl">
              RISK ANALYSIS ENGINE
            </h1>
            <p className="mt-1 text-xs text-[#B9A7E8]/80 sm:text-sm">
              Real-time server risk ledger for{' '}
              <strong className="text-[#F5F3FA]">{chrome.user?.username || 'account'}</strong>{' '}
              ({perms.role}) &middot; Auto-lockdown at 80+ (3 hours)
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              disabled={testingMail}
              onClick={() => void handleTestGmailAlert()}
              className="glass-pill inline-flex min-h-[44px] items-center gap-2 border-[#B9A7E8]/45 bg-[#1B1233]/80 px-3.5 text-xs font-semibold text-[#DCD3FA] hover:border-[#DCD3FA]/70 disabled:opacity-60"
            >
              <Mail className={`h-3.5 w-3.5 text-[#B9A7E8] ${testingMail ? 'animate-pulse' : ''}`} aria-hidden="true" />
              <span>{testingMail ? 'Checking Gmail...' : 'Test Gmail Alert'}</span>
            </button>

            <button
              type="button"
              disabled={aiLoading}
              onClick={() => void handleExplainPosture(Boolean(aiExplain))}
              className="glass-pill inline-flex min-h-[44px] items-center gap-2 border-[#B9A7E8]/55 bg-[#2A1B4E]/80 px-4 text-xs font-semibold text-[#F5F3FA] hover:border-[#DCD3FA]/75 disabled:opacity-60"
            >
              <Sparkles className={`h-3.5 w-3.5 text-[#B9A7E8] ${aiLoading ? 'animate-spin' : ''}`} aria-hidden="true" />
              <span>{aiLoading ? 'Analyzing...' : aiExplain ? 'Re-Analyze AI' : 'AI Risk Explain'}</span>
            </button>

            <button
              type="button"
              disabled={refreshing}
              onClick={handleManualRefresh}
              className="glass-pill inline-flex min-h-[44px] items-center gap-2 border-[#B9A7E8]/45 bg-[#6B4FBB]/35 px-4 text-xs font-semibold text-[#F5F3FA] hover:border-[#DCD3FA]/70 disabled:opacity-60"
            >
              <RefreshCw
                className={`h-3.5 w-3.5 ${refreshing ? 'animate-spin' : ''}`}
                aria-hidden="true"
              />
              <span>{refreshing ? 'Refreshing...' : 'Refresh'}</span>
            </button>
          </div>
        </div>

        {/* Two-column Hero: Left 3D Triangle | Right 4 Metric Cards + Legend */}
        <div className="mt-5 grid grid-cols-1 gap-4 lg:grid-cols-12">
          <div className="lg:col-span-5">
            <Suspense
              fallback={
                <div className="glass-tile flex h-[340px] items-center justify-center rounded-2xl border border-[#B9A7E8]/20 bg-[#120C22]/85 text-xs text-[#B9A7E8]">
                  Loading 3D Security Triangle...
                </div>
              }
            >
              <RiskTriangle3D scoreInt={risk.scoreInt} axes={risk.axes} />
            </Suspense>
          </div>

          <div className="flex flex-col justify-between gap-3.5 lg:col-span-7">
            <div className="grid grid-cols-1 gap-3.5 sm:grid-cols-2">
              {/* Live Score */}
              <div className={`glass-tile rounded-2xl border p-4 ${bandMeta.border} ${bandMeta.bg}`}>
                <div className="flex items-center justify-between gap-2">
                  <span className="text-[11px] font-semibold tracking-[0.14em] text-[#B9A7E8] uppercase">
                    Live Score
                  </span>
                  <span
                    className={`rounded-full border px-2 py-0.5 text-[10px] font-bold uppercase ${bandMeta.border} bg-[#07050D]/45 ${bandMeta.text}`}
                  >
                    {bandMeta.label} ({risk.band})
                  </span>
                </div>
                <div className="mt-2 flex items-baseline gap-1.5">
                  <span className="font-heading text-3xl font-extrabold text-[#F5F3FA]">
                    {risk.loading && !risk.initialized ? '—' : risk.scoreInt}
                  </span>
                  <span className="text-xs text-[#B9A7E8]/75">/ 100</span>
                </div>
                <div
                  aria-hidden="true"
                  className="mt-3 h-2 w-full overflow-hidden rounded-full bg-[#07050D]/55"
                >
                  <div
                    className="h-full w-full origin-left rounded-full transition-transform duration-300"
                    style={{
                      backgroundColor: bandMeta.bar,
                      transform: `scaleX(${scoreRatio})`,
                    }}
                  />
                </div>
              </div>

              {/* 24h Recovery Budget */}
              <div className="glass-tile rounded-2xl border border-[#B9A7E8]/25 bg-[#160F29]/80 p-4">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-[11px] font-semibold tracking-[0.14em] text-[#B9A7E8] uppercase">
                    24h Recovery Cap
                  </span>
                  <ShieldCheck className="h-4 w-4 text-[#B9A7E8]" aria-hidden="true" />
                </div>
                <div className="mt-2 flex items-baseline gap-1.5">
                  <span className="font-heading text-2xl font-bold text-[#F5F3FA]">
                    -{Number(risk.recoveryUsed24h || 0).toFixed(1)}
                  </span>
                  <span className="text-xs text-[#B9A7E8]/75">
                    / -{Number(risk.recoveryCap24h || 15).toFixed(0)} max pts
                  </span>
                </div>
                <div
                  aria-hidden="true"
                  className="mt-3 h-2 w-full overflow-hidden rounded-full bg-[#07050D]/55"
                >
                  <div
                    className="h-full w-full origin-left rounded-full bg-[#957CE0] transition-transform duration-300"
                    style={{ transform: `scaleX(${Math.max(0.02, recoveryPct)})` }}
                  />
                </div>
              </div>

              {/* Malware Floor (7d Half-Life) */}
              <div className="glass-tile rounded-2xl border border-[#B9A7E8]/25 bg-[#160F29]/80 p-4">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-[11px] font-semibold tracking-[0.14em] text-[#B9A7E8] uppercase">
                    Malware Floor (7d)
                  </span>
                  <ShieldAlert className="h-4 w-4 text-[#D19EC0]" aria-hidden="true" />
                </div>
                <div className="mt-2 flex items-baseline gap-1.5">
                  <span className="font-heading text-2xl font-bold text-[#F5F3FA]">
                    {Number(risk.confirmedMalwareFloor || 0).toFixed(1)}
                  </span>
                  <span className="text-xs text-[#B9A7E8]/75">min score floor</span>
                </div>
                <p className="mt-2 text-[11px] text-[#B9A7E8]/75">
                  Decays smoothly on a 7-day half-life; normal logins cannot erase malware penalties.
                </p>
              </div>

              {/* Policy 06 Gate */}
              <div className="glass-tile rounded-2xl border border-[#B9A7E8]/25 bg-[#160F29]/80 p-4">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-[11px] font-semibold tracking-[0.14em] text-[#B9A7E8] uppercase">
                    Policy 06 Gate
                  </span>
                  <Lock className="h-4 w-4 text-[#B9A7E8]" aria-hidden="true" />
                </div>
                <div className="mt-2 flex items-center gap-2">
                  <span className="font-heading text-xl font-bold text-[#F5F3FA]">
                    {risk.decision || 'ALLOW'}
                  </span>
                  {risk.lockdown?.active && (
                    <span className="rounded-full border border-[#C4738E]/65 bg-[#54223B]/80 px-2 py-0.5 text-[10px] font-bold text-[#F7CDD7] uppercase">
                      Locked
                    </span>
                  )}
                </div>
                <p className="mt-2 text-[11px] text-[#B9A7E8]/75">
                  Score &ge; 80 triggers a 3-hour critical lockdown &amp; session revocation.
                </p>
              </div>
            </div>

            {/* Band Legend Strip */}
            <div className="flex flex-wrap items-center gap-2 pt-1">
              {RISK_BANDS.map((b) => {
                const current = risk.band === b.key;
                return (
                  <span
                    key={b.key}
                    className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-[10px] font-semibold uppercase ${
                      current
                        ? `${b.border} ${b.bg} ${b.text}`
                        : 'border-white/10 bg-[#120C20]/60 text-[#B9A7E8]/65'
                    }`}
                  >
                    <span
                      aria-hidden="true"
                      className="h-2 w-2 rounded-full"
                      style={{ backgroundColor: b.bar }}
                    />
                    <span>
                      {b.label} {b.min}–{b.max}
                    </span>
                  </span>
                );
              })}
            </div>
          </div>
        </div>
      </section>

      {/* Phase B Gemini AI Explanation + Phase C Device/IPinfo Context */}
      <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
        {/* Gemini Risk Explanation Card */}
        <section className="glass glass-strong rounded-[22px] p-5 sm:p-6 lg:col-span-6">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <Brain className="h-4 w-4 text-[#B9A7E8]" aria-hidden="true" />
              <h2 className="font-heading text-sm font-bold tracking-[0.12em] text-[#F5F3FA] uppercase">
                AI Risk Explanation (PII-Redacted)
              </h2>
            </div>
            {aiExplain && (
              <span className="rounded-full border border-[#B9A7E8]/35 bg-[#2A1B4E]/80 px-2.5 py-0.5 text-[10px] font-semibold text-[#DCD3FA] uppercase">
                {aiExplain.provider === 'gemini' ? `Gemini (${aiExplain.model || 'Flash'})` : 'Local Analyzer'}
                {aiExplain.cached ? ' · Cached' : ''}
              </span>
            )}
          </div>

          {!aiExplain ? (
            <div className="mt-4 rounded-2xl border border-[#B9A7E8]/20 bg-[#140E24]/75 p-5">
              <p className="text-xs leading-relaxed text-[#DCD3FA]/85 sm:text-sm">
                Tap <strong>AI Risk Explain</strong> to summarize your score trajectory, top triggers, and safe
                recovery path using sanitized numeric telemetry only (never emails, passwords, IPs, or raw keystrokes).
              </p>
              <button
                type="button"
                disabled={aiLoading}
                onClick={() => void handleExplainPosture(false)}
                className="glass-pill mt-4 inline-flex min-h-[42px] items-center gap-2 border-[#B9A7E8]/45 bg-[#6B4FBB]/40 px-4 text-xs font-semibold text-[#F5F3FA] hover:border-[#DCD3FA]/70 disabled:opacity-55"
              >
                <Sparkles className="h-3.5 w-3.5" aria-hidden="true" />
                <span>{aiLoading ? 'Generating Analysis...' : 'Generate Explanation'}</span>
              </button>
            </div>
          ) : (
            <div className="mt-4 space-y-3">
              <div className="rounded-xl border border-[#B9A7E8]/25 bg-[#160F29]/85 p-3.5">
                <h3 className="text-xs font-bold text-[#F5F3FA] sm:text-sm">{aiExplain.headline}</h3>
                <p className="mt-1.5 text-xs leading-relaxed text-[#DCD3FA]/85">{aiExplain.summary}</p>
              </div>
              {aiExplain.topDrivers?.length > 0 && (
                <div>
                  <div className="text-[10px] font-semibold tracking-[0.12em] text-[#B9A7E8] uppercase">
                    Key Score Drivers
                  </div>
                  <ul className="mt-1.5 space-y-1 text-xs text-[#F5F3FA]/90">
                    {aiExplain.topDrivers.map((d) => (
                      <li key={d} className="rounded-lg border border-white/10 bg-[#140E24]/70 px-3 py-1.5">
                        {d}
                      </li>
                    ))}
                  </ul>
                </div>
              )}
              {aiExplain.recommendations?.length > 0 && (
                <div>
                  <div className="text-[10px] font-semibold tracking-[0.12em] text-[#B9A7E8] uppercase">
                    Recommended Actions
                  </div>
                  <ul className="mt-1.5 space-y-1 text-xs text-[#DCD3FA]/90">
                    {aiExplain.recommendations.map((rec) => (
                      <li key={rec} className="rounded-lg border border-[#B9A7E8]/20 bg-[#2A1B4E]/35 px-3 py-1.5">
                        {rec}
                      </li>
                    ))}
                  </ul>
                </div>
              )}
            </div>
          )}
        </section>

        {/* Phase C Context & IPinfo Posture Card */}
        <section className="glass glass-strong rounded-[22px] p-5 sm:p-6 lg:col-span-6">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <Globe className="h-4 w-4 text-[#B9A7E8]" aria-hidden="true" />
              <h2 className="font-heading text-sm font-bold tracking-[0.12em] text-[#F5F3FA] uppercase">
                Device Context &amp; Geolocation
              </h2>
            </div>
            <span className="rounded-full border border-[#B9A7E8]/35 bg-[#2A1B4E]/75 px-2.5 py-0.5 text-[10px] font-semibold text-[#DCD3FA] uppercase">
              {contextPosture?.trustedCount || 0} Trusted Devices
            </span>
          </div>

          <p className="mt-2 text-[11px] text-[#B9A7E8]/80">
            New devices, IPinfo locations, or file attributes <strong>alone add 0 points</strong>. Only correlated
            threats (e.g., unknown device + unusual location, 8 keystroke failures &rarr; OTP failure, or repeated
            post-malware uploads) escalate risk.
          </p>

          {!contextPosture?.devices?.length ? (
            <div className="mt-4 rounded-2xl border border-[#B9A7E8]/20 bg-[#140E24]/75 p-5 text-xs text-[#B9A7E8]/80">
              No persistent device baseline recorded yet. Sign in cleanly on Keystroke or OTP ZEN to anchor your
              primary device.
            </div>
          ) : (
            <div className="mt-3 space-y-2">
              {contextPosture.devices.slice(0, 4).map((dev) => (
                <div
                  key={dev.id || dev.label}
                  className="glass-tile flex items-center justify-between gap-3 rounded-xl border border-white/10 bg-[#140E24]/80 px-3.5 py-2.5"
                >
                  <div className="flex min-w-0 items-center gap-2.5">
                    <DeviceClassIcon deviceClass={dev.deviceClass} />
                    <div className="min-w-0">
                      <div className="truncate text-xs font-semibold text-[#F5F3FA]">{dev.label}</div>
                      <div className="truncate text-[10px] text-[#B9A7E8]/75">
                        {dev.country || 'LOCAL'}
                        {dev.region ? ` · ${dev.region}` : ''} &middot; {dev.ipPrefix || 'local'} &middot;{' '}
                        {dev.cleanLogins} clean login{dev.cleanLogins === 1 ? '' : 's'}
                      </div>
                    </div>
                  </div>
                  <span
                    className={`shrink-0 rounded-full border px-2 py-0.5 text-[10px] font-bold uppercase ${
                      dev.trusted
                        ? 'border-[#B9A7E8]/45 bg-[#2A1B4E]/80 text-[#DCD3FA]'
                        : 'border-white/15 bg-[#120C20]/80 text-[#B9A7E8]/70'
                    }`}
                  >
                    {dev.trusted ? 'Trusted' : 'Observed'}
                  </span>
                </div>
              ))}
            </div>
          )}
        </section>
      </div>

      {/* Main-Account Managed Sub-Accounts Isolation Risk Summary (USER & ADMIN Main only) */}
      {perms.canViewManagedSubAccountsRisk && risk.subAccounts?.length > 0 && (
        <section className="glass glass-strong rounded-[22px] p-5 sm:p-6">
          <div className="flex items-center gap-2">
            <Users className="h-4 w-4 text-[#B9A7E8]" aria-hidden="true" />
            <h2 className="font-heading text-sm font-bold tracking-[0.12em] text-[#F5F3FA] uppercase">
              Managed Sub-Account Isolated Risk Posture
            </h2>
          </div>
          <div className="mt-3 grid grid-cols-1 gap-3 sm:grid-cols-2">
            {risk.subAccounts.map((sub) => {
              const sBand = getRiskBandMeta(sub.score);
              return (
                <div
                  key={sub.id}
                  className="glass-tile flex items-center justify-between gap-3 rounded-xl border border-white/10 bg-[#140E24]/80 px-4 py-3"
                >
                  <div className="min-w-0">
                    <div className="flex items-center gap-2">
                      <span className="truncate text-xs font-bold text-[#F5F3FA]">
                        @{sub.username}
                      </span>
                      <span className="text-[10px] font-semibold text-[#B9A7E8]/75 uppercase">
                        {sub.role}
                      </span>
                    </div>
                    <p className="mt-0.5 truncate text-[11px] text-[#B9A7E8]/70">{sub.latestLabel}</p>
                  </div>
                  <div className="flex shrink-0 items-center gap-2">
                    <span className="font-heading text-base font-bold text-[#F5F3FA]">{sub.score}</span>
                    <span className={`rounded-full border px-2 py-0.5 text-[10px] font-bold uppercase ${sBand.border} ${sBand.bg} ${sBand.text}`}>
                      {sub.locked ? 'Locked' : sBand.label}
                    </span>
                  </div>
                </div>
              );
            })}
          </div>
        </section>
      )}

      {/* ADMIN-ONLY Aggregate Organization Risk Overview (Server enforced; never leaks PII) */}
      {perms.canViewOrgAdminRiskOverview && adminOverview && (
        <section className="glass glass-strong rounded-[22px] p-5 sm:p-6">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <ShieldAlert className="h-4 w-4 text-[#D19EC0]" aria-hidden="true" />
              <h2 className="font-heading text-sm font-bold tracking-[0.12em] text-[#F5F3FA] uppercase">
                ADMIN System-Wide Risk Posture (Anonymized)
              </h2>
            </div>
            <span className="text-[11px] text-[#B9A7E8]/75">
              {adminOverview.totalTrackedAccounts || 0} tracked &middot;{' '}
              {adminOverview.activeCriticalLockdowns || 0} active 3h locks &middot;{' '}
              {adminOverview.correlationsLast24h || 0} correlations (24h)
            </span>
          </div>

          <div className="mt-3 grid grid-cols-2 gap-2.5 sm:grid-cols-5">
            {RISK_BANDS.map((b) => (
              <div
                key={b.key}
                className="glass-tile rounded-xl border border-white/10 bg-[#140E24]/80 px-3 py-2.5 text-center"
              >
                <div className="text-[10px] font-semibold text-[#B9A7E8]/80 uppercase">{b.label}</div>
                <div className="mt-1 font-heading text-xl font-bold text-[#F5F3FA]">
                  {adminOverview.bandCounts?.[b.key] || 0}
                </div>
              </div>
            ))}
          </div>
        </section>
      )}

      {/* Interactive Filterable & Paginated Immutable Ledger */}
      <section className="glass glass-strong rounded-[22px] p-5 sm:p-6">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2">
            <Activity className="h-4 w-4 text-[#B9A7E8]" aria-hidden="true" />
            <h2 className="font-heading text-sm font-bold tracking-[0.12em] text-[#F5F3FA] uppercase sm:text-base">
              Risk Event Ledger &amp; Drill-Down
            </h2>
          </div>
          <span className="text-[11px] text-[#B9A7E8]/75">
            Ledger v{risk.version || 1} &middot; {totalEvents} matching events
          </span>
        </div>

        {/* Filter Controls */}
        <div className="mt-4 grid grid-cols-1 gap-2.5 sm:grid-cols-2 lg:grid-cols-4">
          <div className="relative">
            <Search className="pointer-events-none absolute top-1/2 left-3 h-3.5 w-3.5 -translate-y-1/2 text-[#B9A7E8]/70" aria-hidden="true" />
            <input
              type="search"
              value={searchText}
              onChange={(e) => setSearchText(e.target.value)}
              placeholder="Search event or reason code..."
              aria-label="Search risk events"
              className="min-h-[42px] w-full rounded-xl border border-[#B9A7E8]/25 bg-[#120C22]/85 pr-3 pl-9 text-xs text-[#F5F3FA] placeholder-[#B9A7E8]/50 focus:border-[#B9A7E8]/70 focus:outline-none"
            />
          </div>

          <div className="relative flex items-center">
            <Filter className="pointer-events-none absolute left-3 h-3.5 w-3.5 text-[#B9A7E8]/70" aria-hidden="true" />
            <select
              aria-label="Filter by source"
              value={sourceFilter}
              onChange={(e) => {
                setSourceFilter(e.target.value);
                setPage(1);
              }}
              className="min-h-[42px] w-full rounded-xl border border-[#B9A7E8]/25 bg-[#120C22]/85 pr-3 pl-9 text-xs text-[#F5F3FA] focus:border-[#B9A7E8]/70 focus:outline-none"
            >
              {SOURCE_OPTIONS.map((opt) => (
                <option key={opt.key} value={opt.key} className="bg-[#120C22]">
                  {opt.label}
                </option>
              ))}
            </select>
          </div>

          <select
            aria-label="Filter by severity"
            value={severityFilter}
            onChange={(e) => {
              setSeverityFilter(e.target.value);
              setPage(1);
            }}
            className="min-h-[42px] w-full rounded-xl border border-[#B9A7E8]/25 bg-[#120C22]/85 px-3 text-xs text-[#F5F3FA] focus:border-[#B9A7E8]/70 focus:outline-none"
          >
            {SEVERITY_OPTIONS.map((opt) => (
              <option key={opt.key} value={opt.key} className="bg-[#120C22]">
                {opt.label}
              </option>
            ))}
          </select>

          <div className="flex items-center gap-1 rounded-xl border border-[#B9A7E8]/25 bg-[#120C22]/85 p-1">
            {RANGE_OPTIONS.map((opt) => (
              <button
                key={opt.key}
                type="button"
                onClick={() => {
                  setRangeFilter(opt.key);
                  setPage(1);
                }}
                className={`flex-1 rounded-lg py-1.5 text-[11px] font-semibold transition-colors ${
                  rangeFilter === opt.key
                    ? 'bg-[#6B4FBB]/55 text-[#F5F3FA]'
                    : 'text-[#B9A7E8]/70 hover:text-[#F5F3FA]'
                }`}
              >
                {opt.label}
              </button>
            ))}
          </div>
        </div>

        {loadingLedger && !displayedEvents.length ? (
          <div className="mt-4 rounded-2xl border border-[#B9A7E8]/20 bg-[#140E24]/70 p-6 text-center text-xs text-[#B9A7E8]/80">
            Loading filtered risk ledger...
          </div>
        ) : displayedEvents.length === 0 ? (
          <div className="mt-4 rounded-2xl border border-[#B9A7E8]/20 bg-[#140E24]/70 p-6 text-center text-xs text-[#B9A7E8]/80 sm:text-sm">
            No matching risk events for the selected filters.
          </div>
        ) : (
          <div className="mt-4 space-y-2.5">
            {displayedEvents.map((ev) => {
              const pts = Number(ev.points || 0);
              const isUp = pts > 0;
              const isDown = pts < 0;
              const EvIcon = isUp ? ArrowUpRight : isDown ? ArrowDownRight : Minus;
              const ptsStr =
                pts === 0
                  ? '0'
                  : `${isUp ? '+' : '-'}${Number.isInteger(Math.abs(pts)) ? Math.abs(pts) : Math.abs(pts).toFixed(1)}`;
              const badgeCls = isUp
                ? 'border-[#C4738E]/55 bg-[#54223B]/75 text-[#F7CDD7]'
                : isDown
                  ? 'border-[#B9A7E8]/45 bg-[#2A1B4E]/80 text-[#DCD3FA]'
                  : 'border-white/15 bg-[#19122E]/75 text-[#B9A7E8]';

              return (
                <button
                  key={ev.id || `${ev.reasonCode}-${ev.createdAt}`}
                  type="button"
                  onClick={() => setSelectedEvent(ev)}
                  className="glass-tile mfbas-hover-lift flex w-full flex-col justify-between gap-2 rounded-xl border border-white/10 bg-[#140E24]/80 px-4 py-3 text-left transition-colors hover:border-[#B9A7E8]/45 sm:flex-row sm:items-center"
                >
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="rounded-md border border-[#B9A7E8]/30 bg-[#2A1B4E]/75 px-2 py-0.5 text-[10px] font-bold tracking-wider text-[#DCD3FA] uppercase">
                        {ev.source || 'risk'}
                      </span>
                      <span className="rounded-md border border-white/10 bg-[#0D0917]/75 px-1.5 py-0.5 text-[10px] text-[#B9A7E8]/80 uppercase">
                        {ev.severity || 'info'}
                      </span>
                      <span className="text-xs font-semibold text-[#F5F3FA] sm:text-sm">
                        {ev.label || ev.reasonCode}
                      </span>
                    </div>
                    <div className="mt-1 flex flex-wrap items-center gap-2 text-[11px] text-[#B9A7E8]/70">
                      <span className="font-mono">{ev.reasonCode}</span>
                      <span>&middot;</span>
                      <span className="inline-flex items-center gap-1">
                        <Clock className="h-3 w-3" aria-hidden="true" />
                        {formatTimestamp(ev.createdAt)}
                      </span>
                    </div>
                  </div>

                  <span
                    className={`inline-flex shrink-0 items-center gap-1 self-start rounded-full border px-2.5 py-1 text-xs font-bold sm:self-center ${badgeCls}`}
                  >
                    <EvIcon className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>{ptsStr}</span>
                  </span>
                </button>
              );
            })}
          </div>
        )}

        {/* Pagination Bar */}
        {totalPages > 1 && (
          <div className="mt-4 flex items-center justify-between gap-3 border-t border-white/10 pt-3">
            <button
              type="button"
              disabled={page <= 1}
              onClick={() => setPage((p) => Math.max(1, p - 1))}
              className="glass-pill inline-flex min-h-[38px] items-center gap-1 px-3 text-xs font-semibold text-[#DCD3FA] disabled:opacity-40"
            >
              <ChevronLeft className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Prev</span>
            </button>
            <span className="text-xs text-[#B9A7E8]">
              Page {page} of {totalPages}
            </span>
            <button
              type="button"
              disabled={page >= totalPages}
              onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
              className="glass-pill inline-flex min-h-[38px] items-center gap-1 px-3 text-xs font-semibold text-[#DCD3FA] disabled:opacity-40"
            >
              <span>Next</span>
              <ChevronRight className="h-3.5 w-3.5" aria-hidden="true" />
            </button>
          </div>
        )}
      </section>

      {/* Event Drill-Down Modal (Esc or click outside closes cleanly) */}
      {selectedEvent && (
        <div
          role="dialog"
          aria-modal="true"
          aria-label="Risk event drill-down"
          onClick={() => setSelectedEvent(null)}
          className="fixed inset-0 z-[9990] flex items-center justify-center bg-[#07050D]/80 p-4"
        >
          <div
            onClick={(e) => e.stopPropagation()}
            className="glass glass-strong w-full max-w-lg rounded-2xl border border-[#B9A7E8]/45 p-5 text-[#F5F3FA] sm:p-6"
          >
            <div className="flex items-start justify-between gap-3">
              <div>
                <span className="rounded-md border border-[#B9A7E8]/35 bg-[#2A1B4E]/80 px-2 py-0.5 text-[10px] font-bold tracking-wider text-[#DCD3FA] uppercase">
                  {selectedEvent.source || 'risk'} &middot; {selectedEvent.severity || 'info'}
                </span>
                <h3 className="mt-2 font-heading text-base font-bold text-[#F5F3FA]">
                  {selectedEvent.label || selectedEvent.reasonCode}
                </h3>
              </div>
              <button
                type="button"
                aria-label="Close drill-down"
                onClick={() => setSelectedEvent(null)}
                className="rounded-full p-1.5 text-[#B9A7E8] hover:bg-white/10 hover:text-[#F5F3FA]"
              >
                <X className="h-4 w-4" aria-hidden="true" />
              </button>
            </div>

            <div className="mt-4 space-y-2 text-xs">
              <div className="flex justify-between border-b border-white/10 pb-2">
                <span className="text-[#B9A7E8]">Reason Code</span>
                <span className="font-mono text-[#F5F3FA]">{selectedEvent.reasonCode}</span>
              </div>
              <div className="flex justify-between border-b border-white/10 pb-2">
                <span className="text-[#B9A7E8]">Risk Impact</span>
                <span className="font-bold text-[#F5F3FA]">
                  {Number(selectedEvent.points || 0) > 0
                    ? `+${selectedEvent.points}`
                    : selectedEvent.points || 0}{' '}
                  pts
                </span>
              </div>
              <div className="flex justify-between border-b border-white/10 pb-2">
                <span className="text-[#B9A7E8]">Timestamp</span>
                <span>{formatTimestamp(selectedEvent.createdAt)}</span>
              </div>
              <div>
                <span className="text-[#B9A7E8]">Sanitized Event Metadata</span>
                <pre className="mt-1.5 max-h-40 overflow-auto rounded-xl border border-white/10 bg-[#07050D]/80 p-3 font-mono text-[11px] text-[#DCD3FA]">
                  {JSON.stringify(selectedEvent.metadata || {}, null, 2)}
                </pre>
              </div>
            </div>
          </div>
        </div>
      )}
    </DashboardShell>
  );
}
