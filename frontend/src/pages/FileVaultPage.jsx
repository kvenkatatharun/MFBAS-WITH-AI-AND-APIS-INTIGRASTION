import { useCallback, useEffect, useRef, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  ArrowLeft,
  ChevronLeft,
  ChevronRight,
  Download,
  Eye,
  FileArchive,
  FileAudio,
  FileText,
  FileVideo,
  FolderLock,
  Image as ImageIcon,
  Loader2,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  UploadCloud,
  X,
} from 'lucide-react';
import DashboardShell from '../components/dashboard/DashboardShell';
import TopBar from '../components/dashboard/TopBar';
import { VAULT_CATEGORY_CHIPS } from '../config/rules';
import { useToast } from '../context/ToastContext';
import { useDashboardChrome } from '../hooks/useDashboardChrome';
import { vaultApi } from '../services/vaultApi';
import { refreshRiskSummary } from '../utils/riskStore';

const CATEGORY_ICON = {
  images: ImageIcon,
  pdf: FileText,
  docs: FileText,
  video: FileVideo,
  audio: FileAudio,
  files: FileArchive,
};

const RISK_PILL = {
  Low: 'border-[#B9A7E8]/35 bg-[#6B4FBB]/24 text-[#DCD3FA]',
  Medium: 'border-[#C9B3E6]/40 bg-[#9B82DC]/20 text-[#E5DCF9]',
  High: 'border-[#C4738E]/50 bg-[#C4738E]/20 text-[#F4C8D6]',
  Critical: 'border-[#C4738E]/65 bg-[#C4738E]/30 text-[#F8DAE3]',
};

/**
 * FILE VAULT View (/auth/dashboard/vault)
 * - Mounted identically for BOTH USER and ADMIN roles
 * - Displays strictly ALLOWED files (quarantined objects never enter normal vault listings)
 */
export default function FileVaultPage() {
  const navigate = useNavigate();
  const { showToast } = useToast();
  const chrome = useDashboardChrome();

  const [stats, setStats] = useState(null);
  const [files, setFiles] = useState([]);
  const [category, setCategory] = useState('all');
  const [searchInput, setSearchInput] = useState('');
  const [debouncedQuery, setDebouncedQuery] = useState('');
  const [sortBy, setSortBy] = useState('date_desc');
  const [page, setPage] = useState(1);
  const [totalPages, setTotalPages] = useState(1);
  const [totalCount, setTotalCount] = useState(0);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);

  const [previewTarget, setPreviewTarget] = useState(null);
  const [previewDetail, setPreviewDetail] = useState(null);
  const [previewText, setPreviewText] = useState('');
  const [previewLoading, setPreviewLoading] = useState(false);

  const [deleteTarget, setDeleteTarget] = useState(null);
  const [deletingId, setDeletingId] = useState('');
  const [downloadingId, setDownloadingId] = useState('');

  const listAbortRef = useRef(null);
  const listSeqRef = useRef(0);
  const refreshingRef = useRef(false);

  useEffect(() => {
    const timer = setTimeout(() => {
      setPage(1);
      setDebouncedQuery(searchInput.trim());
    }, 220);
    return () => clearTimeout(timer);
  }, [searchInput]);

  const loadVaultData = useCallback(
    async ({ silent = false, forceRefresh = false, signal } = {}) => {
      if (forceRefresh && refreshingRef.current) return;
      const seq = ++listSeqRef.current;

      listAbortRef.current?.abort();
      const ownController = signal ? null : new AbortController();
      const activeSignal = signal || ownController.signal;
      listAbortRef.current = ownController;

      if (forceRefresh) refreshingRef.current = true;
      if (!silent) setLoading(true);
      else setRefreshing(true);
      try {
        const [statsRes, listRes] = await Promise.all([
          vaultApi.getVaultStats({ refresh: forceRefresh, signal: activeSignal }),
          vaultApi.listVaultFiles(
            { category, q: debouncedQuery, sort: sortBy, page, limit: 12, refresh: forceRefresh },
            { signal: activeSignal }
          ),
        ]);
        if (seq !== listSeqRef.current || activeSignal.aborted) return;
        setStats(statsRes);
        setFiles(listRes.files || []);
        setTotalPages(listRes.totalPages || 1);
        setTotalCount(listRes.total || 0);
      } catch (err) {
        if (seq === listSeqRef.current && err?.code !== 'ABORTED') {
          showToast(err?.message || 'Could not load File Vault.', 'error');
        }
      } finally {
        if (seq === listSeqRef.current) {
          setLoading(false);
          setRefreshing(false);
          refreshingRef.current = false;
        }
      }
    },
    [category, debouncedQuery, page, showToast, sortBy]
  );

  useEffect(() => {
    const controller = new AbortController();
    Promise.resolve().then(() => {
      if (!controller.signal.aborted) {
        void loadVaultData({ signal: controller.signal });
      }
    });
    const onVaultSync = () => {
      void loadVaultData({ silent: true, forceRefresh: true });
    };
    window.addEventListener('mfbas:vault-updated', onVaultSync);
    window.addEventListener('focus', onVaultSync);
    return () => {
      controller.abort();
      listAbortRef.current?.abort();
      window.removeEventListener('mfbas:vault-updated', onVaultSync);
      window.removeEventListener('focus', onVaultSync);
    };
  }, [loadVaultData]);

  useEffect(() => {
    if (!previewTarget) return undefined;
    const onKey = (ev) => {
      if (ev.key === 'Escape') {
        setPreviewTarget(null);
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [previewTarget]);

  const handleOpenView = async (file) => {
    setPreviewTarget(file);
    setPreviewDetail(null);
    setPreviewText('');
    setPreviewLoading(true);
    try {
      const detailRes = await vaultApi.getFileDetail(file.id);
      setPreviewDetail(detailRes);
      if (file.previewType === 'text') {
        const txt = await vaultApi.fetchPreviewText(file.id);
        setPreviewText(txt.slice(0, 32000));
      }
    } catch (err) {
      showToast(err?.message || 'Could not load file details.', 'error');
    } finally {
      setPreviewLoading(false);
    }
  };

  const handleDownload = async (file) => {
    if (downloadingId === file.id) return;
    setDownloadingId(file.id);
    try {
      const dlRes = await vaultApi.downloadFile(file.id, file.originalName || file.sanitizedName);
      showToast(`Downloaded ${dlRes?.filename || file.originalName}.`, 'success');
      void refreshRiskSummary({ force: true });
    } catch (err) {
      showToast(err?.message || 'Download blocked or unavailable.', 'error');
    } finally {
      setDownloadingId('');
    }
  };

  const handleConfirmDelete = async () => {
    if (!deleteTarget) return;
    setDeletingId(deleteTarget.id);
    try {
      await vaultApi.deleteFile(deleteTarget.id);
      showToast(`${deleteTarget.originalName} permanently removed from vault.`, 'success');
      setDeleteTarget(null);
      if (previewTarget?.id === deleteTarget.id) setPreviewTarget(null);
      void loadVaultData({ silent: true });
      void refreshRiskSummary({ force: true });
    } catch (err) {
      showToast(err?.message || 'Could not delete file.', 'error');
    } finally {
      setDeletingId('');
    }
  };

  const quotaPct = stats?.quotaBytes
    ? Math.min(100, Math.round((stats.storageUsedBytes / stats.quotaBytes) * 100))
    : 0;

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
          onReturnPrimary={chrome.handleReturnPrimary}
        />
      }
    >
      {/* Header & Top Action Controls */}
      <section data-dash-section className="glass rounded-[22px] p-4 sm:p-6">
        <div className="flex flex-col gap-4 md:flex-row md:items-center md:justify-between">
          <div className="space-y-1">
            <button
              type="button"
              onClick={() => navigate('/auth/dashboard')}
              className="glass-pill mb-2 inline-flex min-h-[44px] items-center gap-1.5 px-3.5 text-xs font-semibold text-[#B9A7E8] hover:text-[#F5F3FA]"
            >
              <ArrowLeft className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Back to Dashboard</span>
            </button>
            <div className="flex items-center gap-2.5">
              <FolderLock className="h-6 w-6 text-[#B9A7E8]" aria-hidden="true" />
              <h1 className="font-heading text-xl font-bold tracking-[0.06em] text-[#F5F3FA] sm:text-2xl">
                FILE VAULT
              </h1>
            </div>
            <p className="text-xs font-medium tracking-[0.12em] text-[#B9A7E8]/85 uppercase">
              IMPORTED FILES: ALL FILES STORED IN SECURE STORAGE
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
            {stats?.scannerHealth && (
              <span
                className={`glass-pill inline-flex min-h-[44px] items-center gap-1.5 px-3 text-[11px] font-semibold ${
                  stats.scannerHealth.reachable ? 'text-[#B9A7E8]' : 'text-[#C4738E]'
                }`}
              >
                {stats.scannerHealth.reachable ? (
                  <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
                ) : (
                  <ShieldAlert className="h-3.5 w-3.5" aria-hidden="true" />
                )}
                <span>ClamAV {stats.scannerHealth.status}</span>
              </span>
            )}

            <button
              type="button"
              onClick={() => navigate('/auth/dashboard/abac')}
              className="glass-pill inline-flex min-h-[44px] items-center gap-2 rounded-xl border-[#B9A7E8]/55 bg-[#6B4FBB]/45 px-4 py-2 text-xs font-semibold tracking-[0.08em] text-[#F5F3FA] uppercase hover:bg-[#6B4FBB]/65"
            >
              <UploadCloud className="h-4 w-4" aria-hidden="true" />
              <span>IMPORT FILES TO VAULT</span>
            </button>

            <button
              type="button"
              onClick={() => void loadVaultData({ silent: true, forceRefresh: true })}
              disabled={refreshing}
              className="glass-pill inline-flex min-h-[44px] items-center gap-1.5 px-4 text-xs font-semibold text-[#F5F3FA] hover:border-[#B9A7E8]/55 disabled:opacity-60"
            >
              <RefreshCw
                className={`h-3.5 w-3.5 text-[#B9A7E8] ${refreshing ? 'animate-spin' : ''}`}
                aria-hidden="true"
              />
              <span>REFRESH</span>
            </button>
          </div>
        </div>

        {/* Real Stat Strip */}
        <div className="mt-5 grid grid-cols-2 gap-2.5 sm:grid-cols-4 lg:grid-cols-8">
          {[
            { label: 'Total Files', value: stats?.totalFiles ?? 0 },
            { label: 'Images', value: stats?.images ?? 0 },
            { label: 'Documents', value: stats?.documents ?? 0 },
            { label: 'Videos', value: stats?.video ?? 0 },
            { label: 'Audio', value: stats?.audio ?? 0 },
            { label: 'Other', value: stats?.files ?? 0 },
            { label: 'Storage Used', value: stats?.storageUsedFormatted ?? '0 B' },
            { label: 'Quota Left', value: stats?.quotaRemainingFormatted ?? '500.00 MB' },
          ].map((item) => (
            <div key={item.label} className="glass-tile rounded-xl p-3">
              <div className="text-[10px] font-semibold tracking-[0.08em] text-[#F5F3FA]/55 uppercase">
                {item.label}
              </div>
              <div className="mt-1 truncate font-heading text-sm font-bold text-[#F5F3FA] sm:text-base">
                {item.value}
              </div>
            </div>
          ))}
        </div>

        {/* GPU scaleX Quota Bar */}
        <div className="mt-4">
          <div className="mb-1 flex items-center justify-between text-[11px] text-[#F5F3FA]/65">
            <span>Account Quota Utilization</span>
            <span className="font-mono text-[#B9A7E8]">{quotaPct}% used</span>
          </div>
          <div className="h-1.5 w-full overflow-hidden rounded-full bg-[#07050D]/75">
            <div
              className="h-full origin-left rounded-full bg-gradient-to-r from-[#6B4FBB] to-[#B9A7E8] transition-transform duration-300"
              style={{ transform: `scaleX(${Math.max(0.01, quotaPct / 100)})` }}
            />
          </div>
        </div>
      </section>

      {/* Filter Bar & File Listing */}
      <section data-dash-section className="glass rounded-[22px] p-4 sm:p-6">
        <div className="flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between">
          <div className="flex flex-wrap gap-1.5" role="group" aria-label="File category filters">
            {VAULT_CATEGORY_CHIPS.map((chip) => {
              const active = category === chip.key;
              return (
                <button
                  key={chip.key}
                  type="button"
                  onClick={() => {
                    setCategory(chip.key);
                    setPage(1);
                  }}
                  className={`min-h-[44px] rounded-full border px-3.5 text-[11px] font-semibold tracking-[0.08em] transition-colors ${
                    active
                      ? 'border-[#B9A7E8]/70 bg-[#6B4FBB]/40 text-[#F5F3FA]'
                      : 'border-[#F5F3FA]/14 bg-[#07050D]/45 text-[#F5F3FA]/70 hover:text-[#F5F3FA]'
                  }`}
                >
                  {chip.label}
                </button>
              );
            })}
          </div>

          <div className="flex flex-col gap-2 sm:flex-row sm:items-center">
            <label className="relative flex items-center">
              <Search className="pointer-events-none absolute left-3 h-3.5 w-3.5 text-[#B9A7E8]" aria-hidden="true" />
              <input
                type="search"
                value={searchInput}
                onChange={(e) => setSearchInput(e.target.value)}
                placeholder="Search filenames..."
                aria-label="Search vault files"
                className="min-h-[44px] w-full rounded-xl border border-[#F5F3FA]/15 bg-[#07050D]/60 pl-9 pr-3 text-xs text-[#F5F3FA] placeholder:text-[#F5F3FA]/40 focus:border-[#B9A7E8]/70 focus:outline-none sm:w-52"
              />
            </label>

            <select
              value={sortBy}
              onChange={(e) => {
                setSortBy(e.target.value);
                setPage(1);
              }}
              aria-label="Sort vault files"
              className="min-h-[44px] rounded-xl border border-[#F5F3FA]/15 bg-[#07050D]/70 px-3 text-xs text-[#F5F3FA] focus:border-[#B9A7E8]/70 focus:outline-none"
            >
              <option value="date_desc">Newest first</option>
              <option value="date_asc">Oldest first</option>
              <option value="name_asc">Name (A-Z)</option>
              <option value="size_desc">Largest size</option>
              <option value="risk_desc">Highest risk</option>
            </select>
          </div>
        </div>

        {/* Loading Skeleton */}
        {loading ? (
          <div className="mt-5 grid gap-3">
            {[1, 2, 3].map((row) => (
              <div key={row} className="glass-tile h-16 animate-pulse rounded-xl bg-[#2A1B4E]/30" />
            ))}
          </div>
        ) : files.length === 0 ? (
          <div className="glass-tile mt-5 flex flex-col items-center justify-center rounded-2xl p-8 text-center">
            <FolderLock className="h-9 w-9 text-[#B9A7E8]/60" aria-hidden="true" />
            <h2 className="mt-3 font-heading text-base font-semibold text-[#F5F3FA]">
              No Verified Files in Vault
            </h2>
            <p className="mt-1 max-w-md text-xs text-[#F5F3FA]/65">
              Only files approved by all 6 ABAC &amp; ClamAV security policies appear here.
              Quarantined or rejected items are blocked from entering your File Vault.
            </p>
            <button
              type="button"
              onClick={() => navigate('/auth/dashboard/abac')}
              className="glass-pill mt-4 inline-flex min-h-[44px] items-center gap-2 rounded-xl border-[#B9A7E8]/55 bg-[#6B4FBB]/45 px-4 py-2 text-xs font-semibold text-[#F5F3FA] uppercase hover:bg-[#6B4FBB]/65"
            >
              <UploadCloud className="h-4 w-4" aria-hidden="true" />
              <span>IMPORT FILES TO VAULT</span>
            </button>
          </div>
        ) : (
          <>
            {/* Desktop Table */}
            <div className="mt-5 hidden overflow-x-auto lg:block">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-[#F5F3FA]/12 text-[10px] font-semibold tracking-[0.1em] text-[#B9A7E8]/80 uppercase">
                    <th className="py-3 pr-3">File Name</th>
                    <th className="py-3 pr-3">Type</th>
                    <th className="py-3 pr-3">Size</th>
                    <th className="py-3 pr-3">Upload Date</th>
                    <th className="py-3 pr-3">Owner / Account</th>
                    <th className="py-3 pr-3">Security / Scan</th>
                    <th className="py-3 text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#F5F3FA]/8">
                  {files.map((file) => {
                    const Icon = CATEGORY_ICON[file.category] || FileArchive;
                    return (
                      <tr key={file.id} className="hover:bg-[#6B4FBB]/10">
                        <td className="py-3 pr-3">
                          <div className="flex items-center gap-2.5">
                            <span className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border border-[#B9A7E8]/25 bg-[#2A1B4E]/60 text-[#B9A7E8]">
                              <Icon className="h-4 w-4" aria-hidden="true" />
                            </span>
                            <div className="min-w-0">
                              <div className="max-w-[230px] truncate font-semibold text-[#F5F3FA]">
                                {file.originalName}
                              </div>
                              {file.isDuplicate && (
                                <span className="text-[10px] text-[#B9A7E8]/80">Duplicate SHA-256 flagged</span>
                              )}
                            </div>
                          </div>
                        </td>
                        <td className="py-3 pr-3 font-mono text-[11px] uppercase text-[#F5F3FA]/80">
                          .{file.extension || 'bin'}
                        </td>
                        <td className="py-3 pr-3 text-[#F5F3FA]/85">{file.sizeFormatted}</td>
                        <td className="py-3 pr-3 text-[#F5F3FA]/70">
                          {file.createdAt ? new Date(file.createdAt).toLocaleString() : '-'}
                        </td>
                        <td className="py-3 pr-3">
                          <div className="font-medium text-[#F5F3FA]">{file.ownerUsername}</div>
                          <div className="text-[10px] text-[#F5F3FA]/55 uppercase">
                            {file.accountType} &middot; {file.source}
                          </div>
                        </td>
                        <td className="py-3 pr-3">
                          <div className="flex flex-wrap items-center gap-1.5">
                            <span className="rounded-full border border-[#B9A7E8]/35 bg-[#6B4FBB]/24 px-2 py-0.5 text-[10px] font-semibold text-[#F5F3FA]">
                              {file.status}
                            </span>
                            <span className="rounded-full border border-[#F5F3FA]/15 px-2 py-0.5 text-[10px] text-[#B9A7E8]">
                              {file.scanStatus}
                            </span>
                            <span
                              className={`rounded-full border px-2 py-0.5 text-[10px] font-semibold ${
                                RISK_PILL[file.riskLevel] || RISK_PILL.Low
                              }`}
                            >
                              {file.riskLevel} ({file.riskScore})
                            </span>
                          </div>
                        </td>
                        <td className="py-3 text-right">
                          <div className="inline-flex items-center gap-1.5">
                            <button
                              type="button"
                              onClick={() => void handleOpenView(file)}
                              className="glass-pill inline-flex min-h-[36px] items-center gap-1 px-2.5 text-[11px] font-semibold text-[#F5F3FA]"
                            >
                              <Eye className="h-3.5 w-3.5 text-[#B9A7E8]" aria-hidden="true" />
                              <span>VIEW</span>
                            </button>
                            <button
                              type="button"
                              onClick={() => void handleDownload(file)}
                              disabled={downloadingId === file.id}
                              className="glass-pill inline-flex min-h-[36px] items-center gap-1 px-2.5 text-[11px] font-semibold text-[#F5F3FA] disabled:opacity-60"
                            >
                              {downloadingId === file.id ? (
                                <Loader2 className="h-3.5 w-3.5 animate-spin text-[#B9A7E8]" />
                              ) : (
                                <Download className="h-3.5 w-3.5 text-[#B9A7E8]" aria-hidden="true" />
                              )}
                              <span>DOWNLOAD</span>
                            </button>
                            <button
                              type="button"
                              onClick={() => setDeleteTarget(file)}
                              className="inline-flex min-h-[36px] items-center gap-1 rounded-full border border-[#C4738E]/40 bg-[#C4738E]/15 px-2.5 text-[11px] font-semibold text-[#F4C8D6] hover:bg-[#C4738E]/25"
                            >
                              <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                              <span>DELETE</span>
                            </button>
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>

            {/* Mobile & Tablet Stacked Cards */}
            <div className="mt-5 grid gap-3 lg:hidden">
              {files.map((file) => {
                const Icon = CATEGORY_ICON[file.category] || FileArchive;
                return (
                  <div key={file.id} className="glass-tile rounded-2xl p-4">
                    <div className="flex items-start justify-between gap-2">
                      <div className="flex min-w-0 items-center gap-2.5">
                        <span className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl border border-[#B9A7E8]/30 bg-[#2A1B4E]/75 text-[#B9A7E8]">
                          <Icon className="h-5 w-5" aria-hidden="true" />
                        </span>
                        <div className="min-w-0">
                          <div className="truncate font-semibold text-sm text-[#F5F3FA]">
                            {file.originalName}
                          </div>
                          <div className="text-[11px] text-[#F5F3FA]/65">
                            .{file.extension} &middot; {file.sizeFormatted} &middot; {file.ownerUsername} (
                            {file.accountType})
                          </div>
                        </div>
                      </div>
                      <span
                        className={`shrink-0 rounded-full border px-2 py-0.5 text-[10px] font-semibold ${
                          RISK_PILL[file.riskLevel] || RISK_PILL.Low
                        }`}
                      >
                        {file.riskLevel}
                      </span>
                    </div>

                    <div className="mt-2.5 flex flex-wrap items-center gap-1.5 text-[10px]">
                      <span className="rounded-full border border-[#B9A7E8]/35 bg-[#6B4FBB]/24 px-2 py-0.5 font-semibold text-[#F5F3FA]">
                        {file.status}
                      </span>
                      <span className="rounded-full border border-[#F5F3FA]/15 px-2 py-0.5 text-[#B9A7E8]">
                        {file.scanStatus}
                      </span>
                      <span className="text-[#F5F3FA]/55">
                        {file.createdAt ? new Date(file.createdAt).toLocaleString() : '-'}
                      </span>
                    </div>

                    <div className="mt-3 grid grid-cols-3 gap-2">
                      <button
                        type="button"
                        onClick={() => void handleOpenView(file)}
                        className="glass-pill flex min-h-[44px] items-center justify-center gap-1 text-xs font-semibold text-[#F5F3FA]"
                      >
                        <Eye className="h-3.5 w-3.5 text-[#B9A7E8]" />
                        <span>VIEW</span>
                      </button>
                      <button
                        type="button"
                        onClick={() => void handleDownload(file)}
                        disabled={downloadingId === file.id}
                        className="glass-pill flex min-h-[44px] items-center justify-center gap-1 text-xs font-semibold text-[#F5F3FA]"
                      >
                        <Download className="h-3.5 w-3.5 text-[#B9A7E8]" />
                        <span>SAVE</span>
                      </button>
                      <button
                        type="button"
                        onClick={() => setDeleteTarget(file)}
                        className="flex min-h-[44px] items-center justify-center gap-1 rounded-full border border-[#C4738E]/40 bg-[#C4738E]/15 text-xs font-semibold text-[#F4C8D6]"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                        <span>DEL</span>
                      </button>
                    </div>
                  </div>
                );
              })}
            </div>

            {/* Pagination */}
            <div className="mt-4 flex flex-wrap items-center justify-between gap-2 border-t border-[#F5F3FA]/10 pt-4 text-xs text-[#F5F3FA]/70">
              <span>
                Showing {files.length} of {totalCount} verified file(s)
              </span>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  disabled={page <= 1}
                  onClick={() => setPage((p) => Math.max(1, p - 1))}
                  className="glass-pill inline-flex min-h-[44px] items-center gap-1 px-3 disabled:opacity-45"
                >
                  <ChevronLeft className="h-4 w-4" />
                  <span>Prev</span>
                </button>
                <span className="font-mono text-[#B9A7E8]">
                  Page {page} / {totalPages}
                </span>
                <button
                  type="button"
                  disabled={page >= totalPages}
                  onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
                  className="glass-pill inline-flex min-h-[44px] items-center gap-1 px-3 disabled:opacity-45"
                >
                  <span>Next</span>
                  <ChevronRight className="h-4 w-4" />
                </button>
              </div>
            </div>
          </>
        )}
      </section>

      {/* Safe Preview & Details Modal (no inline SVG or script execution) */}
      {previewTarget && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-[#07050D]/80 p-3 sm:p-6"
          onClick={() => setPreviewTarget(null)}
        >
          <div
            role="dialog"
            aria-modal="true"
            aria-label="Safe Vault File Preview"
            onClick={(e) => e.stopPropagation()}
            className="glass max-h-[90dvh] w-full max-w-3xl overflow-y-auto rounded-[22px] p-5 sm:p-6"
          >
            <div className="flex items-start justify-between gap-3">
              <div className="min-w-0">
                <h2 className="truncate font-heading text-lg font-bold text-[#F5F3FA]">
                  {previewTarget.originalName}
                </h2>
                <p className="text-xs text-[#B9A7E8]">
                  {previewTarget.mimeType} &middot; {previewTarget.sizeFormatted} &middot; SHA-256:{' '}
                  <span className="font-mono">{String(previewTarget.sha256 || '').slice(0, 16)}...</span>
                </p>
              </div>
              <button
                type="button"
                aria-label="Close preview"
                onClick={() => setPreviewTarget(null)}
                className="glass-pill flex h-11 w-11 shrink-0 items-center justify-center text-[#F5F3FA]"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <div className="mt-4 rounded-xl border border-[#F5F3FA]/14 bg-[#07050D]/75 p-4">
              {previewLoading ? (
                <div className="flex h-48 items-center justify-center text-xs text-[#B9A7E8]">
                  <Loader2 className="mr-2 h-4 w-4 animate-spin" /> Loading safe preview...
                </div>
              ) : previewTarget.previewType === 'image' ? (
                <img
                  src={vaultApi.getPreviewUrl(previewTarget.id)}
                  alt={previewTarget.originalName}
                  className="mx-auto max-h-[420px] rounded-lg object-contain"
                />
              ) : previewTarget.previewType === 'pdf' ? (
                <iframe
                  title={previewTarget.originalName}
                  src={vaultApi.getPreviewUrl(previewTarget.id)}
                  sandbox="allow-same-origin"
                  className="h-[420px] w-full rounded-lg border border-[#F5F3FA]/10 bg-[#07050D]"
                />
              ) : previewTarget.previewType === 'text' ? (
                <pre className="max-h-[360px] overflow-auto whitespace-pre-wrap font-mono text-xs text-[#F5F3FA]/90">
                  {previewText || '(Empty text preview)'}
                </pre>
              ) : (
                <div className="py-8 text-center text-xs text-[#F5F3FA]/70">
                  Inline execution preview is blocked for <strong>.{previewTarget.extension}</strong> files
                  (SVGs, archives, media, and executables never render inline). Use Download below.
                </div>
              )}
            </div>

            {previewDetail?.file?.policySummary && (
              <div className="mt-4">
                <div className="mb-2 text-[11px] font-semibold tracking-[0.08em] text-[#B9A7E8] uppercase">
                  Verified ABAC Policy Summary
                </div>
                <div className="flex flex-wrap gap-1.5">
                  {Object.entries(previewDetail.file.policySummary).map(([k, v]) => (
                    <span
                      key={k}
                      className="glass-tile rounded-full px-2.5 py-1 text-[10px] font-medium text-[#F5F3FA]/90"
                    >
                      {k.replace('policy_', 'P').replace(/_/g, ' ')}: {v?.status || 'PASS'}
                    </span>
                  ))}
                </div>
              </div>
            )}

            <div className="mt-5 flex flex-wrap justify-end gap-2.5">
              <button
                type="button"
                onClick={() => void handleDownload(previewTarget)}
                className="glass-pill inline-flex min-h-[44px] items-center gap-2 rounded-xl border-[#B9A7E8]/55 bg-[#6B4FBB]/45 px-4 text-xs font-semibold text-[#F5F3FA] uppercase hover:bg-[#6B4FBB]/65"
              >
                <Download className="h-4 w-4" />
                <span>Download (60s URL)</span>
              </button>
              <button
                type="button"
                onClick={() => setPreviewTarget(null)}
                className="glass-pill inline-flex min-h-[44px] items-center px-4 text-xs font-semibold text-[#F5F3FA]"
              >
                Close
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Delete Confirmation Modal */}
      {deleteTarget && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-[#07050D]/80 p-4"
          onClick={() => !deletingId && setDeleteTarget(null)}
        >
          <div
            role="dialog"
            aria-modal="true"
            aria-label="Confirm Vault Deletion"
            onClick={(e) => e.stopPropagation()}
            className="glass w-full max-w-md rounded-[22px] p-5 sm:p-6"
          >
            <h2 className="font-heading text-base font-bold text-[#F5F3FA]">Delete Vault File?</h2>
            <p className="mt-2 text-xs leading-relaxed text-[#F5F3FA]/75">
              This permanently removes <strong>{deleteTarget.originalName}</strong> from encrypted vault
              storage and records the deletion in the audit trail.
            </p>
            <div className="mt-5 flex flex-wrap justify-end gap-2.5">
              <button
                type="button"
                disabled={Boolean(deletingId)}
                onClick={() => setDeleteTarget(null)}
                className="glass-pill inline-flex min-h-[44px] items-center px-4 text-xs font-semibold text-[#F5F3FA]"
              >
                Cancel
              </button>
              <button
                type="button"
                disabled={Boolean(deletingId)}
                onClick={() => void handleConfirmDelete()}
                className="inline-flex min-h-[44px] items-center gap-2 rounded-xl border border-[#C4738E]/55 bg-[#C4738E]/25 px-4 text-xs font-semibold text-[#F8DAE3] hover:bg-[#C4738E]/35 disabled:opacity-60"
              >
                {deletingId ? <Loader2 className="h-4 w-4 animate-spin" /> : <Trash2 className="h-4 w-4" />}
                <span>Delete Permanently</span>
              </button>
            </div>
          </div>
        </div>
      )}
    </DashboardShell>
  );
}
