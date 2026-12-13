import { useCallback, useEffect, useRef, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  Activity,
  ArrowLeft,
  CheckCircle2,
  Cloud,
  Cpu,
  Database,
  FileWarning,
  FolderLock,
  HardDrive,
  Loader2,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  UploadCloud,
  X,
  XCircle,
} from 'lucide-react';
import DashboardShell from '../components/dashboard/DashboardShell';
import TopBar from '../components/dashboard/TopBar';
import { VAULT_MAX_FILE_BYTES, VAULT_MAX_FILES_PER_IMPORT, VAULT_PIPELINE_STAGES } from '../config/rules';
import { useToast } from '../context/ToastContext';
import { useDashboardChrome } from '../hooks/useDashboardChrome';
import { vaultApi } from '../services/vaultApi';
import { ingestRiskPayload, refreshRiskSummary } from '../utils/riskStore';

const DECISION_STYLE = {
  ALLOW: 'border-[#B9A7E8]/55 bg-[#6B4FBB]/35 text-[#F5F3FA]',
  DENY: 'border-[#C4738E]/60 bg-[#C4738E]/25 text-[#F8DAE3]',
  QUARANTINE: 'border-[#C4738E]/70 bg-[#C4738E]/30 text-[#F8DAE3]',
  PENDING: 'border-[#C9B3E6]/45 bg-[#9B82DC]/20 text-[#E5DCF9]',
};

const WORKFLOW_STAGE_META = {
  IDLE: null,
  SCANNING: {
    label: 'SCANNING',
    detail: 'Running 6-policy ABAC & ClamAV INSTREAM verification in staging...',
    pillClass: 'border-[#C9B3E6]/50 bg-[#9B82DC]/20 text-[#E5DCF9]',
  },
  SECURITY_APPROVED: {
    label: 'SECURITY APPROVED',
    detail: 'All 6 security policies returned ALLOW. Preparing automatic vault save...',
    pillClass: 'border-[#B9A7E8]/55 bg-[#6B4FBB]/30 text-[#F5F3FA]',
  },
  SAVING_TO_VAULT: {
    label: 'SAVING TO VAULT',
    detail: 'Encrypting and saving verified file(s) to private Supabase Vault Storage...',
    pillClass: 'border-[#B9A7E8]/65 bg-[#6B4FBB]/45 text-[#F5F3FA]',
  },
  UPLOAD_SUCCESSFUL: {
    label: 'UPLOAD SUCCESSFUL',
    detail: 'Verified file(s) saved in Supabase File Vault with updated quota metrics.',
    pillClass: 'border-[#B9A7E8]/70 bg-[#6B4FBB]/50 text-[#F5F3FA]',
  },
  COMMIT_ERROR: {
    label: 'COMMIT FAILED',
    detail: 'Security checks passed, but saving to Vault failed. Retry safely below.',
    pillClass: 'border-[#C4738E]/65 bg-[#C4738E]/25 text-[#F8DAE3]',
  },
  BLOCKED: {
    label: 'BLOCKED / HELD',
    detail: 'One or more policies failed or held files; blocked files never enter File Vault.',
    pillClass: 'border-[#C4738E]/60 bg-[#C4738E]/25 text-[#F8DAE3]',
  },
};

function isScanStrictlyAllowed(scan) {
  if (!scan || scan.overallDecision !== 'ALLOW' || scan.committed) return false;
  const pols = scan.policies;
  return Array.isArray(pols) && pols.length === 6 && pols.every((p) => p.decision === 'ALLOW' && p.status === 'PASS');
}

/**
 * ABAC POLICY ENGINE View (/auth/dashboard/abac)
 * - Stages device/SSD files into private temporary staging (never saves directly to File Vault)
 * - Displays live per-file 6-policy verification pipeline, ClamAV scan status, and contextual risk
 * - Commits strictly ALLOW files into File Vault via POST /api/files/import/:jobId/commit
 */
export default function AbacPolicyEnginePage() {
  const navigate = useNavigate();
  const { showToast } = useToast();
  const chrome = useDashboardChrome();

  const fileInputRef = useRef(null);
  const dragCounterRef = useRef(0);
  // Prevent duplicate auto-commit API calls when polling observes completed ALLOW repeatedly
  const autoCommitKeySetRef = useRef(new Set());
  const commitInFlightRef = useRef(false);
  const stageDelayTimerRef = useRef(0);
  const overviewAbortRef = useRef(null);
  const overviewSeqRef = useRef(0);
  const overviewBusyRef = useRef(false);

  const [policies, setPolicies] = useState([]);
  const [recentScans, setRecentScans] = useState([]);
  const [scannerHealth, setScannerHealth] = useState(null);
  const [storageProvider, setStorageProvider] = useState('supabase');
  const [riskSummary, setRiskSummary] = useState(null);
  const [vaultStats, setVaultStats] = useState(null);
  const [vaultFiles, setVaultFiles] = useState([]);
  const [loadingInit, setLoadingInit] = useState(true);
  const [refreshingOverview, setRefreshingOverview] = useState(false);

  const [isDragging, setIsDragging] = useState(false);
  const [uploading, setUploading] = useState(false);
  const [uploadPct, setUploadPct] = useState(0);
  const [activeJob, setActiveJob] = useState(null);
  const [committing, setCommitting] = useState(false);
  const [workflowStage, setWorkflowStage] = useState('IDLE');
  const [commitError, setCommitError] = useState('');
  const [commitExpired, setCommitExpired] = useState(false);

  const [policyModal, setPolicyModal] = useState(null);
  const [deleteScanTarget, setDeleteScanTarget] = useState(null);
  const [deletingScanId, setDeletingScanId] = useState('');
  const [deletingAllScans, setDeletingAllScans] = useState(false);
  const [evalAction, setEvalAction] = useState('import');
  const [evalResult, setEvalResult] = useState(null);
  const [evaluating, setEvaluating] = useState(false);

  // Single unified HTTP call (?include=overview) eliminates 3 extra round trips & auth checks
  const loadOverview = useCallback(
    async ({ refresh = false, signal } = {}) => {
      if (refresh && overviewBusyRef.current) return;
      const seq = ++overviewSeqRef.current;

      overviewAbortRef.current?.abort();
      const ownController = signal ? null : new AbortController();
      const activeSignal = signal || ownController.signal;
      overviewAbortRef.current = ownController;

      if (refresh) {
        overviewBusyRef.current = true;
        setRefreshingOverview(true);
      }
      try {
        const abacRes = await vaultApi.listAbacPolicies({
          includeOverview: true,
          refresh,
          signal: activeSignal,
        });
        if (seq !== overviewSeqRef.current || activeSignal.aborted) return;
        setPolicies(abacRes.policies || []);
        setRecentScans(abacRes.recentScans || []);
        setScannerHealth(abacRes.scannerHealth || null);
        setStorageProvider(abacRes.storageProvider || 'supabase');
        setRiskSummary(abacRes.risk || null);
        if (abacRes.risk) {
          ingestRiskPayload({ risk: abacRes.risk }, { notifyDelta: true });
        }
        setVaultStats(abacRes.vaultStats || null);
        setVaultFiles(abacRes.vaultFiles || []);
      } catch (err) {
        if (seq === overviewSeqRef.current && err?.code !== 'ABORTED') {
          showToast(err?.message || 'Could not load ABAC Policy Engine.', 'error');
        }
      } finally {
        if (seq === overviewSeqRef.current) {
          setLoadingInit(false);
          setRefreshingOverview(false);
          overviewBusyRef.current = false;
        }
      }
    },
    [showToast]
  );

  useEffect(() => {
    return () => {
      overviewAbortRef.current?.abort();
      if (stageDelayTimerRef.current) {
        clearTimeout(stageDelayTimerRef.current);
      }
    };
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    Promise.resolve().then(() => {
      if (!controller.signal.aborted) {
        void loadOverview({ signal: controller.signal });
      }
    });
    return () => controller.abort();
  }, [loadOverview]);

  // Prevent browser navigating to accidentally dropped files outside the staging dropzone
  useEffect(() => {
    const prevent = (e) => e.preventDefault();
    window.addEventListener('dragover', prevent);
    window.addEventListener('drop', prevent);
    return () => {
      window.removeEventListener('dragover', prevent);
      window.removeEventListener('drop', prevent);
    };
  }, []);

  const executeVaultCommit = useCallback(
    async ({ jobId, scans, isRetry = false }) => {
      if (!jobId || commitInFlightRef.current) return;
      const allowIds = (scans || []).filter(isScanStrictlyAllowed).map((s) => s.id);
      if (!allowIds.length) {
        if (isRetry) {
          showToast('No ALLOW files ready to import to File Vault.', 'error');
        }
        return;
      }

      const dedupeKey = `${jobId}:${allowIds.join(',')}`;
      if (!isRetry && autoCommitKeySetRef.current.has(dedupeKey)) {
        return;
      }

      autoCommitKeySetRef.current.add(dedupeKey);
      commitInFlightRef.current = true;
      setCommitError('');
      setCommitExpired(false);
      setWorkflowStage('SECURITY_APPROVED');

      try {
        // Allow user to observe SECURITY APPROVED briefly before transitioning to SAVING TO VAULT
        await new Promise((resolve) => {
          stageDelayTimerRef.current = window.setTimeout(resolve, isRetry ? 30 : 180);
        });
        setWorkflowStage('SAVING_TO_VAULT');
        setCommitting(true);

        const res = await vaultApi.commitImport(jobId, allowIds);
        const refreshed = await vaultApi.getImportStatus(jobId);
        setActiveJob(refreshed);
        await loadOverview();
        if (typeof window !== 'undefined') {
          window.dispatchEvent(new CustomEvent('mfbas:vault-updated'));
        }
        setWorkflowStage('UPLOAD_SUCCESSFUL');
        showToast(res.message || 'Approved file(s) automatically saved to File Vault.', 'success');
      } catch (err) {
        const msg = err?.message || 'Failed to save verified files to Vault.';
        setCommitError(msg);
        setCommitExpired(err?.code === 'STAGING_EXPIRED');
        setWorkflowStage('COMMIT_ERROR');
        showToast(msg, 'error');
      } finally {
        commitInFlightRef.current = false;
        setCommitting(false);
      }
    },
    [loadOverview, showToast]
  );

  const handleStatusSnapshot = useCallback(
    (statusRes) => {
      setActiveJob(statusRes);
      if (statusRes.jobStatus === 'pending' || statusRes.jobStatus === 'processing') {
        setWorkflowStage('SCANNING');
        return;
      }
      if (statusRes.jobStatus === 'failed') {
        setWorkflowStage('BLOCKED');
        void loadOverview();
        return;
      }
      if (statusRes.jobStatus === 'completed') {
        const scans = statusRes.scans || [];
        const allowPendingCommit = scans.filter(isScanStrictlyAllowed);
        const alreadyCommitted = scans.some((s) => s.committed);
        if (allowPendingCommit.length > 0) {
          void executeVaultCommit({ jobId: statusRes.jobId, scans, isRetry: false });
        } else if (alreadyCommitted) {
          setWorkflowStage('UPLOAD_SUCCESSFUL');
          void loadOverview();
          void refreshRiskSummary({ force: true });
        } else {
          setWorkflowStage('BLOCKED');
          void loadOverview();
          void refreshRiskSummary({ force: true });
        }
      }
    },
    [executeVaultCommit, loadOverview]
  );

  // Poll live background job progress cleanly while jobStatus is pending/processing
  useEffect(() => {
    const jobId = activeJob?.jobId;
    const status = activeJob?.jobStatus;
    if (!jobId || (status !== 'pending' && status !== 'processing')) return undefined;

    let cancelled = false;
    const controller = new AbortController();
    const timer = setInterval(async () => {
      try {
        const res = await vaultApi.getImportStatus(jobId, { signal: controller.signal });
        if (!cancelled) {
          handleStatusSnapshot(res);
        }
      } catch {
        // Ignore transient poll errors cleanly
      }
    }, 650);

    return () => {
      cancelled = true;
      controller.abort();
      clearInterval(timer);
    };
  }, [activeJob?.jobId, activeJob?.jobStatus, handleStatusSnapshot]);

  const handleStageFiles = async (rawFiles) => {
    const picked = Array.from(rawFiles || []);
    if (!picked.length) return;
    if (picked.length > VAULT_MAX_FILES_PER_IMPORT) {
      showToast(`Select up to ${VAULT_MAX_FILES_PER_IMPORT} files per batch.`, 'error');
      return;
    }
    const oversized = picked.find((f) => f.size > VAULT_MAX_FILE_BYTES);
    if (oversized) {
      showToast(`${oversized.name} exceeds 50 MB limit.`, 'error');
      return;
    }

    setUploading(true);
    setUploadPct(0);
    setCommitError('');
    setCommitExpired(false);
    setWorkflowStage('SCANNING');
    try {
      const res = await vaultApi.importFiles(picked, setUploadPct);
      showToast(res.message || 'Staged for 6-policy scan.', 'info');
      const statusRes = await vaultApi.getImportStatus(res.jobId);
      handleStatusSnapshot(statusRes);
    } catch (err) {
      setWorkflowStage('IDLE');
      showToast(err?.message || 'Staging upload failed.', 'error');
    } finally {
      setUploading(false);
    }
  };

  const handleDrop = (e) => {
    e.preventDefault();
    e.stopPropagation();
    dragCounterRef.current = 0;
    setIsDragging(false);
    if (e.dataTransfer?.files?.length) {
      void handleStageFiles(e.dataTransfer.files);
    }
  };

  const handleCommitAllowed = async () => {
    if (!activeJob?.jobId) return;
    await executeVaultCommit({ jobId: activeJob.jobId, scans: activeJob.scans || [], isRetry: true });
  };

  const handleInspectPolicy = async (policyKey) => {
    try {
      const res = await vaultApi.getAbacPolicyDetail(policyKey);
      setPolicyModal(res);
    } catch (err) {
      showToast(err?.message || 'Could not load policy details.', 'error');
    }
  };

  const handleRunAbacEvaluate = async () => {
    setEvaluating(true);
    try {
      const res = await vaultApi.evaluateAbac({ action: evalAction });
      setEvalResult(res.evaluation);
      void refreshRiskSummary({ force: true });
    } catch (err) {
      showToast(err?.message || 'ABAC evaluation failed.', 'error');
    } finally {
      setEvaluating(false);
    }
  };

  const handleDeleteAllScans = async () => {
    if (deletingAllScans || deletingScanId || recentScans.length === 0) return;
    setDeletingAllScans(true);
    try {
      const res = await vaultApi.deleteAllScanRecords();
      setRecentScans([]);
      setDeleteScanTarget(null);
      showToast(
        res?.message || 'All pipeline evaluation records deleted permanently.',
        'success'
      );
      await loadOverview({ refresh: true });
    } catch (err) {
      showToast(err?.message || 'Could not delete all evaluation records.', 'error');
    } finally {
      setDeletingAllScans(false);
    }
  };

  const commitReadyCount = (activeJob?.scans || []).filter((s) => s.canCommit).length;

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
      {/* Header & Live ClamAV / Risk Strip */}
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
              <ShieldCheck className="h-6 w-6 text-[#B9A7E8]" aria-hidden="true" />
              <h1 className="font-heading text-xl font-bold tracking-[0.06em] text-[#F5F3FA] sm:text-2xl">
                ABAC POLICY ENGINE
              </h1>
            </div>
            <p className="text-xs font-medium tracking-[0.1em] text-[#B9A7E8]/85 uppercase">
              6-POLICY STAGING VERIFICATION &middot; CLAMAV INSTREAM &middot; REAL CONTEXTUAL RISK
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
            <button
              type="button"
              onClick={() => navigate('/auth/dashboard/vault')}
              className="glass-pill inline-flex min-h-[44px] items-center gap-2 px-4 text-xs font-semibold text-[#F5F3FA]"
            >
              <FolderLock className="h-4 w-4 text-[#B9A7E8]" />
              <span>OPEN FILE VAULT</span>
            </button>
            <button
              type="button"
              disabled={refreshingOverview}
              onClick={() => void loadOverview({ refresh: true })}
              className="glass-pill inline-flex min-h-[44px] items-center gap-1.5 px-3.5 text-xs font-semibold text-[#B9A7E8] disabled:opacity-60"
            >
              <RefreshCw
                className={`h-3.5 w-3.5 ${refreshingOverview ? 'animate-spin' : ''}`}
                aria-hidden="true"
              />
              <span>Refresh</span>
            </button>
          </div>
        </div>

        <div className="mt-4 grid gap-3 md:grid-cols-2">
          <div className="glass-tile flex items-center justify-between gap-3 rounded-xl p-3.5">
            <div className="flex items-center gap-2.5">
              <Activity className="h-4 w-4 text-[#B9A7E8]" aria-hidden="true" />
              <div>
                <div className="text-[10px] font-semibold tracking-[0.08em] text-[#F5F3FA]/60 uppercase">
                  Session Contextual Risk (Policy 06)
                </div>
                <div className="text-xs font-semibold text-[#F5F3FA]">
                  {riskSummary?.telemetryAvailable
                    ? `Score ${riskSummary.score}/100 (${riskSummary.level}) -> ${riskSummary.decision}`
                    : 'Telemetry Pending Review'}
                </div>
              </div>
            </div>
            <span
              className={`rounded-full border px-2.5 py-0.5 text-[10px] font-semibold ${
                DECISION_STYLE[riskSummary?.decision || 'PENDING']
              }`}
            >
              {riskSummary?.level || 'Unknown'}
            </span>
          </div>

          <div className="glass-tile flex items-center justify-between gap-3 rounded-xl p-3.5">
            <div className="flex items-center gap-2.5">
              <ShieldAlert className="h-4 w-4 text-[#B9A7E8]" aria-hidden="true" />
              <div>
                <div className="text-[10px] font-semibold tracking-[0.08em] text-[#F5F3FA]/60 uppercase">
                  ClamAV Daemon Status (Policy 02)
                </div>
                <div className="text-xs font-semibold text-[#F5F3FA]">
                  {scannerHealth?.reachable
                    ? `${scannerHealth.version || 'ClamAV'} (${scannerHealth.dbDate || 'Ready'})`
                    : `Offline — Fail-Safe (${scannerHealth?.downAction || 'QUARANTINE'})`}
                </div>
              </div>
            </div>
            <span
              className={`rounded-full border px-2.5 py-0.5 text-[10px] font-semibold ${
                scannerHealth?.reachable
                  ? 'border-[#B9A7E8]/45 bg-[#6B4FBB]/30 text-[#F5F3FA]'
                  : 'border-[#C4738E]/50 bg-[#C4738E]/20 text-[#F4C8D6]'
              }`}
            >
              {scannerHealth?.status || 'UNKNOWN'}
            </span>
          </div>
        </div>
      </section>

      {/* Import Sources Section (A: Device/SSD Live Staging, B: Google Drive Phase B, C: Storage Provider Interface) */}
      <section data-dash-section className="glass rounded-[22px] p-4 sm:p-6">
        <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="font-heading text-base font-bold text-[#F5F3FA]">
              IMPORT SOURCES TO SECURE STAGING
            </h2>
            <p className="text-xs text-[#F5F3FA]/70">
              Files are uploaded to a secure staging area for scanning. Nothing is saved to File Vault until all 6 policies return ALLOW.
            </p>
          </div>
        </div>

        <div className="grid gap-4 lg:grid-cols-3">
          {/* A) Device / SSD Upload & Drag-Drop */}
          <div
            onDragEnter={(e) => {
              e.preventDefault();
              e.stopPropagation();
              dragCounterRef.current += 1;
              setIsDragging(true);
            }}
            onDragOver={(e) => {
              e.preventDefault();
              e.stopPropagation();
            }}
            onDragLeave={(e) => {
              e.preventDefault();
              e.stopPropagation();
              dragCounterRef.current = Math.max(0, dragCounterRef.current - 1);
              if (dragCounterRef.current === 0) setIsDragging(false);
            }}
            onDrop={handleDrop}
            className={`glass-tile flex flex-col justify-between rounded-2xl border p-4 transition-colors ${
              isDragging
                ? 'border-[#B9A7E8] bg-[#6B4FBB]/25'
                : 'border-[#B9A7E8]/30 bg-[#2A1B4E]/35'
            }`}
          >
            <div>
              <div className="flex items-center justify-between">
                <span className="inline-flex items-center gap-1.5 font-heading text-xs font-bold tracking-[0.08em] text-[#F5F3FA] uppercase">
                  <HardDrive className="h-4 w-4 text-[#B9A7E8]" />
                  <span>A) Device / SSD</span>
                </span>
                <span className="rounded-full border border-[#B9A7E8]/40 bg-[#6B4FBB]/30 px-2 py-0.5 text-[10px] font-semibold text-[#F5F3FA]">
                  ACTIVE
                </span>
              </div>
              <p className="mt-2 text-xs text-[#F5F3FA]/70">
                Select or drag &amp; drop up to {VAULT_MAX_FILES_PER_IMPORT} files (max 50 MB each). Streamed directly to isolated disk staging.
              </p>
            </div>

            <div className="mt-4">
              <input
                ref={fileInputRef}
                type="file"
                multiple
                className="mfbas-file-hidden"
                onChange={(e) => {
                  const files = e.target.files;
                  if (files?.length) void handleStageFiles(files);
                  e.target.value = '';
                }}
              />
              <button
                type="button"
                disabled={uploading}
                onClick={() => fileInputRef.current?.click()}
                className="glass-pill flex min-h-[44px] w-full items-center justify-center gap-2 rounded-xl border-[#B9A7E8]/55 bg-[#6B4FBB]/45 px-4 text-xs font-semibold text-[#F5F3FA] uppercase hover:bg-[#6B4FBB]/65 disabled:opacity-60"
              >
                {uploading ? (
                  <>
                    <Loader2 className="h-4 w-4 animate-spin" />
                    <span>Staging {uploadPct}%...</span>
                  </>
                ) : (
                  <>
                    <UploadCloud className="h-4 w-4" />
                    <span>{isDragging ? 'Drop Files Into Staging' : 'Choose Files From Device'}</span>
                  </>
                )}
              </button>
            </div>
          </div>

          {/* B) Google Drive (Phase B OAuth Integration - No Fake Mocks) */}
          <div className="glass-tile flex flex-col justify-between rounded-2xl border border-[#F5F3FA]/14 p-4">
            <div>
              <div className="flex items-center justify-between">
                <span className="inline-flex items-center gap-1.5 font-heading text-xs font-bold tracking-[0.08em] text-[#F5F3FA] uppercase">
                  <Cloud className="h-4 w-4 text-[#B9A7E8]" />
                  <span>B) Google Drive</span>
                </span>
                <span className="rounded-full border border-[#F5F3FA]/20 px-2 py-0.5 text-[10px] font-semibold text-[#B9A7E8]">
                  PHASE B OAUTH
                </span>
              </div>
              <p className="mt-2 text-xs text-[#F5F3FA]/65">
                Backend-only OAuth 2.0 (<span className="font-mono">drive.readonly</span>) with AES-256-GCM token vault and Workspace export feeds into this exact 6-policy staging pipeline.
              </p>
            </div>
            <div className="mt-4 rounded-xl border border-[#F5F3FA]/10 bg-[#07050D]/55 px-3 py-2.5 text-[11px] text-[#F5F3FA]/60">
              Requires <span className="font-mono text-[#B9A7E8]">GOOGLE_DRIVE_CLIENT_ID</span> &amp;{' '}
              <span className="font-mono text-[#B9A7E8]">SECRET</span> in backend .env (wired in Phase B).
            </div>
          </div>

          {/* C) Storage Provider / ImportSource Contract */}
          <div className="glass-tile flex flex-col justify-between rounded-2xl border border-[#F5F3FA]/14 p-4">
            <div>
              <div className="flex items-center justify-between">
                <span className="inline-flex items-center gap-1.5 font-heading text-xs font-bold tracking-[0.08em] text-[#F5F3FA] uppercase">
                  <Database className="h-4 w-4 text-[#B9A7E8]" />
                  <span>C) Storage Provider Interface</span>
                </span>
                <span className="rounded-full border border-[#B9A7E8]/35 bg-[#6B4FBB]/24 px-2 py-0.5 text-[10px] font-semibold text-[#F5F3FA] uppercase">
                  {storageProvider}
                </span>
              </div>
              <p className="mt-2 text-xs text-[#F5F3FA]/65">
                Pluggable <span className="font-mono">ImportSource</span> &rarr; <span className="font-mono">StorageProvider</span> abstraction ensures private buckets (<span className="font-mono">vault</span> &amp; <span className="font-mono">quarantine</span>) remain isolated regardless of backing store.
              </p>
            </div>
            <div className="mt-4 rounded-xl border border-[#F5F3FA]/10 bg-[#07050D]/55 px-3 py-2.5 text-[11px] text-[#B9A7E8]">
              Active Target: Private Storage ({storageProvider})
            </div>
          </div>
        </div>
      </section>

      {/* Live Staging Scan Pipeline Output */}
      {activeJob && (
        <section data-dash-section className="glass rounded-[22px] p-4 sm:p-6">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <div className="flex flex-wrap items-center gap-2.5">
                <h2 className="font-heading text-base font-bold text-[#F5F3FA]">
                  LIVE VERIFICATION PIPELINE ({activeJob.completedFiles}/{activeJob.totalFiles})
                </h2>
                {WORKFLOW_STAGE_META[workflowStage] && (
                  <span
                    className={`rounded-full border px-3 py-0.5 text-[11px] font-bold tracking-[0.08em] ${
                      WORKFLOW_STAGE_META[workflowStage].pillClass
                    }`}
                  >
                    {WORKFLOW_STAGE_META[workflowStage].label}
                  </span>
                )}
              </div>
              <p className="mt-0.5 text-xs text-[#F5F3FA]/65">
                {WORKFLOW_STAGE_META[workflowStage]?.detail || (
                  <>
                    Job <span className="font-mono">{activeJob.jobId}</span> &middot; Status:{' '}
                    <strong className="uppercase text-[#B9A7E8]">{activeJob.jobStatus}</strong>
                  </>
                )}
              </p>
            </div>

            {workflowStage === 'COMMIT_ERROR' && commitReadyCount > 0 && !commitExpired ? (
              <button
                type="button"
                disabled={committing}
                onClick={() => void handleCommitAllowed()}
                className="glass-pill inline-flex min-h-[44px] items-center gap-2 rounded-xl border-[#C4738E]/60 bg-[#C4738E]/25 px-4 text-xs font-semibold text-[#F8DAE3] uppercase hover:bg-[#C4738E]/35 disabled:opacity-50"
              >
                {committing ? <Loader2 className="h-4 w-4 animate-spin" /> : <RefreshCw className="h-4 w-4" />}
                <span>Retry Save to Vault ({commitReadyCount})</span>
              </button>
            ) : workflowStage === 'UPLOAD_SUCCESSFUL' ? (
              <button
                type="button"
                onClick={() => navigate('/auth/dashboard/vault')}
                className="glass-pill inline-flex min-h-[44px] items-center gap-2 rounded-xl border-[#B9A7E8]/55 bg-[#6B4FBB]/45 px-4 text-xs font-semibold text-[#F5F3FA] uppercase hover:bg-[#6B4FBB]/65"
              >
                <FolderLock className="h-4 w-4" />
                <span>View Saved Files in Vault</span>
              </button>
            ) : (
              <button
                type="button"
                disabled={committing || commitReadyCount === 0}
                onClick={() => void handleCommitAllowed()}
                className="glass-pill inline-flex min-h-[44px] items-center gap-2 rounded-xl border-[#B9A7E8]/55 bg-[#6B4FBB]/45 px-4 text-xs font-semibold text-[#F5F3FA] uppercase hover:bg-[#6B4FBB]/65 disabled:cursor-not-allowed disabled:opacity-45"
              >
                {committing ? <Loader2 className="h-4 w-4 animate-spin" /> : <FolderLock className="h-4 w-4" />}
                <span>
                  {workflowStage === 'SAVING_TO_VAULT'
                    ? 'Saving to Vault...'
                    : `Auto-Save Ready (${commitReadyCount} ALLOW)`}
                </span>
              </button>
            )}
          </div>

          {commitError && (
            <div className="mt-3 rounded-xl border border-[#C4738E]/50 bg-[#C4738E]/15 px-3.5 py-2.5 text-xs text-[#F8DAE3]">
              <strong>Vault Save Failed:</strong> {commitError}
            </div>
          )}

          <div className="mt-4 grid gap-4">
            {(activeJob.scans || []).map((scan) => (
              <div key={scan.id} className="glass-tile rounded-2xl border border-[#F5F3FA]/14 p-4">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <div className="font-semibold text-sm text-[#F5F3FA]">
                      {scan.filename}{' '}
                      <span className="text-xs font-normal text-[#F5F3FA]/60">({scan.sizeFormatted})</span>
                    </div>
                    <div className="text-[11px] text-[#F5F3FA]/60">
                      MIME: {scan.mimeType || 'detecting'} &middot; Risk: {scan.riskLevel} ({scan.riskScore}/100)
                      {scan.clamavThreat ? ` &middot; Threat: ${scan.clamavThreat}` : ''}
                    </div>
                  </div>
                  <div className="flex items-center gap-2">
                    {scan.committed && (
                      <span className="rounded-full border border-[#B9A7E8]/45 bg-[#6B4FBB]/30 px-2.5 py-1 text-[10px] font-semibold text-[#F5F3FA]">
                        SAVED IN VAULT
                      </span>
                    )}
                    <span
                      className={`rounded-full border px-3 py-1 text-xs font-bold tracking-[0.06em] ${
                        DECISION_STYLE[scan.overallDecision] || DECISION_STYLE.PENDING
                      }`}
                    >
                      {scan.overallDecision}
                    </span>
                  </div>
                </div>

                {/* Ordered Pipeline Stages */}
                <div className="mt-3 flex flex-wrap gap-1.5">
                  {VAULT_PIPELINE_STAGES.map((stDef) => {
                    const stRow = (scan.stages || []).find((x) => x.key === stDef.key);
                    const stStatus = stRow?.status || 'PENDING';
                    const tone =
                      stStatus === 'DONE' || stStatus === 'PASS'
                        ? 'border-[#B9A7E8]/35 text-[#DCD3FA]'
                        : stStatus === 'FAIL'
                          ? 'border-[#C4738E]/55 text-[#F4C8D6]'
                          : 'border-[#F5F3FA]/12 text-[#F5F3FA]/45';
                    return (
                      <span
                        key={stDef.key}
                        className={`rounded-md border px-2 py-0.5 text-[10px] font-medium ${tone}`}
                      >
                        {stDef.label}: {stStatus}
                      </span>
                    );
                  })}
                </div>

                {/* Per-Policy Results */}
                {scan.policies?.length > 0 && (
                  <div className="mt-3 grid gap-2 sm:grid-cols-2 lg:grid-cols-3">
                    {scan.policies.map((p) => (
                      <div
                        key={p.policy_key}
                        className="rounded-xl border border-[#F5F3FA]/10 bg-[#07050D]/55 p-2.5 text-xs"
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-semibold text-[#F5F3FA]">
                            0{p.policy_number}. {p.title}
                          </span>
                          {p.status === 'PASS' ? (
                            <CheckCircle2 className="h-3.5 w-3.5 shrink-0 text-[#B9A7E8]" />
                          ) : p.status === 'PENDING' ? (
                            <FileWarning className="h-3.5 w-3.5 shrink-0 text-[#E5DCF9]" />
                          ) : (
                            <XCircle className="h-3.5 w-3.5 shrink-0 text-[#C4738E]" />
                          )}
                        </div>
                        <div className="mt-1 text-[11px] text-[#F5F3FA]/70">{p.reason}</div>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            ))}
          </div>
        </section>
      )}

      {/* Live Supabase File Vault Snapshot (Auto-Refreshes on Commit) */}
      <section data-dash-section className="glass rounded-[22px] p-4 sm:p-6">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="font-heading text-base font-bold text-[#F5F3FA]">
              SUPABASE FILE VAULT SNAPSHOT
            </h2>
            <p className="text-xs text-[#F5F3FA]/65">
              {vaultStats
                ? `${vaultStats.totalFiles} stored file(s) · Used: ${vaultStats.storageUsedFormatted} · Remaining: ${vaultStats.quotaRemainingFormatted}`
                : 'Loading storage quota statistics...'}
            </p>
          </div>
          <button
            type="button"
            onClick={() => navigate('/auth/dashboard/vault')}
            className="glass-pill inline-flex min-h-[44px] items-center gap-2 px-4 text-xs font-semibold text-[#F5F3FA] hover:border-[#B9A7E8]/55"
          >
            <FolderLock className="h-4 w-4 text-[#B9A7E8]" />
            <span>Open Full Vault</span>
          </button>
        </div>

        {vaultFiles.length === 0 ? (
          <div className="glass-tile mt-3 rounded-xl px-4 py-3 text-xs text-[#F5F3FA]/60">
            No approved files in your Supabase File Vault yet. Upload a valid file above to auto-verify and store it.
          </div>
        ) : (
          <div className="mt-3 grid gap-2 sm:grid-cols-2 lg:grid-cols-3">
            {vaultFiles.map((vf) => (
              <div
                key={vf.id}
                className="glass-tile flex items-center justify-between gap-2 rounded-xl border border-[#B9A7E8]/20 px-3 py-2.5 text-xs"
              >
                <div className="min-w-0">
                  <div className="truncate font-semibold text-[#F5F3FA]">{vf.originalName}</div>
                  <div className="text-[10px] text-[#F5F3FA]/60">
                    .{vf.extension} &middot; {vf.sizeFormatted} &middot; {vf.scanStatus}
                  </div>
                </div>
                <span className="shrink-0 rounded-full border border-[#B9A7E8]/40 bg-[#6B4FBB]/28 px-2 py-0.5 text-[10px] font-semibold text-[#F5F3FA]">
                  {vf.status}
                </span>
              </div>
            ))}
          </div>
        )}
      </section>

      {/* 6 Config-Driven Policies Grid */}
      <section data-dash-section className="glass rounded-[22px] p-4 sm:p-6">
        <div className="mb-4 flex items-center justify-between">
          <div>
            <h2 className="font-heading text-base font-bold text-[#F5F3FA]">
              SIX ENFORCED SECURITY POLICIES
            </h2>
            <p className="text-xs text-[#F5F3FA]/65">
              Tap any policy card to inspect live evaluation history and enforcement rules.
            </p>
          </div>
          <Cpu className="h-5 w-5 text-[#B9A7E8]" aria-hidden="true" />
        </div>

        {loadingInit ? (
          <div className="grid gap-3 md:grid-cols-2 lg:grid-cols-3">
            {[1, 2, 3, 4, 5, 6].map((i) => (
              <div key={i} className="glass-tile h-28 animate-pulse rounded-2xl bg-[#2A1B4E]/30" />
            ))}
          </div>
        ) : (
          <div className="grid gap-3 md:grid-cols-2 lg:grid-cols-3">
            {policies.map((pol) => (
              <button
                key={pol.policyKey}
                type="button"
                onClick={() => void handleInspectPolicy(pol.policyKey)}
                className="glass-tile mfbas-hover-lift flex flex-col justify-between rounded-2xl border border-[#F5F3FA]/14 p-4 text-left hover:border-[#B9A7E8]/45"
              >
                <div>
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono text-[11px] font-bold text-[#B9A7E8]">
                      POLICY 0{pol.policyNumber}
                    </span>
                    <span className="rounded-full border border-[#F5F3FA]/15 px-2 py-0.5 text-[10px] font-semibold text-[#F5F3FA]/80">
                      FAIL &rarr; {pol.actionOnFail}
                    </span>
                  </div>
                  <div className="mt-1.5 font-heading text-sm font-bold text-[#F5F3FA]">
                    {pol.title}
                  </div>
                  <p className="mt-1 text-xs leading-relaxed text-[#F5F3FA]/65">
                    {pol.description}
                  </p>
                </div>

                <div className="mt-3 flex items-center gap-3 border-t border-[#F5F3FA]/10 pt-2.5 text-[11px]">
                  <span className="text-[#B9A7E8]">Pass: {pol.stats?.pass ?? 0}</span>
                  <span className="text-[#C4738E]">Block/Quarantine: {pol.stats?.fail ?? 0}</span>
                  {(pol.stats?.pending ?? 0) > 0 && (
                    <span className="text-[#E5DCF9]">Pending: {pol.stats.pending}</span>
                  )}
                </div>
              </button>
            ))}
          </div>
        )}
      </section>

      {/* Policy 05 Real ABAC Session Rule Check + Recent Scan Log */}
      <section data-dash-section className="grid gap-4 lg:grid-cols-2">
        <div className="glass rounded-[22px] p-4 sm:p-6">
          <h2 className="font-heading text-sm font-bold text-[#F5F3FA] uppercase">
            Session ABAC Evaluator (Policy 05)
          </h2>
          <p className="mt-1 text-xs text-[#F5F3FA]/65">
            Evaluates your authenticated Flask session attributes (<span className="font-mono">{chrome.user?.role}</span> /{' '}
            <span className="font-mono">{chrome.user?.accountType}</span>) directly on the backend.
          </p>
          <div className="mt-3 flex flex-wrap items-center gap-2">
            <select
              value={evalAction}
              onChange={(e) => setEvalAction(e.target.value)}
              aria-label="Select vault action to evaluate"
              className="min-h-[44px] rounded-xl border border-[#F5F3FA]/15 bg-[#07050D]/70 px-3 text-xs text-[#F5F3FA]"
            >
              <option value="import">import (upload &amp; commit)</option>
              <option value="list">list (vault directory)</option>
              <option value="view">view (safe preview)</option>
              <option value="download">download (60s signed URL)</option>
              <option value="delete">delete (remove file)</option>
            </select>
            <button
              type="button"
              disabled={evaluating}
              onClick={() => void handleRunAbacEvaluate()}
              className="glass-pill inline-flex min-h-[44px] items-center gap-2 rounded-xl border-[#B9A7E8]/55 bg-[#6B4FBB]/45 px-4 text-xs font-semibold text-[#F5F3FA] uppercase hover:bg-[#6B4FBB]/65"
            >
              {evaluating ? <Loader2 className="h-4 w-4 animate-spin" /> : <ShieldCheck className="h-4 w-4" />}
              <span>Evaluate Action</span>
            </button>
          </div>
          {evalResult && (
            <div className="glass-tile mt-3 rounded-xl p-3 text-xs">
              <div className="flex items-center justify-between">
                <strong className="text-[#F5F3FA]">{evalResult.matched_rule}</strong>
                <span
                  className={`rounded-full border px-2 py-0.5 text-[10px] font-semibold ${
                    DECISION_STYLE[evalResult.decision] || DECISION_STYLE.DENY
                  }`}
                >
                  {evalResult.decision}
                </span>
              </div>
              <p className="mt-1 text-[#F5F3FA]/75">{evalResult.reason}</p>
            </div>
          )}
        </div>

        <div className="glass rounded-[22px] p-4 sm:p-6">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 className="font-heading text-sm font-bold text-[#F5F3FA] uppercase">
              Recent Pipeline Evaluations
            </h2>
            <button
              type="button"
              data-cursor="Click"
              aria-label="Delete ALL pipeline evaluation records permanently"
              title="Delete ALL evaluation records (preserves File Vault files and policies)"
              disabled={deletingAllScans || Boolean(deletingScanId) || recentScans.length === 0}
              onClick={() => void handleDeleteAllScans()}
              className="glass-pill inline-flex min-h-[38px] items-center gap-1.5 border-[#C4738E]/50 bg-[#4A2034]/60 px-3 py-1.5 text-xs font-semibold text-[#F5F3FA] hover:border-[#E8B8C8]/70 disabled:cursor-not-allowed disabled:opacity-40"
            >
              {deletingAllScans ? (
                <Loader2 className="h-3.5 w-3.5 animate-spin text-[#E8B8C8]" aria-hidden="true" />
              ) : (
                <Trash2 className="h-3.5 w-3.5 text-[#E8B8C8]" aria-hidden="true" />
              )}
              <span>{deletingAllScans ? 'Deleting...' : 'Delete ALL'}</span>
            </button>
          </div>
          {recentScans.length === 0 ? (
            <p className="mt-3 text-xs text-[#F5F3FA]/60">
              No recent scans yet. Stage files above to view live 6-policy diagnostics.
            </p>
          ) : (
            <div className="mt-3 max-h-56 space-y-2 overflow-y-auto pr-1">
              {recentScans.map((scan) => (
                <div
                  key={scan.id}
                  className="glass-tile flex items-center justify-between gap-2 rounded-xl px-3 py-2 text-xs"
                >
                  <div className="min-w-0">
                    <div className="truncate font-semibold text-[#F5F3FA]">{scan.filename}</div>
                    <div className="text-[10px] text-[#F5F3FA]/60">
                      {scan.sizeFormatted} &middot; ClamAV: {scan.clamavStatus || 'N/A'} &middot; Risk{' '}
                      {scan.riskScore}
                    </div>
                  </div>
                  <div className="flex shrink-0 items-center gap-1.5">
                    <span
                      className={`rounded-full border px-2 py-0.5 text-[10px] font-semibold ${
                        DECISION_STYLE[scan.overallDecision] || DECISION_STYLE.PENDING
                      }`}
                    >
                      {scan.overallDecision}
                    </span>
                    <button
                      type="button"
                      aria-label={`Delete evaluation record for ${scan.filename}`}
                      title="Delete evaluation record"
                      disabled={deletingAllScans || deletingScanId === scan.id}
                      onClick={() => setDeleteScanTarget(scan)}
                      className="flex min-h-[36px] min-w-[36px] items-center justify-center rounded-lg border border-[#C4738E]/35 bg-[#C4738E]/12 text-[#F4C8D6] transition-colors hover:bg-[#C4738E]/25 disabled:opacity-50"
                    >
                      {deletingScanId === scan.id ? (
                        <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
                      ) : (
                        <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                      )}
                    </button>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      </section>

      {/* Policy Detail Drawer Modal */}
      {policyModal && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-[#07050D]/80 p-4"
          onClick={() => setPolicyModal(null)}
        >
          <div
            role="dialog"
            aria-modal="true"
            aria-label="Policy Detail"
            onClick={(e) => e.stopPropagation()}
            className="glass max-h-[85dvh] w-full max-w-xl overflow-y-auto rounded-[22px] p-5 sm:p-6"
          >
            <div className="flex items-start justify-between gap-3">
              <div>
                <div className="font-mono text-xs text-[#B9A7E8]">
                  POLICY 0{policyModal.policy?.policy_number}
                </div>
                <h3 className="font-heading text-lg font-bold text-[#F5F3FA]">
                  {policyModal.policy?.title}
                </h3>
                <p className="mt-1 text-xs text-[#F5F3FA]/70">{policyModal.policy?.description}</p>
              </div>
              <button
                type="button"
                aria-label="Close policy modal"
                onClick={() => setPolicyModal(null)}
                className="glass-pill flex h-11 w-11 items-center justify-center text-[#F5F3FA]"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <div className="mt-4 space-y-2">
              <div className="text-[11px] font-semibold text-[#B9A7E8] uppercase">
                Recent Account Evaluations
              </div>
              {!(policyModal.recentEvaluations || []).length ? (
                <p className="text-xs text-[#F5F3FA]/60">No recorded evaluations for this policy yet.</p>
              ) : (
                policyModal.recentEvaluations.map((ev) => (
                  <div
                    key={`${ev.scanId}-${ev.createdAt}`}
                    className="glass-tile rounded-xl p-3 text-xs"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="truncate font-semibold text-[#F5F3FA]">{ev.filename}</span>
                      <span
                        className={`rounded-full border px-2 py-0.5 text-[10px] font-semibold ${
                          DECISION_STYLE[ev.decision] || DECISION_STYLE.PENDING
                        }`}
                      >
                        {ev.decision}
                      </span>
                    </div>
                    <div className="mt-1 text-[11px] text-[#F5F3FA]/70">{ev.reason}</div>
                  </div>
                ))
              )}
            </div>
          </div>
        </div>
      )}

      {/* Delete Pipeline Evaluation Record Modal (Preserves Vault Files & Storage Objects) */}
      {deleteScanTarget && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-[#07050D]/80 p-4"
          onClick={() => !deletingScanId && setDeleteScanTarget(null)}
        >
          <div
            role="dialog"
            aria-modal="true"
            aria-label="Delete Pipeline Evaluation Record"
            onClick={(e) => e.stopPropagation()}
            className="glass w-full max-w-md rounded-[22px] p-5 sm:p-6"
          >
            <h2 className="font-heading text-base font-bold text-[#F5F3FA]">
              Delete Evaluation Record?
            </h2>
            <p className="mt-2 text-xs leading-relaxed text-[#F5F3FA]/75">
              This permanently removes the pipeline evaluation log for{' '}
              <strong>{deleteScanTarget.filename}</strong>. Your stored File Vault file, encrypted
              Supabase Storage object, and security policies remain completely intact.
            </p>
            <div className="mt-5 flex flex-wrap justify-end gap-2.5">
              <button
                type="button"
                disabled={Boolean(deletingScanId)}
                onClick={() => setDeleteScanTarget(null)}
                className="glass-pill inline-flex min-h-[44px] items-center px-4 text-xs font-semibold text-[#F5F3FA]"
              >
                Cancel
              </button>
              <button
                type="button"
                disabled={Boolean(deletingScanId)}
                onClick={async () => {
                  const target = deleteScanTarget;
                  if (!target || deletingScanId) return;
                  setDeletingScanId(target.id);
                  try {
                    const res = await vaultApi.deleteScanRecord(target.id);
                    setRecentScans((prev) => prev.filter((item) => item.id !== target.id));
                    setDeleteScanTarget(null);
                    showToast(res?.message || 'Evaluation record deleted.', 'success');
                    await loadOverview({ refresh: true });
                  } catch (err) {
                    showToast(err?.message || 'Could not delete evaluation record.', 'error');
                  } finally {
                    setDeletingScanId('');
                  }
                }}
                className="inline-flex min-h-[44px] items-center gap-2 rounded-xl border border-[#C4738E]/55 bg-[#C4738E]/25 px-4 text-xs font-semibold text-[#F8DAE3] hover:bg-[#C4738E]/35 disabled:opacity-60"
              >
                {deletingScanId ? (
                  <Loader2 className="h-4 w-4 animate-spin" />
                ) : (
                  <Trash2 className="h-4 w-4" />
                )}
                <span>Delete Evaluation Only</span>
              </button>
            </div>
          </div>
        </div>
      )}
    </DashboardShell>
  );
}
