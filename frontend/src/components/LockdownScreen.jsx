import { useEffect, useRef, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { AlertOctagon, Volume2 } from 'lucide-react';
import { LOCKDOWN_EXTENDED_SECONDS, LOCKDOWN_SECONDS, RISK_LOCKDOWN_SECONDS } from '../config/rules';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import { useSiren } from '../hooks/useSiren';
import '../styles/lockdown.css';
import {
  acknowledgeLockdownEnded,
  getLockdownSnapshot,
  getRemainingMs,
  subscribeLockdown,
  syncLockdownFromServer,
} from '../utils/lockdownStore';

const RING_RADIUS = 72;
const RING_CIRCUMFERENCE = 2 * Math.PI * RING_RADIUS;

const DRIP_POSITIONS = [8, 22, 47, 68, 86];

function formatMmSs(totalSec) {
  const safe = Math.max(0, Math.floor(totalSec));
  if (safe >= 3600) {
    const h = Math.floor(safe / 3600);
    const m = Math.floor((safe % 3600) / 60);
    const s = safe % 60;
    return `${h}:${String(m).padStart(2, '0')}:${String(s).padStart(2, '0')}`;
  }
  const m = Math.floor(safe / 60);
  const s = safe % 60;
  return `${String(m).padStart(2, '0')}:${String(s).padStart(2, '0')}`;
}

/**
 * Full-Screen Dark Red Horror Security Lockdown Overlay
 * - Continuous Web Audio emergency siren (no pause/mute toggle button until timer expires)
 * - Blocks Back (<-), Forward (->), mouse side nav buttons, reload keys (F5/Ctrl+R/Cmd+R/W/L),
 *   context menu, and scroll; traps keyboard focus inside alertdialog
 * - Server-authoritative timer rendered via DOM refs in requestAnimationFrame (0 per-frame setState)
 * - Photosensitivity-safe: under 3 red-only pulses/sec, prefers-reduced-motion honors calm mode
 */
export default function LockdownScreen() {
  const navigate = useNavigate();
  const { clearLocalAuth } = useAuth();
  const { showToast } = useToast();

  const [snap, setSnap] = useState(() => getLockdownSnapshot());
  const [urgentUnder10, setUrgentUnder10] = useState(false);
  const [announcement, setAnnouncement] = useState('');

  const overlayRef = useRef(null);
  const timerTextRef = useRef(null);
  const ringCircleRef = useRef(null);
  const lastAnnouncedSecRef = useRef(-1);
  const syncingEndRef = useRef(false);

  useEffect(() => {
    return subscribeLockdown((next) => {
      setSnap(next);
    });
  }, []);

  // Ensure any stale frontend auth user state is cleared immediately when lockdown becomes active
  useEffect(() => {
    if (snap.active) {
      clearLocalAuth();
    }
  }, [clearLocalAuth, snap.active]);

  const { needsTap, unlockAndStart } = useSiren({
    active: snap.active,
  });

  // Redirect to fresh Login cleanly when cleared_by_user or timer reaches 00:00
  useEffect(() => {
    if (!snap.endedReason) return;
    const reason = snap.endedReason;
    acknowledgeLockdownEnded();
    syncingEndRef.current = false;

    const msg =
      reason === 'cleared_by_user'
        ? 'Security verified (IT’S ME). Lockdown cleared — you can sign in now.'
        : 'Lockdown ended. You can try again.';
    showToast(msg, reason === 'cleared_by_user' ? 'success' : 'info');
    navigate('/auth/login?reset=1', { replace: true });
    window.dispatchEvent(new CustomEvent('mfbas:lockdown-reset-forms'));
  }, [navigate, showToast, snap.endedReason]);

  // Reset server-sync guard when lock extends (+5m)
  useEffect(() => {
    if (snap.active && snap.extended) {
      syncingEndRef.current = false;
      lastAnnouncedSecRef.current = -1;
    }
  }, [snap.active, snap.extended, snap.lockedUntilMs]);

  // Countdown rAF loop writing directly to DOM refs (zero React setState calls per frame)
  useEffect(() => {
    if (!snap.active) return undefined;

    let active = true;
    const isCriticalRisk = snap.kind === 'risk_critical' || snap.gateway === 'risk_engine';
    const totalMs =
      (isCriticalRisk
        ? RISK_LOCKDOWN_SECONDS
        : snap.extended
          ? LOCKDOWN_EXTENDED_SECONDS
          : LOCKDOWN_SECONDS) * 1000;

    const tick = () => {
      if (!active) return;
      const remMs = getRemainingMs();
      const remSec = Math.ceil(remMs / 1000);

      if (timerTextRef.current) {
        timerTextRef.current.textContent = formatMmSs(remSec);
      }

      if (ringCircleRef.current) {
        const progress = Math.max(0, Math.min(1, remMs / totalMs));
        const offset = RING_CIRCUMFERENCE * (1 - progress);
        ringCircleRef.current.style.strokeDashoffset = `${offset.toFixed(2)}`;
      }

      if (remSec <= 10 && remSec > 0) {
        setUrgentUnder10((prev) => (prev ? prev : true));
      } else {
        setUrgentUnder10((prev) => (prev ? false : prev));
      }

      if (
        remSec !== lastAnnouncedSecRef.current &&
        (remSec === 10 || (remSec > 0 && remSec % 30 === 0))
      ) {
        lastAnnouncedSecRef.current = remSec;
        setAnnouncement(`Security lockdown: ${remSec} seconds remaining.`);
      }

      if (remMs <= 0 && !syncingEndRef.current) {
        syncingEndRef.current = true;
        void syncLockdownFromServer();
      }

      window.requestAnimationFrame(tick);
    };

    const rafId = window.requestAnimationFrame(tick);
    return () => {
      active = false;
      window.cancelAnimationFrame(rafId);
    };
  }, [snap.active, snap.extended, snap.gateway, snap.kind, snap.lockedUntilMs, snap.serverOffsetMs]);

  // Tight system & navigation lock: Back (<-), Forward (->), Reload, Shortcuts, Scroll, Focus
  useEffect(() => {
    if (!snap.active) return undefined;

    const lockedHref = window.location.href;
    const prevHtmlOverflow = document.documentElement.style.overflow;
    const prevBodyOverflow = document.body.style.overflow;
    const prevOverscroll = document.documentElement.style.overscrollBehavior;

    document.documentElement.style.overflow = 'hidden';
    document.body.style.overflow = 'hidden';
    document.documentElement.style.overscrollBehavior = 'none';
    overlayRef.current?.focus({ preventScroll: true });

    // Seed buffer history entries so Back (<-) and Forward (->) stay trapped on this exact URL
    window.history.replaceState({ mfbasLockAnchor: true }, '', lockedHref);
    window.history.pushState({ mfbasLockGuard: 1 }, '', lockedHref);
    window.history.pushState({ mfbasLockGuard: 2 }, '', lockedHref);

    const handleBeforeUnload = (e) => {
      e.preventDefault();
      e.returnValue = '';
    };

    const handlePopState = () => {
      window.history.pushState({ mfbasLockGuard: Date.now() }, '', lockedHref);
      window.history.forward();
      window.setTimeout(() => {
        window.history.pushState({ mfbasLockGuard: Date.now() }, '', lockedHref);
      }, 0);
    };

    const handleKeyDown = (e) => {
      const k = (e.key || '').toLowerCase();
      const ctrlOrCmd = e.ctrlKey || e.metaKey;
      const isNavShortcut =
        e.key === 'F5' ||
        e.key === 'F6' ||
        e.key === 'Escape' ||
        e.key === 'Backspace' ||
        e.key === 'BrowserBack' ||
        e.key === 'BrowserForward' ||
        (e.altKey && (e.key === 'ArrowLeft' || e.key === 'ArrowRight')) ||
        (ctrlOrCmd && (k === 'r' || k === 'w' || k === 'l' || k === '[' || k === ']')) ||
        (ctrlOrCmd && e.shiftKey && k === 'r');

      if (isNavShortcut || e.key === 'Tab') {
        e.preventDefault();
        e.stopPropagation();
        overlayRef.current?.focus({ preventScroll: true });
      }
    };

    const handleMouseButton = (e) => {
      if (e.button === 3 || e.button === 4) {
        e.preventDefault();
        e.stopPropagation();
      }
    };

    const handleContextMenu = (e) => {
      e.preventDefault();
      e.stopPropagation();
    };

    const handleDragStart = (e) => {
      e.preventDefault();
    };

    window.addEventListener('beforeunload', handleBeforeUnload);
    window.addEventListener('popstate', handlePopState);
    window.addEventListener('keydown', handleKeyDown, { capture: true });
    window.addEventListener('mousedown', handleMouseButton, { capture: true });
    window.addEventListener('mouseup', handleMouseButton, { capture: true });
    window.addEventListener('contextmenu', handleContextMenu, { capture: true });
    window.addEventListener('dragstart', handleDragStart, { capture: true });

    return () => {
      document.documentElement.style.overflow = prevHtmlOverflow;
      document.body.style.overflow = prevBodyOverflow;
      document.documentElement.style.overscrollBehavior = prevOverscroll;
      window.removeEventListener('beforeunload', handleBeforeUnload);
      window.removeEventListener('popstate', handlePopState);
      window.removeEventListener('keydown', handleKeyDown, { capture: true });
      window.removeEventListener('mousedown', handleMouseButton, { capture: true });
      window.removeEventListener('mouseup', handleMouseButton, { capture: true });
      window.removeEventListener('contextmenu', handleContextMenu, { capture: true });
      window.removeEventListener('dragstart', handleDragStart, { capture: true });
    };
  }, [snap.active]);

  if (!snap.active) return null;

  return (
    <div
      ref={overlayRef}
      tabIndex={-1}
      onPointerDown={unlockAndStart}
      role="alertdialog"
      aria-modal="true"
      aria-labelledby="lockdown-title"
      aria-describedby="lockdown-desc"
      className="lockdown-entry-shell fixed inset-0 z-[10050] flex flex-col items-center justify-center overflow-hidden bg-[#120203] px-4 py-6 text-[#F5F3FA] outline-none select-none"
    >
      {/* 1. Pulsing deep red heartbeat vignette */}
      <div aria-hidden="true" className="lockdown-vignette pointer-events-none absolute inset-0" />

      {/* 2. Sweeping conic-gradient siren light beams */}
      <div
        aria-hidden="true"
        className="lockdown-beam-left pointer-events-none fixed -top-1/2 -left-1/2 h-[140vmax] w-[140vmax] opacity-65"
      />
      <div
        aria-hidden="true"
        className="lockdown-beam-right pointer-events-none fixed -right-1/2 -bottom-1/2 h-[140vmax] w-[140vmax] opacity-65"
      />

      {/* 3. Subtle moving scanlines + irregular photosensitivity-safe flicker */}
      <div aria-hidden="true" className="lockdown-flicker lockdown-scanlines pointer-events-none absolute inset-0" />

      {/* 4. Initial crimson flash once on entry */}
      <div aria-hidden="true" className="lockdown-flash-once pointer-events-none absolute inset-0" />

      {/* 5. Corner SVG cracks + top-edge animated crimson drips */}
      <svg
        aria-hidden="true"
        viewBox="0 0 1200 800"
        preserveAspectRatio="none"
        className="pointer-events-none absolute inset-0 h-full w-full opacity-45"
      >
        <path
          d="M0 0 L130 92 L95 165 L210 230 M0 120 L78 148 L152 110"
          fill="none"
          stroke="#9E1B2B"
          strokeWidth="2.2"
        />
        <path
          d="M1200 0 L1065 88 L1110 170 L980 225 M1200 135 L1120 155"
          fill="none"
          stroke="#9E1B2B"
          strokeWidth="2"
        />
        <path
          d="M0 800 L145 705 L115 620 L235 565 M1200 800 L1045 695 L1085 615"
          fill="none"
          stroke="#801420"
          strokeWidth="2"
        />
      </svg>

      {DRIP_POSITIONS.map((leftPct, idx) => (
        <span
          key={leftPct}
          aria-hidden="true"
          className="lockdown-drip pointer-events-none absolute top-0 w-1.5 rounded-b-full bg-gradient-to-b from-[#A31626] to-[#4A0810]"
          style={{
            left: `${leftPct}%`,
            height: '88px',
            animationDelay: `${idx * 0.95}s`,
          }}
        />
      ))}

      {/* Top Glass Status Bar (surface #1 using backdrop-filter; NO pause/mute controls) */}
      <div className="relative z-20 mb-4 flex w-full max-w-xl items-center justify-between gap-3">
        <span className="inline-flex items-center gap-2 rounded-full border border-[#E8687A]/45 bg-[#2A050A]/80 px-3.5 py-1.5 text-[11px] font-semibold tracking-[0.14em] text-[#F5C2C9] uppercase">
          <span className="h-2 w-2 animate-pulse rounded-full bg-[#E84558]" aria-hidden="true" />
          <span>
            {snap.kind === 'risk_critical' || snap.gateway === 'risk_engine'
              ? 'Critical Risk Engine'
              : snap.gateway === 'otp_zen'
                ? 'OTP ZEN Trigger'
                : 'Keystroke Trigger'}
          </span>
        </span>

        <span className="inline-flex items-center gap-1.5 rounded-full border border-[#E8687A]/45 bg-[#2A050A]/85 px-3.5 py-1.5 text-[11px] font-semibold tracking-[0.12em] text-[#F5C2C9] uppercase">
          <Volume2 className="h-3.5 w-3.5 animate-pulse text-[#F0687B]" aria-hidden="true" />
          <span>{needsTap ? 'Alarm Armed · Tap Anywhere' : 'Siren Active'}</span>
        </span>
      </div>

      {/* Main Countdown Glass-Red Panel (surface #2 using backdrop-filter) */}
      <div className="lockdown-glass-red relative z-20 flex w-full max-w-xl flex-col items-center p-6 text-center sm:p-9">
        <AlertOctagon className="mb-3 h-10 w-10 text-[#F0687B]" aria-hidden="true" />

        {/* Glitch Title (duplicated clipped RGB-split layers) */}
        <div className="relative inline-block">
          <h1
            id="lockdown-title"
            className="font-heading text-2xl font-extrabold tracking-[0.16em] text-[#F5F3FA] uppercase sm:text-4xl"
          >
            SECURITY LOCKDOWN
          </h1>
          <span
            aria-hidden="true"
            className="lockdown-glitch-layer-a pointer-events-none absolute inset-0 font-heading text-2xl font-extrabold tracking-[0.16em] text-[#FF5E73] uppercase sm:text-4xl"
          >
            SECURITY LOCKDOWN
          </span>
          <span
            aria-hidden="true"
            className="lockdown-glitch-layer-b pointer-events-none absolute inset-0 font-heading text-2xl font-extrabold tracking-[0.16em] text-[#8FB8DE] uppercase sm:text-4xl"
          >
            SECURITY LOCKDOWN
          </span>
        </div>

        <p id="lockdown-desc" className="mt-2 text-sm font-medium text-[#F5C2C9] sm:text-base">
          {snap.kind === 'risk_critical' || snap.gateway === 'risk_engine'
            ? snap.reason || 'Critical risk score reached (80+) — 3-hour automatic lockdown'
            : 'Too many login attempts detected'}
        </p>

        {/* Huge Countdown mm:ss + Draining Thin Ring */}
        <div
          className={`relative my-6 flex h-44 w-44 items-center justify-center ${
            urgentUnder10 ? 'lockdown-urgent-digits' : ''
          }`}
        >
          <svg viewBox="0 0 164 164" className="h-full w-full -rotate-90" aria-hidden="true">
            <circle
              cx="82"
              cy="82"
              r={RING_RADIUS}
              fill="none"
              stroke="rgba(232, 104, 122, 0.16)"
              strokeWidth="5"
            />
            <circle
              ref={ringCircleRef}
              cx="82"
              cy="82"
              r={RING_RADIUS}
              fill="none"
              stroke={urgentUnder10 ? '#FF6A7D' : '#D94358'}
              strokeWidth="5.5"
              strokeLinecap="round"
              strokeDasharray={RING_CIRCUMFERENCE}
              strokeDashoffset="0"
            />
          </svg>
          <div className="absolute inset-0 flex flex-col items-center justify-center">
            <span
              ref={timerTextRef}
              className={`font-mono font-extrabold tracking-tight text-[#F5F3FA] ${
                snap.kind === 'risk_critical' || getRemainingMs() >= 3_600_000
                  ? 'text-3xl sm:text-4xl'
                  : 'text-4xl sm:text-5xl'
              }`}
            >
              {formatMmSs(getRemainingMs() / 1000)}
            </span>
            <span className="mt-1 text-[10px] font-semibold tracking-[0.18em] text-[#F0A3B0] uppercase">
              {snap.kind === 'risk_critical'
                ? '3-Hour Risk Lock'
                : snap.extended
                  ? 'Extended Lock'
                  : 'Time Remaining'}
            </span>
          </div>
        </div>

        {snap.kind === 'risk_critical' || snap.gateway === 'risk_engine' ? (
          <div className="w-full rounded-xl border border-[#E8687A]/45 bg-[#3A0A12]/80 px-4 py-3 text-sm text-[#F5F3FA]">
            <p className="font-semibold text-[#F5C2C9]">3-Hour Critical Risk Lockdown</p>
            <p className="mt-1 text-xs text-[#F2DCE2]/90">
              All sessions for this account were revoked. For security,{' '}
              <strong>IT&apos;S ME</strong> verification cannot clear a 3-hour risk engine lockdown
              early — access restores automatically at score 60 when the timer ends.
            </p>
          </div>
        ) : snap.extended ? (
          <div className="w-full rounded-xl border border-[#E8687A]/45 bg-[#3A0A12]/80 px-4 py-3 text-sm text-[#F5F3FA]">
            <p className="font-semibold text-[#F5C2C9]">Extended to 5 minutes</p>
            <p className="mt-1 text-xs text-[#F2DCE2]/90">
              System access is completely sealed until this countdown ends. Reset your password via
              Reset Password after the timer completes.
            </p>
          </div>
        ) : (
          <p className="max-w-md text-xs leading-relaxed text-[#F2DCE2]/90 sm:text-sm">
            We emailed you. Choose <strong>IT&apos;S ME</strong> or <strong>NO, NOT ME</strong>.
          </p>
        )}

        <p className="mt-4 text-[11px] tracking-[0.08em] text-[#F0A3B0]/85 uppercase">
          Navigation, reload &amp; actions locked until countdown expires
        </p>

        <span className="sr-only" aria-live="polite">
          {announcement}
        </span>
      </div>
    </div>
  );
}
