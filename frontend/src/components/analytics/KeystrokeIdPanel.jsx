import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Fingerprint, Layers } from 'lucide-react';
import { ENROLLMENT_PHRASE } from '../../config/rules';
import {
  ANALYTICS_COLORS,
  drawSmoothSeries,
  fitCanvasToContainer,
  observeCanvasSize,
} from '../../utils/chartUtils';

const MAX_SLOTS = ENROLLMENT_PHRASE.length; // 45

function formatShortTime(isoStr) {
  if (!isoStr) return '';
  try {
    return new Date(isoStr).toLocaleString([], {
      month: 'short',
      day: 'numeric',
      hour: '2-digit',
      minute: '2-digit',
    });
  } catch {
    return '';
  }
}

function getAt(arr, idx) {
  if (!Array.isArray(arr) || idx >= arr.length) return 0;
  const v = Number(arr[idx]);
  return Number.isFinite(v) ? v : 0;
}

/**
 * Panel 3: Keystroke ID (Encrypted Real History Fingerprint)
 * - Displays translucent enrollment ID band envelope behind each session's Hold/Press/Release curves
 * - Supports smooth curve morphing when switching sessions via shared rAF loop
 * - Optional overlay toggle for the last 5 login sessions
 */
export default function KeystrokeIdPanel({ data, loading, subscribeFrame, reducedMotion }) {
  const sessions = useMemo(() => data?.sessions || [], [data?.sessions]);
  const [selectedId, setSelectedId] = useState(null);
  const [overlayLast5, setOverlayLast5] = useState(false);

  const canvasRef = useRef(null);
  const sizeRef = useRef({ width: 0, height: 0, ctx: null });
  const hoverSlotRef = useRef(null);
  const needsDrawRef = useRef(true);

  const prevSeriesRef = useRef(null);
  const targetSeriesRef = useRef(null);
  const currentRenderedRef = useRef(null);
  const morphStartRef = useRef(0);

  const activeSession = useMemo(() => {
    if (!sessions.length) return null;
    if (selectedId) {
      const found = sessions.find((s) => s.id === selectedId);
      if (found) return found;
    }
    return sessions[0];
  }, [selectedId, sessions]);

  const recentLoginOverlays = useMemo(() => {
    if (!overlayLast5 || !sessions.length) return [];
    return sessions.filter((s) => s.kind === 'login').slice(0, 5);
  }, [overlayLast5, sessions]);

  // Capture smooth morph transition whenever activeSession changes
  useEffect(() => {
    if (!activeSession) {
      prevSeriesRef.current = null;
      targetSeriesRef.current = null;
      currentRenderedRef.current = null;
      return;
    }
    const nextTarget = {
      hold: activeSession.hold || [],
      press: activeSession.press || [],
      release: activeSession.release || [],
    };
    prevSeriesRef.current = currentRenderedRef.current || nextTarget;
    targetSeriesRef.current = nextTarget;
    morphStartRef.current = performance.now();
    needsDrawRef.current = true;
  }, [activeSession]);

  useEffect(() => {
    needsDrawRef.current = true;
  }, [overlayLast5, data]);

  const drawChart = useCallback(
    (now) => {
      const { width, height, ctx } = sizeRef.current;
      if (!ctx || !width || !height || !targetSeriesRef.current) return false;

      const rawProgress = reducedMotion ? 1 : Math.min(1, (now - morphStartRef.current) / 380);
      const t = 1 - Math.pow(1 - rawProgress, 3);

      const prev = prevSeriesRef.current || targetSeriesRef.current;
      const target = targetSeriesRef.current;
      const nSlots = Math.max(
        target.hold.length,
        target.press.length,
        target.release.length,
        1
      );

      const interp = (key) => {
        const out = [];
        for (let i = 0; i < nSlots; i += 1) {
          const p0 = getAt(prev[key], i);
          const p1 = getAt(target[key], i);
          out.push(p0 + (p1 - p0) * t);
        }
        return out;
      };

      const curHold = interp('hold');
      const curPress = interp('press');
      const curRelease = interp('release');
      currentRenderedRef.current = { hold: curHold, press: curPress, release: curRelease };

      const profile = data?.enrollmentProfile || {};
      const enrollMean = profile.holdMean || [];
      const enrollStd = profile.holdStd || [];

      let maxMs = 260;
      for (let i = 0; i < nSlots; i += 1) {
        maxMs = Math.max(maxMs, curHold[i], curPress[i], curRelease[i]);
        if (i < enrollMean.length) {
          maxMs = Math.max(maxMs, Number(enrollMean[i] || 0) + Math.max(15, Number(enrollStd[i] || 0)));
        }
      }
      for (let k = 0; k < recentLoginOverlays.length; k += 1) {
        const arr = recentLoginOverlays[k].hold || [];
        for (let i = 0; i < arr.length; i += 1) {
          maxMs = Math.max(maxMs, Number(arr[i] || 0));
        }
      }
      maxMs = Math.ceil(maxMs / 50) * 50;

      ctx.clearRect(0, 0, width, height);

      const padLeft = 34;
      const padRight = 12;
      const padTop = 14;
      const padBottom = 22;
      const plotW = Math.max(40, width - padLeft - padRight);
      const plotH = Math.max(40, height - padTop - padBottom);
      const spanSlots = Math.max(MAX_SLOTS - 1, nSlots - 1, 1);

      const xFor = (idx) => padLeft + (idx / spanSlots) * plotW;
      const yFor = (val) => padTop + plotH - (Math.min(maxMs, Math.max(0, val)) / maxMs) * plotH;

      // Grid lines
      ctx.save();
      ctx.strokeStyle = ANALYTICS_COLORS.grid;
      ctx.fillStyle = ANALYTICS_COLORS.axisText;
      ctx.font = '10px Inter, system-ui, sans-serif';
      ctx.lineWidth = 1;
      [0, Math.round(maxMs * 0.5), maxMs].forEach((val) => {
        const y = yFor(val);
        ctx.beginPath();
        ctx.moveTo(padLeft, y);
        ctx.lineTo(width - padRight, y);
        ctx.stroke();
        ctx.fillText(`${val}`, 4, y + 3);
      });
      ctx.fillText('Character Position (1..45)', padLeft, height - 6);
      ctx.restore();

      // Translucent "ID band" polygon behind session curves (Enrollment hold mean +/- std corridor)
      if (enrollMean.length > 1) {
        const count = enrollMean.length;
        ctx.save();
        ctx.beginPath();
        for (let i = 0; i < count; i += 1) {
          const upper = Number(enrollMean[i] || 0) + Math.max(14, Number(enrollStd[i] || 0));
          const x = xFor(i);
          const y = yFor(upper);
          if (i === 0) ctx.moveTo(x, y);
          else ctx.lineTo(x, y);
        }
        for (let i = count - 1; i >= 0; i -= 1) {
          const lower = Math.max(0, Number(enrollMean[i] || 0) - Math.max(14, Number(enrollStd[i] || 0)));
          ctx.lineTo(xFor(i), yFor(lower));
        }
        ctx.closePath();
        ctx.fillStyle = 'rgba(185, 167, 232, 0.14)';
        ctx.fill();

        // Subtle dashed enrollment fingerprint mean baseline
        ctx.setLineDash([4, 4]);
        drawSmoothSeries(
          ctx,
          enrollMean.map((v, i) => ({ x: xFor(i), y: yFor(Number(v || 0)) })),
          { strokeStyle: 'rgba(220, 211, 250, 0.45)', lineWidth: 1.2 }
        );
        ctx.restore();
      }

      // Optional faint overlay of last 5 login Hold curves
      for (let k = 0; k < recentLoginOverlays.length; k += 1) {
        const ov = recentLoginOverlays[k];
        if (ov.id === activeSession?.id) continue;
        const pts = (ov.hold || []).map((v, i) => ({ x: xFor(i), y: yFor(Number(v || 0)) }));
        drawSmoothSeries(ctx, pts, {
          strokeStyle: 'rgba(220, 211, 250, 0.24)',
          lineWidth: 1.25,
          alpha: 0.9,
        });
      }

      // Active session Hold, Press, Release curves
      drawSmoothSeries(
        ctx,
        curRelease.map((v, i) => ({ x: xFor(i), y: yFor(v) })),
        { strokeStyle: ANALYTICS_COLORS.release, lineWidth: 1.65, alpha: 0.92 }
      );
      drawSmoothSeries(
        ctx,
        curPress.map((v, i) => ({ x: xFor(i), y: yFor(v) })),
        { strokeStyle: ANALYTICS_COLORS.press, lineWidth: 1.65, alpha: 0.92 }
      );
      drawSmoothSeries(
        ctx,
        curHold.map((v, i) => ({ x: xFor(i), y: yFor(v) })),
        { strokeStyle: ANALYTICS_COLORS.hold, lineWidth: 2.15, alpha: 1 }
      );

      // Hover readout inside canvas (no React state updates during pointer moves)
      const hoverIdx = hoverSlotRef.current;
      if (hoverIdx !== null && hoverIdx < nSlots) {
        const hx = xFor(hoverIdx);
        ctx.save();
        ctx.strokeStyle = 'rgba(245, 243, 250, 0.32)';
        ctx.setLineDash([3, 3]);
        ctx.beginPath();
        ctx.moveTo(hx, padTop);
        ctx.lineTo(hx, padTop + plotH);
        ctx.stroke();
        ctx.setLineDash([]);

        const boxW = 138;
        const boxH = 66;
        const boxX = hx + boxW + 14 > width ? hx - boxW - 10 : hx + 10;
        const boxY = padTop + 4;

        ctx.fillStyle = 'rgba(18, 12, 34, 0.94)';
        ctx.strokeStyle = 'rgba(185, 167, 232, 0.45)';
        ctx.lineWidth = 1;
        ctx.beginPath();
        ctx.roundRect(boxX, boxY, boxW, boxH, 8);
        ctx.fill();
        ctx.stroke();

        ctx.font = '10px Inter, system-ui, sans-serif';
        ctx.fillStyle = '#F5F3FA';
        ctx.fillText(`Pos #${hoverIdx + 1} · ID ${Math.round(enrollMean[hoverIdx] || 0)}ms`, boxX + 8, boxY + 15);
        ctx.fillStyle = ANALYTICS_COLORS.hold;
        ctx.fillText(`Hold: ${curHold[hoverIdx].toFixed(1)} ms`, boxX + 8, boxY + 29);
        ctx.fillStyle = ANALYTICS_COLORS.press;
        ctx.fillText(`Press: ${curPress[hoverIdx].toFixed(1)} ms`, boxX + 8, boxY + 43);
        ctx.fillStyle = ANALYTICS_COLORS.release;
        ctx.fillText(`Release: ${curRelease[hoverIdx].toFixed(1)} ms`, boxX + 8, boxY + 57);
        ctx.restore();
      }

      return rawProgress < 1;
    },
    [activeSession?.id, data?.enrollmentProfile, recentLoginOverlays, reducedMotion]
  );

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas || !data?.has_data) return undefined;

    const resize = () => {
      sizeRef.current = fitCanvasToContainer(canvas);
      needsDrawRef.current = true;
    };
    resize();
    const stopObserve = observeCanvasSize(canvas, resize);

    const onTick = (now) => {
      if (!needsDrawRef.current) return;
      const stillMorphing = drawChart(now);
      needsDrawRef.current = Boolean(stillMorphing);
    };

    drawChart(performance.now());
    if (!subscribeFrame) {
      return stopObserve;
    }

    const unsubscribe = subscribeFrame(onTick);
    return () => {
      unsubscribe?.();
      stopObserve();
    };
  }, [data?.has_data, drawChart, subscribeFrame]);

  const handlePointerMove = (e) => {
    const canvas = canvasRef.current;
    if (!canvas || !targetSeriesRef.current) return;
    const rect = canvas.getBoundingClientRect();
    const padLeft = 34;
    const padRight = 12;
    const plotW = Math.max(40, rect.width - padLeft - padRight);
    const ratio = (e.clientX - rect.left - padLeft) / plotW;
    if (ratio < -0.02 || ratio > 1.02) {
      if (hoverSlotRef.current !== null) {
        hoverSlotRef.current = null;
        needsDrawRef.current = true;
      }
      return;
    }
    const count = Math.max(1, targetSeriesRef.current.hold.length - 1);
    const idx = Math.max(0, Math.min(count, Math.round(ratio * Math.max(MAX_SLOTS - 1, count))));
    if (hoverSlotRef.current !== idx) {
      hoverSlotRef.current = idx;
      needsDrawRef.current = true;
    }
  };

  return (
    <section
      data-glass="window"
      data-cursor="Inspect"
      data-hover-scale="1.02"
      data-max-tilt="3"
      className="glass-tile flex h-full min-h-[260px] flex-col justify-between p-4 sm:p-5"
    >
      <div className="mb-2.5 flex flex-wrap items-center justify-between gap-2">
        <div>
          <h3 className="font-heading text-sm font-semibold text-[#F5F3FA]">Keystroke ID</h3>
          <p className="text-[11px] text-[#B9A7E8]/75">
            Decrypted session fingerprint vs enrollment ID band
          </p>
        </div>

        {data?.has_data && (
          <button
            type="button"
            onClick={() => setOverlayLast5((v) => !v)}
            className={`glass-pill inline-flex items-center gap-1.5 px-2.5 py-1 text-[10px] font-semibold ${
              overlayLast5
                ? 'border-[#B9A7E8]/60 bg-[#6B4FBB]/40 text-[#F5F3FA]'
                : 'text-[#B9A7E8]/80 hover:text-[#F5F3FA]'
            }`}
          >
            <Layers className="h-3 w-3" aria-hidden="true" />
            <span>Overlay last 5</span>
          </button>
        )}
      </div>

      {loading ? (
        <div className="space-y-2.5">
          <div className="h-9 animate-pulse rounded-xl bg-white/[0.06]" />
          <div className="h-40 animate-pulse rounded-xl bg-white/[0.06]" />
        </div>
      ) : !data?.has_data ? (
        <div className="flex flex-1 flex-col items-center justify-center rounded-xl border border-white/10 bg-[#07050D]/45 px-4 py-8 text-center">
          <Fingerprint className="mb-2 h-6 w-6 text-[#B9A7E8]/70" aria-hidden="true" />
          <p className="text-xs text-[#DCD3FA]/85">
            {data?.emptyMessage ||
              'Complete desktop enrollment or login with Keystroke Analysis to build your fingerprint.'}
          </p>
        </div>
      ) : (
        <div className="flex flex-1 flex-col gap-2.5">
          {/* Horizontal Session Picker */}
          <div className="flex items-center gap-1.5 overflow-x-auto pb-1">
            {sessions.map((s) => {
              const selected = activeSession?.id === s.id;
              return (
                <button
                  key={s.id}
                  type="button"
                  onClick={() => setSelectedId(s.id)}
                  className={`flex shrink-0 items-center gap-1.5 rounded-xl border px-2.5 py-1.5 text-left transition-colors ${
                    selected
                      ? 'border-[#B9A7E8]/60 bg-[#6B4FBB]/35 text-[#F5F3FA]'
                      : 'border-white/10 bg-[#07050D]/55 text-[#B9A7E8]/80 hover:border-[#B9A7E8]/35'
                  }`}
                >
                  <div>
                    <div className="text-[11px] font-semibold leading-tight">{s.label}</div>
                    <div className="text-[9px] text-[#B9A7E8]/70">{formatShortTime(s.createdAt)}</div>
                  </div>
                  <span
                    className={`rounded-full px-1.5 py-0.5 text-[9px] font-bold tracking-wider uppercase ${
                      s.passed
                        ? 'bg-[#6B4FBB]/40 text-[#DCD3FA]'
                        : 'bg-[#D58BA8]/20 text-[#D58BA8]'
                    }`}
                  >
                    {s.passed ? 'PASS' : 'FAIL'}
                  </span>
                </button>
              );
            })}
          </div>

          {/* Decrypted Rhythm Curve + Translucent Enrollment ID Band */}
          <div className="relative h-36 w-full rounded-xl border border-white/10 bg-[#07050D]/60">
            <canvas
              ref={canvasRef}
              onPointerMove={handlePointerMove}
              onPointerLeave={() => {
                if (hoverSlotRef.current !== null) {
                  hoverSlotRef.current = null;
                  needsDrawRef.current = true;
                }
              }}
              className="h-full w-full"
            />
          </div>

          <div className="flex flex-wrap items-center justify-between gap-2 text-[10px] text-[#B9A7E8]/80">
            <span className="inline-flex items-center gap-2">
              <span className="inline-flex items-center gap-1">
                <span className="h-2 w-2 rounded-full bg-[#B9A7E8]" /> Hold
              </span>
              <span className="inline-flex items-center gap-1">
                <span className="h-2 w-2 rounded-full bg-[#D58BA8]" /> Press
              </span>
              <span className="inline-flex items-center gap-1">
                <span className="h-2 w-2 rounded-full bg-[#8FB8DE]" /> Release
              </span>
              <span className="inline-flex items-center gap-1">
                <span className="h-2 w-3 rounded bg-[#B9A7E8]/30" /> ID Band
              </span>
            </span>
            {activeSession && (
              <span className="font-mono text-[#DCD3FA]">
                {activeSession.wpm} WPM · Acc {activeSession.accuracy}% · Cons{' '}
                {activeSession.consistency}%
              </span>
            )}
          </div>
        </div>
      )}
    </section>
  );
}
