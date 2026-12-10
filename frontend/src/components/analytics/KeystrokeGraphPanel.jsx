import { useCallback, useEffect, useRef, useState } from 'react';
import { Monitor, RotateCcw } from 'lucide-react';
import { ENROLLMENT_PHRASE } from '../../config/rules';
import { useLiveKeystrokes } from '../../hooks/useLiveKeystrokes';
import {
  ANALYTICS_COLORS,
  drawSmoothSeries,
  fitCanvasToContainer,
  observeCanvasSize,
} from '../../utils/chartUtils';
import { useDeviceCapability } from '../../utils/device';

const MAX_SLOTS = ENROLLMENT_PHRASE.length; // 45
const METRICS = [
  { key: 'hold', label: 'Hold', color: ANALYTICS_COLORS.hold },
  { key: 'press', label: 'Press', color: ANALYTICS_COLORS.press },
  { key: 'release', label: 'Release', color: ANALYTICS_COLORS.release },
];
const QUALITY_BANDS = [
  { key: 'excellent', label: 'Excellent <50ms', color: ANALYTICS_COLORS.excellent },
  { key: 'good', label: 'Good <100ms', color: ANALYTICS_COLORS.good },
  { key: 'average', label: 'Avg <200ms', color: ANALYTICS_COLORS.average },
  { key: 'poor', label: 'Poor >=200ms', color: ANALYTICS_COLORS.poor },
];

/**
 * Panel 2: Keystroke Graph (Live Practice Sandbox)
 * - Nothing is sent or persisted; never touches login templates
 * - Draws Hold/Press/Release across 45 phrase slots via Canvas + shared rAF loop
 * - Updates stacked quality distribution bar using scaleX DOM transforms (zero per-key setState)
 * - Displays standard desktop-only notice on phones/tablets
 */
export default function KeystrokeGraphPanel({ subscribeFrame, reducedMotion }) {
  const { supportsKeystroke } = useDeviceCapability();
  const [selectedMetric, setSelectedMetric] = useState('hold');

  const canvasRef = useRef(null);
  const sizeRef = useRef({ width: 0, height: 0, ctx: null });
  const hoverSlotRef = useRef(null);
  const metricRef = useRef('hold');
  const dirtyUntilRef = useRef(0);
  const needsStaticDrawRef = useRef(true);

  const barFillRefs = useRef({});
  const barLabelRefs = useRef({});

  const markDirty = useCallback((durationMs = 450) => {
    dirtyUntilRef.current = Math.max(dirtyUntilRef.current, performance.now() + durationMs);
    needsStaticDrawRef.current = true;
  }, []);

  const { inputRef, slotsRef, handlers, reset, computeQualityBands } = useLiveKeystrokes({
    onFrameDirty: () => markDirty(460),
  });

  const syncQualityBarDom = useCallback(() => {
    const stats = computeQualityBands(metricRef.current);
    for (let i = 0; i < QUALITY_BANDS.length; i += 1) {
      const band = QUALITY_BANDS[i].key;
      const pct = stats.percentages[band] || 0;
      const count = stats.counts[band] || 0;
      const fillEl = barFillRefs.current[band];
      const textEl = barLabelRefs.current[band];
      if (fillEl) {
        fillEl.style.transform = `scaleX(${Math.max(0, Math.min(1, pct / 100))})`;
      }
      if (textEl) {
        textEl.textContent = `${pct.toFixed(0)}% (${count})`;
      }
    }
  }, [computeQualityBands]);

  useEffect(() => {
    metricRef.current = selectedMetric;
    syncQualityBarDom();
    markDirty(120);
  }, [markDirty, selectedMetric, syncQualityBarDom]);

  const drawGraph = useCallback(
    (now) => {
      const { width, height, ctx } = sizeRef.current;
      if (!ctx || !width || !height) return;

      syncQualityBarDom();

      ctx.clearRect(0, 0, width, height);

      const padLeft = 34;
      const padRight = 12;
      const padTop = 14;
      const padBottom = 22;
      const plotW = Math.max(40, width - padLeft - padRight);
      const plotH = Math.max(40, height - padTop - padBottom);

      const slots = slotsRef.current;
      let maxMs = 240;
      for (let i = 0; i < MAX_SLOTS; i += 1) {
        const s = slots[i];
        if (!s) continue;
        maxMs = Math.max(maxMs, s.hold, s.press, s.release);
      }
      maxMs = Math.ceil(maxMs / 50) * 50;

      const xFor = (idx) => padLeft + (idx / Math.max(1, MAX_SLOTS - 1)) * plotW;
      const yFor = (val) => padTop + plotH - (Math.min(maxMs, Math.max(0, val)) / maxMs) * plotH;

      // Grid & threshold guides (50, 100, 200 ms)
      ctx.save();
      ctx.strokeStyle = ANALYTICS_COLORS.grid;
      ctx.fillStyle = ANALYTICS_COLORS.axisText;
      ctx.font = '10px Inter, system-ui, sans-serif';
      ctx.lineWidth = 1;

      const guides = [0, 50, 100, 200, maxMs].filter(
        (v, idx, arr) => v <= maxMs && arr.indexOf(v) === idx
      );
      for (let i = 0; i < guides.length; i += 1) {
        const val = guides[i];
        const y = yFor(val);
        ctx.beginPath();
        ctx.moveTo(padLeft, y);
        ctx.lineTo(width - padRight, y);
        ctx.stroke();
        ctx.fillText(`${val}`, 4, y + 3);
      }
      ctx.fillText('Slot 1..45 (ms)', padLeft, height - 6);
      ctx.restore();

      const buildSeries = (key) =>
        slots.map((s, idx) => {
          if (!s) return null;
          const progress = reducedMotion
            ? 1
            : Math.min(1, Math.max(0, (now - s.addedAt) / 400));
          const eased = 1 - Math.pow(1 - progress, 3);
          const targetY = yFor(s[key]);
          const baseY = padTop + plotH;
          return {
            x: xFor(idx),
            y: baseY - (baseY - targetY) * eased,
            raw: s[key],
            glow: progress < 1 ? 1 - progress : 0,
          };
        });

      const holdPts = buildSeries('hold');
      const pressPts = buildSeries('press');
      const releasePts = buildSeries('release');

      drawSmoothSeries(ctx, releasePts, { strokeStyle: ANALYTICS_COLORS.release, lineWidth: 1.75, alpha: 0.9 });
      drawSmoothSeries(ctx, pressPts, { strokeStyle: ANALYTICS_COLORS.press, lineWidth: 1.75, alpha: 0.9 });
      drawSmoothSeries(ctx, holdPts, { strokeStyle: ANALYTICS_COLORS.hold, lineWidth: 2.1, alpha: 1 });

      // Highlight newly arrived points with a 400ms soft rise & glow halo
      const drawGlowDots = (pts, color) => {
        for (let i = 0; i < pts.length; i += 1) {
          const p = pts[i];
          if (!p) continue;
          if (p.glow > 0.02) {
            ctx.save();
            ctx.fillStyle = color;
            ctx.globalAlpha = p.glow * 0.42;
            ctx.beginPath();
            ctx.arc(p.x, p.y, 6.5 * p.glow + 2, 0, Math.PI * 2);
            ctx.fill();
            ctx.restore();
          }
          ctx.save();
          ctx.fillStyle = color;
          ctx.beginPath();
          ctx.arc(p.x, p.y, 2.2, 0, Math.PI * 2);
          ctx.fill();
          ctx.restore();
        }
      };

      drawGlowDots(releasePts, ANALYTICS_COLORS.release);
      drawGlowDots(pressPts, ANALYTICS_COLORS.press);
      drawGlowDots(holdPts, ANALYTICS_COLORS.hold);

      // Hover crosshair + tooltip directly in canvas (zero setState on pointer move)
      const hoverIdx = hoverSlotRef.current;
      if (hoverIdx !== null && slots[hoverIdx]) {
        const s = slots[hoverIdx];
        const hx = xFor(hoverIdx);
        ctx.save();
        ctx.strokeStyle = 'rgba(245, 243, 250, 0.35)';
        ctx.setLineDash([3, 3]);
        ctx.beginPath();
        ctx.moveTo(hx, padTop);
        ctx.lineTo(hx, padTop + plotH);
        ctx.stroke();
        ctx.setLineDash([]);

        const lines = [
          `#${hoverIdx + 1} "${s.char === ' ' ? 'Space' : s.char}"`,
          `Hold: ${s.hold.toFixed(1)} ms`,
          `Press: ${s.press.toFixed(1)} ms`,
          `Release: ${s.release.toFixed(1)} ms`,
        ];
        const boxW = 132;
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

        ctx.fillStyle = '#F5F3FA';
        ctx.font = '10px Inter, system-ui, sans-serif';
        for (let j = 0; j < lines.length; j += 1) {
          ctx.fillStyle =
            j === 1
              ? ANALYTICS_COLORS.hold
              : j === 2
              ? ANALYTICS_COLORS.press
              : j === 3
              ? ANALYTICS_COLORS.release
              : '#F5F3FA';
          ctx.fillText(lines[j], boxX + 8, boxY + 15 + j * 14);
        }
        ctx.restore();
      }
    },
    [reducedMotion, slotsRef, syncQualityBarDom]
  );

  useEffect(() => {
    if (!supportsKeystroke) return undefined;
    const canvas = canvasRef.current;
    if (!canvas) return undefined;

    const resize = () => {
      sizeRef.current = fitCanvasToContainer(canvas);
      needsStaticDrawRef.current = true;
    };
    resize();
    const stopObserve = observeCanvasSize(canvas, resize);

    const onTick = (now) => {
      if (now <= dirtyUntilRef.current || needsStaticDrawRef.current) {
        needsStaticDrawRef.current = false;
        drawGraph(now);
      }
    };

    drawGraph(performance.now());
    if (!subscribeFrame) {
      return stopObserve;
    }

    const unsubscribe = subscribeFrame(onTick);
    return () => {
      unsubscribe?.();
      stopObserve();
    };
  }, [drawGraph, subscribeFrame, supportsKeystroke]);

  const handleCanvasPointerMove = (e) => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const rect = canvas.getBoundingClientRect();
    const relX = e.clientX - rect.left;
    const padLeft = 34;
    const padRight = 12;
    const plotW = Math.max(40, rect.width - padLeft - padRight);
    const ratio = (relX - padLeft) / plotW;
    if (ratio < -0.02 || ratio > 1.02) {
      if (hoverSlotRef.current !== null) {
        hoverSlotRef.current = null;
        markDirty(20);
      }
      return;
    }
    const idx = Math.max(0, Math.min(MAX_SLOTS - 1, Math.round(ratio * (MAX_SLOTS - 1))));
    if (hoverSlotRef.current !== idx) {
      hoverSlotRef.current = idx;
      markDirty(20);
    }
  };

  const handleCanvasPointerLeave = () => {
    if (hoverSlotRef.current !== null) {
      hoverSlotRef.current = null;
      markDirty(20);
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
          <h3 className="font-heading text-sm font-semibold text-[#F5F3FA]">Keystroke Graph</h3>
          <p className="text-[11px] text-[#B9A7E8]/75">
            Live practice sandbox (nothing saved or sent)
          </p>
        </div>

        {supportsKeystroke && (
          <div className="flex items-center gap-2 text-[10px] font-medium text-[#DCD3FA]">
            <span className="inline-flex items-center gap-1">
              <span className="h-2 w-2 rounded-full bg-[#B9A7E8]" /> Hold
            </span>
            <span className="inline-flex items-center gap-1">
              <span className="h-2 w-2 rounded-full bg-[#D58BA8]" /> Press
            </span>
            <span className="inline-flex items-center gap-1">
              <span className="h-2 w-2 rounded-full bg-[#8FB8DE]" /> Release
            </span>
          </div>
        )}
      </div>

      {!supportsKeystroke ? (
        <div className="flex flex-1 flex-col items-center justify-center rounded-xl border border-[#B9A7E8]/30 bg-[#140C24]/70 px-4 py-8 text-center">
          <Monitor className="mb-2.5 h-6 w-6 text-[#B9A7E8]" aria-hidden="true" />
          <p className="max-w-xs text-xs leading-relaxed text-[#E5DFF5]">
            For full MFBAS features, including Keystroke Analysis, open MFBAS on a desktop or
            laptop. Phones and tablets sign in with OTP ZEN.
          </p>
        </div>
      ) : (
        <div className="flex flex-1 flex-col gap-2.5">
          <div className="flex items-center gap-2">
            <input
              ref={inputRef}
              type="text"
              maxLength={MAX_SLOTS}
              autoComplete="off"
              autoCorrect="off"
              autoCapitalize="off"
              spellCheck={false}
              placeholder={`Type: ${ENROLLMENT_PHRASE}`}
              {...handlers}
              className="w-full rounded-xl border border-[#B9A7E8]/30 bg-[#07050D]/70 px-3 py-2 text-xs text-[#F5F3FA] placeholder-[#B9A7E8]/45 focus:border-[#B9A7E8]/70 focus:outline-none"
            />
            <button
              type="button"
              onClick={() => {
                reset();
                syncQualityBarDom();
              }}
              aria-label="Reset practice keystroke graph"
              className="glass-pill inline-flex shrink-0 items-center gap-1 px-3 py-2 text-[11px] font-semibold text-[#DCD3FA] hover:border-[#B9A7E8]/55"
            >
              <RotateCcw className="h-3 w-3" aria-hidden="true" />
              <span>RESET</span>
            </button>
          </div>

          {/* 45-slot Live Smooth Timing Graph */}
          <div className="relative h-36 w-full rounded-xl border border-white/10 bg-[#07050D]/60">
            <canvas
              ref={canvasRef}
              onPointerMove={handleCanvasPointerMove}
              onPointerLeave={handleCanvasPointerLeave}
              className="h-full w-full"
            />
          </div>

          {/* Metric Selector + Stacked Quality Bar (scaleX transforms updated via refs) */}
          <div className="space-y-2 rounded-xl border border-white/10 bg-[#07050D]/55 p-2.5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="text-[11px] font-medium text-[#B9A7E8]/80">Quality Mix</span>
              <div className="inline-flex rounded-full border border-white/12 bg-white/[0.04] p-0.5">
                {METRICS.map((m) => (
                  <button
                    key={m.key}
                    type="button"
                    onClick={() => setSelectedMetric(m.key)}
                    className={`rounded-full px-2.5 py-0.5 text-[10px] font-semibold transition-colors ${
                      selectedMetric === m.key
                        ? 'bg-[#6B4FBB]/65 text-[#F5F3FA]'
                        : 'text-[#B9A7E8]/75 hover:text-[#F5F3FA]'
                    }`}
                  >
                    {m.label}
                  </button>
                ))}
              </div>
            </div>

            <div className="grid grid-cols-4 gap-1.5">
              {QUALITY_BANDS.map((b) => (
                <div key={b.key} className="space-y-1">
                  <div className="h-2 overflow-hidden rounded-full bg-white/[0.08]">
                    <div
                      ref={(el) => {
                        barFillRefs.current[b.key] = el;
                      }}
                      className="h-full w-full origin-left transition-transform duration-150 ease-out"
                      style={{
                        backgroundColor: b.color,
                        transform: 'scaleX(0)',
                      }}
                    />
                  </div>
                  <div className="flex items-center justify-between text-[9px] leading-tight text-[#DCD3FA]/80">
                    <span className="truncate">{b.label.split(' ')[0]}</span>
                    <span
                      ref={(el) => {
                        barLabelRefs.current[b.key] = el;
                      }}
                      className="font-mono text-[#B9A7E8]"
                    >
                      0% (0)
                    </span>
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}
    </section>
  );
}
