import { useCallback, useEffect, useRef } from 'react';
import { Flame, TrendingUp } from 'lucide-react';
import {
  ANALYTICS_COLORS,
  drawSmoothSeries,
  fitCanvasToContainer,
  observeCanvasSize,
} from '../../utils/chartUtils';

/**
 * Panel 4: Speed & Band Trend
 * - Plots WPM over last 20 logins + shaded locked band & lighter grace margin
 * - Renders distinct markers for Keystroke Analysis vs OTP ZEN logins
 * - Displays enrolled WPM reference line and current passing streak
 */
export default function TrendPanel({ data, loading, subscribeFrame, reducedMotion }) {
  const canvasRef = useRef(null);
  const sizeRef = useRef({ width: 0, height: 0, ctx: null });
  const hoverIdxRef = useRef(null);
  const animStartRef = useRef(0);
  const needsDrawRef = useRef(true);

  useEffect(() => {
    animStartRef.current = performance.now();
    needsDrawRef.current = true;
  }, [data]);

  const drawTrend = useCallback(
    (now) => {
      const { width, height, ctx } = sizeRef.current;
      if (!ctx || !width || !height || !data?.has_data) return false;

      const progress = reducedMotion ? 1 : Math.min(1, (now - animStartRef.current) / 420);
      const eased = 1 - Math.pow(1 - progress, 3);

      const points = data.points || [];
      const enrolledWpm = Number(data.enrolledWpm || 0);
      const bandStart = data.bandStart != null ? Number(data.bandStart) : null;
      const bandEnd = data.bandEnd != null ? Number(data.bandEnd) : null;
      const allowedLow = data.allowedLow != null ? Number(data.allowedLow) : null;
      const allowedHigh = data.allowedHigh != null ? Number(data.allowedHigh) : null;

      let minY = 58;
      let maxY = 105;
      if (allowedLow != null) minY = Math.min(minY, allowedLow - 4);
      if (bandEnd != null) maxY = Math.max(maxY, (allowedHigh ?? bandEnd) + 6);
      if (enrolledWpm > 0) maxY = Math.max(maxY, enrolledWpm + 8);
      for (let i = 0; i < points.length; i += 1) {
        const w = points[i].wpm;
        if (w != null && Number.isFinite(w)) {
          minY = Math.min(minY, Math.floor(w - 5));
          maxY = Math.max(maxY, Math.ceil(w + 6));
        }
      }
      minY = Math.max(30, Math.floor(minY / 5) * 5);
      maxY = Math.ceil(maxY / 5) * 5;

      ctx.clearRect(0, 0, width, height);

      const padLeft = 34;
      const padRight = 14;
      const padTop = 14;
      const padBottom = 26;
      const plotW = Math.max(40, width - padLeft - padRight);
      const plotH = Math.max(40, height - padTop - padBottom);

      const xFor = (idx) =>
        points.length <= 1
          ? padLeft + plotW * 0.5
          : padLeft + (idx / (points.length - 1)) * plotW;
      const yFor = (val) =>
        padTop + plotH - ((Math.min(maxY, Math.max(minY, val)) - minY) / (maxY - minY)) * plotH;

      // Grace margin strip (lighter) + Locked Band shaded strip
      if (allowedLow != null) {
        const gTopVal = allowedHigh != null ? allowedHigh : maxY;
        const yTop = yFor(gTopVal);
        const yBot = yFor(allowedLow);
        ctx.fillStyle = ANALYTICS_COLORS.graceFill;
        ctx.fillRect(padLeft, yTop, plotW, Math.max(0, yBot - yTop));
      }
      if (bandStart != null) {
        const bTopVal = bandEnd != null ? bandEnd : maxY;
        const yTop = yFor(bTopVal);
        const yBot = yFor(bandStart);
        ctx.fillStyle = ANALYTICS_COLORS.bandFill;
        ctx.fillRect(padLeft, yTop, plotW, Math.max(0, yBot - yTop));
      }

      // Grid lines
      ctx.save();
      ctx.strokeStyle = ANALYTICS_COLORS.grid;
      ctx.fillStyle = ANALYTICS_COLORS.axisText;
      ctx.font = '10px Inter, system-ui, sans-serif';
      ctx.lineWidth = 1;
      const ticks = [minY, 75, Math.round((minY + maxY) * 0.5), maxY].filter(
        (v, i, arr) => v >= minY && v <= maxY && arr.indexOf(v) === i
      );
      ticks.forEach((val) => {
        const y = yFor(val);
        ctx.beginPath();
        ctx.moveTo(padLeft, y);
        ctx.lineTo(width - padRight, y);
        ctx.stroke();
        ctx.fillText(`${val}`, 4, y + 3);
      });
      ctx.fillText('Last 20 Logins', padLeft, height - 6);
      ctx.restore();

      // Enrolled WPM dashed reference line
      if (enrolledWpm > 0) {
        const ey = yFor(enrolledWpm);
        ctx.save();
        ctx.setLineDash([5, 4]);
        ctx.strokeStyle = 'rgba(245, 243, 250, 0.48)';
        ctx.lineWidth = 1.2;
        ctx.beginPath();
        ctx.moveTo(padLeft, ey);
        ctx.lineTo(width - padRight, ey);
        ctx.stroke();
        ctx.setLineDash([]);
        ctx.fillStyle = 'rgba(245, 243, 250, 0.72)';
        ctx.font = '9px Inter, system-ui, sans-serif';
        ctx.fillText(`Enrolled ${enrolledWpm}`, width - padRight - 64, ey - 4);
        ctx.restore();
      }

      // Smooth spline connecting Keystroke login WPM measurements
      ctx.save();
      ctx.globalAlpha = eased;
      const ksCoords = points.map((pt, idx) =>
        pt.method === 'keystroke' && pt.wpm != null
          ? { x: xFor(idx), y: yFor(pt.wpm), passed: pt.passed }
          : null
      );
      drawSmoothSeries(ctx, ksCoords, {
        strokeStyle: ANALYTICS_COLORS.hold,
        lineWidth: 2.1,
        alpha: 0.95,
      });

      // Individual login method markers (Circles = Keystroke, Diamonds = OTP ZEN)
      const otpTrackY = padTop + plotH - 8;
      for (let idx = 0; idx < points.length; idx += 1) {
        const pt = points[idx];
        const x = xFor(idx);
        if (pt.method === 'keystroke' && pt.wpm != null) {
          const y = yFor(pt.wpm);
          ctx.fillStyle = pt.passed ? ANALYTICS_COLORS.hold : ANALYTICS_COLORS.press;
          ctx.strokeStyle = '#07050D';
          ctx.lineWidth = 1.5;
          ctx.beginPath();
          ctx.arc(x, y, 4, 0, Math.PI * 2);
          ctx.fill();
          ctx.stroke();
        } else {
          // Diamond marker at bottom OTP ZEN lane
          ctx.fillStyle = pt.passed ? ANALYTICS_COLORS.release : ANALYTICS_COLORS.press;
          ctx.strokeStyle = '#07050D';
          ctx.lineWidth = 1.2;
          ctx.beginPath();
          ctx.moveTo(x, otpTrackY - 4.5);
          ctx.lineTo(x + 4.5, otpTrackY);
          ctx.lineTo(x, otpTrackY + 4.5);
          ctx.lineTo(x - 4.5, otpTrackY);
          ctx.closePath();
          ctx.fill();
          ctx.stroke();
        }
      }
      ctx.restore();

      // Canvas hover tooltip
      const hoverIdx = hoverIdxRef.current;
      if (hoverIdx !== null && points[hoverIdx]) {
        const pt = points[hoverIdx];
        const hx = xFor(hoverIdx);
        ctx.save();
        ctx.strokeStyle = 'rgba(245, 243, 250, 0.35)';
        ctx.setLineDash([3, 3]);
        ctx.beginPath();
        ctx.moveTo(hx, padTop);
        ctx.lineTo(hx, padTop + plotH);
        ctx.stroke();
        ctx.setLineDash([]);

        const boxW = 136;
        const boxH = 54;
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
        ctx.fillText(
          `${pt.method === 'otp_zen' ? 'OTP ZEN' : 'Keystroke'} · #${pt.index}`,
          boxX + 8,
          boxY + 15
        );
        ctx.fillStyle = pt.method === 'otp_zen' ? ANALYTICS_COLORS.release : ANALYTICS_COLORS.hold;
        ctx.fillText(
          pt.wpm != null ? `Speed: ${pt.wpm} WPM` : 'Verified by Email OTP',
          boxX + 8,
          boxY + 30
        );
        ctx.fillStyle = pt.passed ? '#C2B1EE' : ANALYTICS_COLORS.press;
        ctx.fillText(`Status: ${pt.passed ? 'PASS' : 'FAIL'}`, boxX + 8, boxY + 44);
        ctx.restore();
      }

      return progress < 1;
    },
    [data, reducedMotion]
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
      const more = drawTrend(now);
      needsDrawRef.current = Boolean(more);
    };

    drawTrend(performance.now());
    if (!subscribeFrame) {
      return stopObserve;
    }

    const unsubscribe = subscribeFrame(onTick);
    return () => {
      unsubscribe?.();
      stopObserve();
    };
  }, [data?.has_data, drawTrend, subscribeFrame]);

  const handlePointerMove = (e) => {
    const canvas = canvasRef.current;
    const points = data?.points || [];
    if (!canvas || !points.length) return;
    const rect = canvas.getBoundingClientRect();
    const padLeft = 34;
    const padRight = 14;
    const plotW = Math.max(40, rect.width - padLeft - padRight);
    const ratio = (e.clientX - rect.left - padLeft) / plotW;
    if (ratio < -0.04 || ratio > 1.04) {
      if (hoverIdxRef.current !== null) {
        hoverIdxRef.current = null;
        needsDrawRef.current = true;
      }
      return;
    }
    const idx =
      points.length <= 1
        ? 0
        : Math.max(0, Math.min(points.length - 1, Math.round(ratio * (points.length - 1))));
    if (hoverIdxRef.current !== idx) {
      hoverIdxRef.current = idx;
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
          <h3 className="font-heading text-sm font-semibold text-[#F5F3FA]">
            Speed &amp; Band Trend
          </h3>
          <p className="text-[11px] text-[#B9A7E8]/75">
            Locked band target vs last 20 logins
          </p>
        </div>

        {data?.has_data && (
          <div className="flex items-center gap-1.5">
            <span className="glass-pill px-2.5 py-0.5 text-[10px] font-semibold text-[#DCD3FA]">
              {data.tier}
            </span>
            <span className="glass-pill inline-flex items-center gap-1 px-2.5 py-0.5 text-[10px] font-semibold text-[#F5F3FA]">
              <Flame className="h-3 w-3 text-[#B9A7E8]" aria-hidden="true" />
              <span>{data.streak} streak</span>
            </span>
          </div>
        )}
      </div>

      {loading ? (
        <div className="h-44 animate-pulse rounded-xl bg-white/[0.06]" />
      ) : !data?.has_data ? (
        <div className="flex flex-1 flex-col items-center justify-center rounded-xl border border-white/10 bg-[#07050D]/45 px-4 py-8 text-center">
          <TrendingUp className="mb-2 h-6 w-6 text-[#B9A7E8]/70" aria-hidden="true" />
          <p className="text-xs text-[#DCD3FA]/85">
            {data?.emptyMessage || 'Log in to track your WPM and locked-band stability over time.'}
          </p>
        </div>
      ) : (
        <div className="flex flex-1 flex-col gap-2.5">
          <div className="relative h-40 w-full rounded-xl border border-white/10 bg-[#07050D]/60">
            <canvas
              ref={canvasRef}
              onPointerMove={handlePointerMove}
              onPointerLeave={() => {
                if (hoverIdxRef.current !== null) {
                  hoverIdxRef.current = null;
                  needsDrawRef.current = true;
                }
              }}
              className="h-full w-full"
            />
          </div>

          <div className="flex flex-wrap items-center justify-between gap-2 text-[10px] text-[#B9A7E8]/80">
            <span className="inline-flex items-center gap-2.5">
              <span className="inline-flex items-center gap-1">
                <span className="h-2 w-2 rounded-full bg-[#B9A7E8]" /> Keystroke
              </span>
              <span className="inline-flex items-center gap-1">
                <span className="inline-block h-2 w-2 rotate-45 bg-[#8FB8DE]" /> OTP ZEN
              </span>
              {data.bandStart != null && (
                <span className="inline-flex items-center gap-1">
                  <span className="h-2 w-3 rounded bg-[#6B4FBB]/45" /> Locked Band (
                  {data.bandStart}–{data.bandEnd ?? '95+'})
                </span>
              )}
            </span>
            {data.enrolledWpm > 0 && (
              <span className="font-mono text-[#DCD3FA]">Enrolled {data.enrolledWpm} WPM</span>
            )}
          </div>
        </div>
      )}
    </section>
  );
}
