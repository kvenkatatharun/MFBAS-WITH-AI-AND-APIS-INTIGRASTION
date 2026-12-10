import { useEffect, useRef, useState } from 'react';
import { Activity, ArrowDownRight, ArrowUpRight, Minus } from 'lucide-react';
import { ANALYTICS_COLORS, fitCanvasToContainer, observeCanvasSize } from '../../utils/chartUtils';

const RING_RADIUS = 34;
const RING_CIRCUMFERENCE = 2 * Math.PI * RING_RADIUS;

function TrendChip({ delta }) {
  const val = Number(delta || 0);
  if (Math.abs(val) < 0.05) {
    return (
      <span className="inline-flex items-center gap-0.5 text-[11px] font-medium text-[#B9A7E8]/75">
        <Minus className="h-3 w-3" aria-hidden="true" />
        <span>Steady</span>
      </span>
    );
  }
  const positive = val > 0;
  const Icon = positive ? ArrowUpRight : ArrowDownRight;
  return (
    <span
      className={`inline-flex items-center gap-0.5 text-[11px] font-semibold ${
        positive ? 'text-[#C2B1EE]' : 'text-[#D58BA8]'
      }`}
    >
      <Icon className="h-3.5 w-3.5" aria-hidden="true" />
      <span>
        {positive ? '+' : ''}
        {val.toFixed(1)}%
      </span>
    </span>
  );
}

function GaugeCard({ label, targetValue, delta, strokeColor }) {
  const safeVal = Math.max(0, Math.min(100, Number(targetValue || 0)));
  const offset = RING_CIRCUMFERENCE * (1 - safeVal / 100);

  return (
    <div className="flex items-center gap-3.5 rounded-xl border border-white/10 bg-[#07050D]/55 p-3">
      <div className="relative flex h-20 w-20 shrink-0 items-center justify-center">
        <svg viewBox="0 0 84 84" className="h-20 w-20 -rotate-90" aria-hidden="true">
          <circle
            cx="42"
            cy="42"
            r={RING_RADIUS}
            fill="none"
            stroke="rgba(185, 167, 232, 0.14)"
            strokeWidth="6"
          />
          <circle
            cx="42"
            cy="42"
            r={RING_RADIUS}
            fill="none"
            stroke={strokeColor}
            strokeWidth="6"
            strokeLinecap="round"
            strokeDasharray={RING_CIRCUMFERENCE}
            strokeDashoffset={offset}
            className="transition-[stroke-dashoffset] duration-700 ease-out"
          />
        </svg>
        <div className="absolute inset-0 flex flex-col items-center justify-center">
          <span className="font-heading text-base font-bold text-[#F5F3FA]">
            {Math.round(safeVal)}%
          </span>
        </div>
      </div>

      <div className="min-w-0">
        <p className="text-[11px] font-semibold tracking-[0.1em] text-[#B9A7E8]/80 uppercase">
          {label}
        </p>
        <p className="mt-0.5 font-heading text-lg font-bold text-[#F5F3FA]">
          {safeVal.toFixed(1)}%
        </p>
        <div className="mt-0.5 flex items-center gap-1.5">
          <TrendChip delta={delta} />
          <span className="text-[10px] text-[#B9A7E8]/60">vs prev 10</span>
        </div>
      </div>
    </div>
  );
}

/**
 * Panel 1: Performance (Accuracy + Consistency + NEURAL RHYTHM HEARTBEAT)
 * - Drives an ECG waveform from real normalized key intervals
 * - Consistency modulates pulse speed & spike regularity
 * - Participates in AnalyticsWindow's shared rAF loop; pauses smoothly for reduced motion
 */
export default function PerformancePanel({ data, loading, subscribeFrame, reducedMotion }) {
  const canvasRef = useRef(null);
  const sizeRef = useRef({ width: 0, height: 0, ctx: null });
  const phaseRef = useRef(0);
  const animStartRef = useRef(0);

  const targetAcc = Number(data?.accuracyAvg || 0);
  const targetCons = Number(data?.consistencyAvg || 0);
  const useStaticValues = !data?.has_data || Boolean(reducedMotion) || !subscribeFrame;

  const [animatedGauge, setAnimatedGauge] = useState({ key: '', acc: 0, cons: 0 });
  const dataKey = data?.has_data ? `${data.sessionCount}-${targetAcc}-${targetCons}` : '';

  const displayAcc = !data?.has_data
    ? 0
    : useStaticValues
      ? targetAcc
      : animatedGauge.key === dataKey
        ? animatedGauge.acc
        : 0;
  const displayCons = !data?.has_data
    ? 0
    : useStaticValues
      ? targetCons
      : animatedGauge.key === dataKey
        ? animatedGauge.cons
        : 0;

  // Sync gauge count-up smoothly inside shared rAF loop without synchronous setState in effect
  useEffect(() => {
    if (!dataKey || useStaticValues) {
      return undefined;
    }

    animStartRef.current = performance.now();
    let settled = false;
    let lastAccStep = -1;
    let lastConsStep = -1;

    const unsubscribe = subscribeFrame((now) => {
      if (settled) return;
      const t = Math.min(1, (now - animStartRef.current) / 680);
      const eased = 1 - Math.pow(1 - t, 3);
      const nextAcc = Math.round(targetAcc * eased * 10) / 10;
      const nextCons = Math.round(targetCons * eased * 10) / 10;

      if (nextAcc !== lastAccStep || nextCons !== lastConsStep) {
        lastAccStep = nextAcc;
        lastConsStep = nextCons;
        setAnimatedGauge({ key: dataKey, acc: nextAcc, cons: nextCons });
      }
      if (t >= 1) {
        settled = true;
      }
    });

    return unsubscribe;
  }, [dataKey, subscribeFrame, targetAcc, targetCons, useStaticValues]);

  // Background NEURAL RHYTHM HEARTBEAT canvas driven by real normalized intervals
  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas || !data?.has_data) return undefined;

    const resize = () => {
      sizeRef.current = fitCanvasToContainer(canvas);
    };
    resize();
    const stopObserve = observeCanvasSize(canvas, resize);

    const wave =
      Array.isArray(data.heartbeatWave) && data.heartbeatWave.length > 0
        ? data.heartbeatWave
        : [0.35, 0.8, 0.25, 0.6, 0.9, 0.3, 0.5];

    const cons = Math.max(0, Math.min(100, Number(data.consistencyAvg || 65)));
    // More consistent = calmer regular pulse speed & cleaner spike amplitude
    const speedPxPerMs = 0.045 + ((100 - cons) / 100) * 0.055;
    const ampScale = 0.26 + ((100 - cons) / 100) * 0.14;

    let lastTick = performance.now();

    const drawFrame = (now) => {
      const { width, height, ctx } = sizeRef.current;
      if (!ctx || !width || !height) return;

      const dt = Math.min(48, Math.max(0, now - lastTick));
      lastTick = now;

      if (!reducedMotion) {
        phaseRef.current = (phaseRef.current + dt * speedPxPerMs) % width;
      }

      ctx.clearRect(0, 0, width, height);

      const baseline = height * 0.54;
      const maxSwing = height * ampScale;
      const samples = 110;
      const stepX = width / (samples - 1);

      // Build continuous ECG path modulated by real user keystroke intervals
      ctx.save();
      ctx.beginPath();
      for (let i = 0; i < samples; i += 1) {
        const x = i * stepX;
        const shifted = (x + phaseRef.current) / width;
        const cyclePos = (shifted * wave.length) % wave.length;
        const idx = Math.floor(cyclePos);
        const frac = cyclePos - idx;
        const val = wave[idx] ?? 0.5;

        // Crisp QRS-like pulse centered inside each keystroke slot
        let spike;
        if (frac > 0.25 && frac < 0.38) {
          spike = -0.24 * (0.5 + val);
        } else if (frac >= 0.38 && frac < 0.52) {
          spike = 1.0 * (0.45 + val * 0.75);
        } else if (frac >= 0.52 && frac < 0.65) {
          spike = -0.35 * (0.4 + val * 0.6);
        } else {
          spike = Math.sin(frac * Math.PI * 2) * 0.05;
        }

        const y = baseline - spike * maxSwing;
        if (i === 0) ctx.moveTo(x, y);
        else ctx.lineTo(x, y);
      }

      const grad = ctx.createLinearGradient(0, 0, width, 0);
      grad.addColorStop(0, 'rgba(185, 167, 232, 0.08)');
      grad.addColorStop(0.55, 'rgba(185, 167, 232, 0.32)');
      grad.addColorStop(0.9, 'rgba(220, 211, 250, 0.72)');
      grad.addColorStop(1, 'rgba(185, 167, 232, 0.16)');

      ctx.strokeStyle = grad;
      ctx.lineWidth = 1.65;
      ctx.lineJoin = 'round';
      ctx.stroke();

      // Subtle trailing dot near leading 90% crest
      if (!reducedMotion) {
        const dotX = width * 0.9;
        const dotShift = (dotX + phaseRef.current) / width;
        const idx = Math.floor((dotShift * wave.length) % wave.length);
        const frac = ((dotShift * wave.length) % wave.length) - idx;
        const val = wave[idx] ?? 0.5;
        let spike = 0;
        if (frac >= 0.38 && frac < 0.52) spike = 1.0 * (0.45 + val * 0.75);
        else if (frac > 0.25 && frac < 0.38) spike = -0.24 * (0.5 + val);
        else if (frac >= 0.52 && frac < 0.65) spike = -0.35 * (0.4 + val * 0.6);

        const dotY = baseline - spike * maxSwing;
        ctx.fillStyle = ANALYTICS_COLORS.hold;
        ctx.shadowColor = 'rgba(185, 167, 232, 0.6)';
        ctx.shadowBlur = 8;
        ctx.beginPath();
        ctx.arc(dotX, dotY, 3, 0, Math.PI * 2);
        ctx.fill();
      }
      ctx.restore();
    };

    drawFrame(performance.now());
    if (reducedMotion || !subscribeFrame) {
      return stopObserve;
    }

    const unsubscribe = subscribeFrame(drawFrame);
    return () => {
      unsubscribe?.();
      stopObserve();
    };
  }, [data, reducedMotion, subscribeFrame]);

  return (
    <section
      data-glass="window"
      data-cursor="Inspect"
      data-hover-scale="1.02"
      data-max-tilt="3"
      className="glass-tile relative flex h-full min-h-[260px] flex-col justify-between overflow-hidden p-4 sm:p-5"
    >
      {/* Background NEURAL RHYTHM HEARTBEAT canvas */}
      {data?.has_data && (
        <div className="pointer-events-none absolute inset-0 opacity-75">
          <canvas ref={canvasRef} className="h-full w-full" aria-hidden="true" />
        </div>
      )}

      <div className="relative z-10 mb-3 flex items-center justify-between gap-2">
        <div>
          <h3 className="font-heading text-sm font-semibold text-[#F5F3FA]">Performance</h3>
          <p className="text-[11px] text-[#B9A7E8]/75">
            Last 10 sessions vs prior 10 (Vectorized Consistency)
          </p>
        </div>
        <span className="glass-pill inline-flex items-center gap-1.5 px-2.5 py-1 text-[10px] font-semibold tracking-[0.1em] text-[#B9A7E8] uppercase">
          <Activity className="h-3 w-3 text-[#B9A7E8]" aria-hidden="true" />
          <span>NEURAL RHYTHM HEARTBEAT</span>
        </span>
      </div>

      {loading ? (
        <div className="relative z-10 grid grid-cols-1 gap-3 sm:grid-cols-2">
          <div className="h-28 animate-pulse rounded-xl bg-white/[0.06]" />
          <div className="h-28 animate-pulse rounded-xl bg-white/[0.06]" />
        </div>
      ) : !data?.has_data ? (
        <div className="relative z-10 flex flex-1 flex-col items-center justify-center rounded-xl border border-white/10 bg-[#07050D]/45 px-4 py-8 text-center">
          <Activity className="mb-2 h-6 w-6 text-[#B9A7E8]/70" aria-hidden="true" />
          <p className="text-xs text-[#DCD3FA]/85">
            {data?.emptyMessage ||
              'Log in with Keystroke Analysis on a desktop to see your rhythm here.'}
          </p>
        </div>
      ) : (
        <div className="relative z-10 space-y-3">
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <GaugeCard
              label="Accuracy"
              targetValue={displayAcc}
              delta={data.accuracyDelta}
              strokeColor={ANALYTICS_COLORS.hold}
            />
            <GaugeCard
              label="Consistency"
              targetValue={displayCons}
              delta={data.consistencyDelta}
              strokeColor={ANALYTICS_COLORS.release}
            />
          </div>
          <div className="flex items-center justify-between text-[11px] text-[#B9A7E8]/75">
            <span>Recorded keystroke sessions: {data.sessionCount}</span>
            <span>ECG cadence driven by your last session</span>
          </div>
        </div>
      )}
    </section>
  );
}
