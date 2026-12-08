import { memo, useCallback, useEffect, useMemo, useRef } from 'react';
import gsap from 'gsap';
import { ScrollTrigger } from 'gsap/ScrollTrigger';
import { Activity, CheckCircle2, Fingerprint, Keyboard } from 'lucide-react';
import GlassCard from '../components/GlassCard';
import useIsMobile from '../hooks/useIsMobile';
import { computeKeystrokeScore } from '../services/api';

gsap.registerPlugin(ScrollTrigger);

const DESKTOP_KEY_ROWS = [
  ['Q', 'W', 'E', 'R', 'T', 'Y', 'U', 'I', 'O', 'P'],
  ['A', 'S', 'D', 'F', 'G', 'H', 'J', 'K', 'L'],
  ['Z', 'X', 'C', 'V', 'B', 'N', 'M'],
  ['SPACE'],
];

const MOBILE_KEY_ROWS = [
  ['M', 'F', 'B', 'A', 'S', 'E', 'C', 'U', 'R'],
  ['1', '2', '3', '4', '5', 'SPACE'],
];

const DEMO_SEQUENCE = ['M', 'F', 'B', 'A', 'S', 'SPACE', 'A', 'I'];

const normalizeKeyLabel = (rawKey) => {
  if (!rawKey) return '';
  if (rawKey === ' ') return 'SPACE';
  const upper = rawKey.toUpperCase();
  return /^[A-Z0-9]$/.test(upper) ? upper : '';
};

/**
 * Memoized Glass Key Button (NO backdrop-filter; toggled directly via DOM classList)
 */
const GlassKeyButton = memo(function GlassKeyButton({ label, registerRef, onVirtualPress }) {
  return (
    <button
      ref={(el) => registerRef(label, el)}
      type="button"
      data-cursor="Type"
      data-key-id={label}
      onClick={() => onVirtualPress(label)}
      className={`glass-key font-heading text-[11px] font-semibold text-[#F5F3FA] ${
        label === 'SPACE' ? 'px-10 py-1.5' : 'h-8 min-w-[30px] px-2 sm:h-9 sm:min-w-[34px]'
      }`}
    >
      {label}
    </button>
  );
});

/**
 * Draws the live dwell/flight rhythm waveform directly onto HTML5 <canvas>
 * avoiding React SVG re-renders on every keypress.
 */
function drawRhythmCanvas(canvas, samples) {
  if (!canvas) return;
  const ctx = canvas.getContext('2d');
  if (!ctx) return;

  const w = canvas.width;
  const h = canvas.height;
  ctx.clearRect(0, 0, w, h);

  // Subtle baseline guide
  ctx.strokeStyle = 'rgba(185, 167, 232, 0.16)';
  ctx.setLineDash([4, 4]);
  ctx.beginPath();
  ctx.moveTo(0, h * 0.5);
  ctx.lineTo(w, h * 0.5);
  ctx.stroke();
  ctx.setLineDash([]);

  if (samples.length < 2) return;

  const grad = ctx.createLinearGradient(0, 0, w, 0);
  grad.addColorStop(0, '#6B4FBB');
  grad.addColorStop(0.55, '#B9A7E8');
  grad.addColorStop(1, '#F5F3FA');

  ctx.strokeStyle = grad;
  ctx.lineWidth = 2.4;
  ctx.lineJoin = 'round';
  ctx.lineCap = 'round';

  const stepX = w / Math.max(1, samples.length - 1);
  ctx.beginPath();
  samples.forEach((val, idx) => {
    const clamped = Math.max(40, Math.min(220, val));
    const norm = (clamped - 40) / 180;
    const x = idx * stepX;
    const y = h - 10 - norm * (h - 20);
    if (idx === 0) ctx.moveTo(x, y);
    else ctx.lineTo(x, y);
  });
  ctx.stroke();
}

/**
 * Section 2: Keystroke Dynamics Authentication
 * - Zero React state updates on keydown/keyup or auto-demo ticks
 * - Accurate performance.now() dwell (keyup - keydown) & flight (next keydown - prev keyup)
 * - Ignores event.repeat and supports simultaneous held keys via Map
 */
const Keystroke = memo(function Keystroke() {
  const sectionRef = useRef(null);
  const containerRef = useRef(null);
  const headingRef = useRef(null);
  const inputRef = useRef(null);
  const graphCanvasRef = useRef(null);
  const modeToggleBtnRef = useRef(null);

  // Direct DOM output refs (avoid React re-renders per keystroke)
  const dwellValRef = useRef(null);
  const flightValRef = useRef(null);
  const scoreValRef = useRef(null);
  const scoreStatusRef = useRef(null);
  const scoreBarRef = useRef(null);
  const stageRefs = useRef([]);
  const keyButtonRefs = useRef(new Map());

  // Mutable timing & mode refs
  const modeRef = useRef('auto');
  const inViewRef = useRef(false);
  const downTimesRef = useRef(new Map());
  const lastUpTimeRef = useRef(null);
  const dwellHistoryRef = useRef([]);
  const flightHistoryRef = useRef([]);
  const rhythmSamplesRef = useRef([92, 118, 86, 134, 96, 122, 88, 130, 95, 115]);
  const typedCountRef = useRef(0);
  const idleTimerRef = useRef(0);

  const { isMobile, prefersReducedMotion } = useIsMobile();
  const keyRows = useMemo(
    () => (isMobile ? MOBILE_KEY_ROWS : DESKTOP_KEY_ROWS),
    [isMobile]
  );

  const registerKeyRef = useCallback((label, el) => {
    if (el) keyButtonRefs.current.set(label, el);
    else keyButtonRefs.current.delete(label);
  }, []);

  const setKeyVisualState = useCallback((label, active) => {
    const btn = keyButtonRefs.current.get(label);
    if (btn) btn.classList.toggle('is-key-active', active);
    window.dispatchEvent(
      new CustomEvent('mfbas:keypress-3d', { detail: { label: active ? label : '' } })
    );
  }, []);

  const setStageHighlight = useCallback((activeIdx) => {
    stageRefs.current.forEach((el, idx) => {
      if (!el) return;
      el.classList.toggle('bg-[#6B4FBB]/45', idx === activeIdx);
      el.classList.toggle('border-[#B9A7E8]/60', idx === activeIdx);
      el.classList.toggle('text-[#F5F3FA]', idx === activeIdx);
      el.classList.toggle('text-[#B9A7E8]/75', idx !== activeIdx);
    });
  }, []);

  const updateMetricsDOM = useCallback(
    (dwell, flight) => {
      if (dwellValRef.current) dwellValRef.current.textContent = `${dwell} ms`;
      if (flightValRef.current) flightValRef.current.textContent = `${flight} ms`;

      dwellHistoryRef.current = [...dwellHistoryRef.current.slice(-11), dwell];
      flightHistoryRef.current = [...flightHistoryRef.current.slice(-11), flight];
      rhythmSamplesRef.current = [...rhythmSamplesRef.current.slice(-10), dwell, flight].slice(-12);

      drawRhythmCanvas(graphCanvasRef.current, rhythmSamplesRef.current);

      const score = computeKeystrokeScore(
        dwellHistoryRef.current,
        flightHistoryRef.current,
        typedCountRef.current
      );

      if (scoreValRef.current) scoreValRef.current.textContent = `${score}%`;
      if (scoreStatusRef.current) {
        scoreStatusRef.current.textContent = score >= 82 ? 'Profile Verified' : 'Calibrating';
      }
      if (scoreBarRef.current) scoreBarRef.current.style.width = `${score}%`;
      setStageHighlight(2);
    },
    [setStageHighlight]
  );

  const setDemoMode = useCallback((nextMode) => {
    modeRef.current = nextMode;
    if (modeToggleBtnRef.current) {
      modeToggleBtnRef.current.textContent =
        nextMode === 'auto' ? 'Auto-Demo Active' : 'Resume Auto-Demo';
    }
  }, []);

  // Draw initial canvas waveform on mount
  useEffect(() => {
    drawRhythmCanvas(graphCanvasRef.current, rhythmSamplesRef.current);
  }, []);

  // Pause auto-demo loop when section is off-screen
  useEffect(() => {
    const el = sectionRef.current;
    if (!el || typeof IntersectionObserver === 'undefined') return undefined;

    const io = new IntersectionObserver(
      ([entry]) => {
        inViewRef.current = entry.isIntersecting;
      },
      { threshold: 0.08 }
    );
    io.observe(el);
    return () => io.disconnect();
  }, []);

  // Focus input from Fixed CTA "Try Typing Demo"
  useEffect(() => {
    const onFocusDemo = () => {
      setDemoMode('live');
      inputRef.current?.focus();
    };
    window.addEventListener('mfbas:focus-keystroke', onFocusDemo);
    return () => window.removeEventListener('mfbas:focus-keystroke', onFocusDemo);
  }, [setDemoMode]);

  // Single scrubbed timeline (transform & opacity only) + heading batch
  useEffect(() => {
    const section = sectionRef.current;
    if (!section || prefersReducedMotion) return undefined;

    const ctx = gsap.context(() => {
      if (containerRef.current) {
        gsap.fromTo(
          containerRef.current,
          { opacity: 0.72, scale: 0.96, y: 24 },
          {
            opacity: 1,
            scale: 1,
            y: 0,
            ease: 'none',
            scrollTrigger: {
              trigger: section,
              start: 'top 92%',
              end: 'top 58%',
              scrub: true,
            },
          }
        );
      }

      if (headingRef.current) {
        const words = headingRef.current.querySelectorAll('.split-word');
        gsap.set(words, { opacity: 0, y: 22 });
        ScrollTrigger.batch(words, {
          start: 'top 84%',
          once: true,
          onEnter: (batch) =>
            gsap.to(batch, {
              opacity: 1,
              y: 0,
              duration: 0.7,
              stagger: 0.07,
              ease: 'expo.out',
            }),
        });
      }
    }, sectionRef);

    return () => ctx.revert();
  }, [prefersReducedMotion]);

  // Auto-demo typing loop (runs only when visible & in auto mode)
  useEffect(() => {
    if (prefersReducedMotion) return undefined;
    let step = 0;

    const interval = window.setInterval(() => {
      if (!inViewRef.current || modeRef.current !== 'auto') return;
      const key = DEMO_SEQUENCE[step % DEMO_SEQUENCE.length];
      step += 1;

      setStageHighlight(0);
      setKeyVisualState(key, true);

      const simDwell = 84 + Math.floor(Math.random() * 30);
      const simFlight = 112 + Math.floor(Math.random() * 38);

      window.setTimeout(() => {
        setKeyVisualState(key, false);
        setStageHighlight(1);
        updateMetricsDOM(simDwell, simFlight);
      }, 190);
    }, 1050);

    return () => window.clearInterval(interval);
  }, [prefersReducedMotion, setKeyVisualState, setStageHighlight, updateMetricsDOM]);

  // Physical keyboard handlers with performance.now(), repeat guard, and multi-key Map
  const handleKeyDown = useCallback(
    (event) => {
      if (event.repeat) return;
      const label = normalizeKeyLabel(event.key);
      if (!label) return;

      setDemoMode('live');
      setStageHighlight(0);
      setKeyVisualState(label, true);

      const now = performance.now();
      downTimesRef.current.set(label, now);

      if (lastUpTimeRef.current !== null && flightValRef.current) {
        const provisionalFlight = Math.min(500, Math.max(25, Math.round(now - lastUpTimeRef.current)));
        flightValRef.current.textContent = `${provisionalFlight} ms`;
      }

      window.clearTimeout(idleTimerRef.current);
      idleTimerRef.current = window.setTimeout(() => setDemoMode('auto'), 9000);
    },
    [setDemoMode, setKeyVisualState, setStageHighlight]
  );

  const handleKeyUp = useCallback(
    (event) => {
      const label = normalizeKeyLabel(event.key);
      if (!label) return;

      const upTime = performance.now();
      const downTime = downTimesRef.current.get(label);
      downTimesRef.current.delete(label);
      setKeyVisualState(label, false);

      if (downTime !== undefined) {
        setStageHighlight(1);
        typedCountRef.current += 1;
        const dwell = Math.min(420, Math.max(30, Math.round(upTime - downTime)));
        const flight =
          lastUpTimeRef.current !== null
            ? Math.min(500, Math.max(25, Math.round(downTime - lastUpTimeRef.current)))
            : 124;
        lastUpTimeRef.current = upTime;
        updateMetricsDOM(dwell, flight);
      }
    },
    [setKeyVisualState, setStageHighlight, updateMetricsDOM]
  );

  const handleVirtualPress = useCallback(
    (label) => {
      setDemoMode('live');
      setStageHighlight(0);
      setKeyVisualState(label, true);

      if (inputRef.current) {
        const ch = label === 'SPACE' ? ' ' : label;
        inputRef.current.value = (inputRef.current.value + ch).slice(-24);
      }

      const now = performance.now();
      const simDwell = 82 + Math.floor(Math.random() * 32);
      const flight =
        lastUpTimeRef.current !== null
          ? Math.min(480, Math.max(35, Math.round(now - lastUpTimeRef.current)))
          : 122;
      lastUpTimeRef.current = now + simDwell;
      typedCountRef.current += 1;

      window.setTimeout(() => {
        setKeyVisualState(label, false);
        setStageHighlight(1);
        updateMetricsDOM(simDwell, flight);
      }, 140);

      window.clearTimeout(idleTimerRef.current);
      idleTimerRef.current = window.setTimeout(() => setDemoMode('auto'), 9000);
    },
    [setDemoMode, setKeyVisualState, setStageHighlight, updateMetricsDOM]
  );

  useEffect(() => () => window.clearTimeout(idleTimerRef.current), []);

  const headingWords = useMemo(() => 'Keystroke Dynamics Authentication'.split(' '), []);

  return (
    <section
      id="keystroke"
      data-section-id="keystroke"
      ref={sectionRef}
      aria-labelledby="keystroke-heading"
      className="section-shell perspective-stage"
    >
      <div ref={containerRef} className="section-container">
        <div className="mb-10 max-w-3xl">
          <div className="glass-pill mb-4 inline-flex items-center gap-2 px-3.5 py-1.5 text-xs font-medium tracking-[0.14em] text-[#B9A7E8] uppercase">
            <Fingerprint className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Behavioral Biometrics</span>
          </div>

          <h2
            id="keystroke-heading"
            ref={headingRef}
            className="font-heading text-[clamp(2rem,4.6vw,3.4rem)] font-bold leading-tight text-[#F5F3FA]"
          >
            {headingWords.map((word, idx) => (
              <span key={`${word}-${idx}`} className="split-word mr-3 inline-block">
                {word}
              </span>
            ))}
          </h2>
          <p className="mt-3 text-base text-[#B9A7E8]/85 sm:text-lg">
            Analyzes users&apos; typing patterns.
          </p>
        </div>

        <div className="grid grid-cols-1 items-stretch gap-6 lg:grid-cols-12">
          {/* Left: CSS 3D Glass Keyboard Stage + Live Timing */}
          <GlassCard
            variant="strong"
            maxTilt={4}
            hoverScale={1.02}
            className="flex flex-col justify-between gap-4 p-5 sm:p-6 lg:col-span-7"
          >
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="glass-pill inline-flex items-center gap-2 px-3.5 py-1.5 text-xs">
                <span className="h-2 w-2 rounded-full bg-[#B9A7E8]" />
                <span className="text-[#B9A7E8]">Dwell Time (hold):</span>
                <strong ref={dwellValRef} className="font-heading text-[#F5F3FA]">
                  94 ms
                </strong>
              </div>

              <div className="glass-pill inline-flex items-center gap-2 px-3.5 py-1.5 text-xs">
                <span className="h-2 w-2 rounded-full bg-[#6B4FBB]" />
                <span className="text-[#B9A7E8]">Flight Time (gap):</span>
                <strong ref={flightValRef} className="font-heading text-[#F5F3FA]">
                  128 ms
                </strong>
              </div>
            </div>

            {/* CSS 3D Laptop Keyboard Deck (zero extra WebGL context) */}
            <div className="glass-tile p-4 sm:p-5" style={{ perspective: '900px' }}>
              <div
                className="flex flex-col items-center gap-2 transition-transform duration-300"
                style={{ transform: 'rotateX(14deg)', transformOrigin: 'center bottom' }}
                role="group"
                aria-label="Interactive 3D glass keyboard"
              >
                {keyRows.map((row, rIdx) => (
                  <div key={rIdx} className="flex flex-wrap justify-center gap-1.5">
                    {row.map((keyLabel) => (
                      <GlassKeyButton
                        key={keyLabel}
                        label={keyLabel}
                        registerRef={registerKeyRef}
                        onVirtualPress={handleVirtualPress}
                      />
                    ))}
                  </div>
                ))}
              </div>
            </div>

            {/* Live Input + Demo Toggle */}
            <div id="keystroke-demo" className="flex flex-col gap-2 sm:flex-row sm:items-center">
              <label htmlFor="keystroke-live-input" className="sr-only">
                Type to measure live dwell and flight times
              </label>
              <div className="glass-tile flex flex-1 items-center gap-2.5 px-3.5 py-2.5">
                <Keyboard className="h-4 w-4 shrink-0 text-[#B9A7E8]" aria-hidden="true" />
                <input
                  id="keystroke-live-input"
                  ref={inputRef}
                  type="text"
                  onKeyDown={handleKeyDown}
                  onKeyUp={handleKeyUp}
                  placeholder="Type here or tap glass keys above..."
                  className="w-full bg-transparent text-sm text-[#F5F3FA] placeholder:text-[#B9A7E8]/55 focus:outline-none"
                />
              </div>

              <button
                ref={modeToggleBtnRef}
                type="button"
                data-cursor="Click"
                onClick={() =>
                  setDemoMode(modeRef.current === 'auto' ? 'live' : 'auto')
                }
                className="glass-pill px-4 py-2.5 text-xs font-medium text-[#F5F3FA]"
              >
                Auto-Demo Active
              </button>
            </div>
          </GlassCard>

          {/* Right: Imperative <canvas> Rhythm Graph & Match Score Meter */}
          <GlassCard className="flex flex-col justify-between gap-5 p-5 sm:p-7 lg:col-span-5">
            <div>
              <span className="text-xs font-medium tracking-[0.14em] text-[#B9A7E8]/80 uppercase">
                Pipeline Stages
              </span>
              <div className="mt-3 flex flex-wrap items-center gap-2">
                {['Capture', 'Analyze', 'Verify'].map((stage, idx) => (
                  <div key={stage} className="flex items-center gap-2">
                    <span
                      ref={(el) => {
                        stageRefs.current[idx] = el;
                      }}
                      className={`glass-pill px-3.5 py-1.5 font-heading text-xs font-semibold transition-colors duration-200 ${
                        idx === 0
                          ? 'border-[#B9A7E8]/60 bg-[#6B4FBB]/45 text-[#F5F3FA]'
                          : 'text-[#B9A7E8]/75'
                      }`}
                    >
                      {stage}
                    </span>
                    {idx < 2 && (
                      <span aria-hidden="true" className="text-xs text-[#B9A7E8]/60">
                        &rarr;
                      </span>
                    )}
                  </div>
                ))}
              </div>
            </div>

            <div className="glass-tile p-4">
              <div className="mb-2 flex items-center justify-between">
                <span className="flex items-center gap-2 text-xs font-medium text-[#B9A7E8]">
                  <Activity className="h-3.5 w-3.5" aria-hidden="true" />
                  Live Typing Rhythm (ms)
                </span>
                <span className="text-[11px] text-[#F5F3FA]/70">Canvas 60fps</span>
              </div>
              <canvas
                ref={graphCanvasRef}
                width={320}
                height={88}
                aria-label="Live keystroke rhythm waveform graph"
                className="h-24 w-full"
              />
            </div>

            <div className="glass-tile p-5">
              <div className="text-xs font-medium tracking-[0.12em] text-[#B9A7E8] uppercase">
                Biometric Match Score
              </div>
              <div className="mt-1 flex items-baseline gap-2">
                <span
                  ref={scoreValRef}
                  className="font-heading text-4xl font-bold text-[#F5F3FA]"
                >
                  94%
                </span>
                <span className="inline-flex items-center gap-1 text-xs font-medium text-[#B9A7E8]">
                  <CheckCircle2 className="h-3.5 w-3.5" aria-hidden="true" />
                  <span ref={scoreStatusRef}>Profile Verified</span>
                </span>
              </div>

              <div className="mt-4 h-2.5 w-full overflow-hidden rounded-full bg-white/10">
                <div
                  ref={scoreBarRef}
                  className="h-full rounded-full transition-[width] duration-300 ease-out"
                  style={{
                    width: '94%',
                    background: 'linear-gradient(90deg, #6B4FBB 0%, #B9A7E8 75%, #F5F3FA 100%)',
                  }}
                />
              </div>

              <p className="mt-3 text-xs leading-relaxed text-[#F5F3FA]/70">
                Captures millisecond dwell and flight cadence with zero main-thread re-renders.
              </p>
            </div>
          </GlassCard>
        </div>
      </div>
    </section>
  );
});

export default Keystroke;
