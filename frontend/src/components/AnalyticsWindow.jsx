import { useCallback, useEffect, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import { gsap } from 'gsap';
import { Activity, X } from 'lucide-react';
import { authApi } from '../services/authApi';
import KeystrokeGraphPanel from './analytics/KeystrokeGraphPanel';
import KeystrokeIdPanel from './analytics/KeystrokeIdPanel';
import PerformancePanel from './analytics/PerformancePanel';
import TrendPanel from './analytics/TrendPanel';

/**
 * Biometric Analytics Lazy Modal ("BIOMETRIC ANALYTICS")
 * - Single backdrop-filter on the outer glass modal shell; inner 2x2 panels use gradient+border (.glass-tile)
 * - Parallel Promise.all fetches updating each panel immediately as it resolves
 * - Single shared requestAnimationFrame loop paused on close / tab hidden / reduced-motion
 * - GSAP entrance (scale 0.96 -> 1, opacity, rotateX, 450ms expo.out + 60ms panel stagger) and reverse close
 * - Scroll lock on document.body, Escape + close button + backdrop click dismissal
 */
export default function AnalyticsWindow({ onClose }) {
  const modalRef = useRef(null);
  const gridRef = useRef(null);
  const closingRef = useRef(false);
  const frameSubscribersRef = useRef(new Set());
  const sharedRafRef = useRef(0);

  const [reducedMotion, setReducedMotion] = useState(() =>
    typeof window !== 'undefined' && window.matchMedia
      ? window.matchMedia('(prefers-reduced-motion: reduce)').matches
      : false
  );

  const [perfState, setPerfState] = useState({ loading: true, data: null });
  const [idState, setIdState] = useState({ loading: true, data: null });
  const [trendState, setTrendState] = useState({ loading: true, data: null });

  const subscribeFrame = useCallback((fn) => {
    if (typeof fn !== 'function') return () => {};
    frameSubscribersRef.current.add(fn);
    return () => {
      frameSubscribersRef.current.delete(fn);
    };
  }, []);

  // Listen cleanly for system reduced-motion changes
  useEffect(() => {
    if (typeof window === 'undefined' || !window.matchMedia) return undefined;
    const mq = window.matchMedia('(prefers-reduced-motion: reduce)');
    const onChange = () => setReducedMotion(mq.matches);
    mq.addEventListener?.('change', onChange);
    return () => mq.removeEventListener?.('change', onChange);
  }, []);

  // Body scroll lock while Biometric Analytics window is mounted
  useEffect(() => {
    const prevOverflow = document.body.style.overflow;
    document.body.style.overflow = 'hidden';
    return () => {
      document.body.style.overflow = prevOverflow;
    };
  }, []);

  // Single shared requestAnimationFrame loop while open and visible
  useEffect(() => {
    let active = true;
    const subscribers = frameSubscribersRef.current;

    const tick = (now) => {
      if (!active || closingRef.current) return;
      if (document.visibilityState === 'visible') {
        subscribers.forEach((cb) => {
          try {
            cb(now);
          } catch {
            // Keep individual chart frame errors isolated
          }
        });
      }
      sharedRafRef.current = window.requestAnimationFrame(tick);
    };

    sharedRafRef.current = window.requestAnimationFrame(tick);
    return () => {
      active = false;
      if (sharedRafRef.current) {
        window.cancelAnimationFrame(sharedRafRef.current);
        sharedRafRef.current = 0;
      }
      subscribers.clear();
    };
  }, []);

  // Fetch all 3 server-computed panels in parallel via Promise.all; render each on arrival
  useEffect(() => {
    const controller = new AbortController();
    const sig = { signal: controller.signal };

    const p1 = authApi
      .getAnalyticsPerformance(sig)
      .then((res) => {
        if (!controller.signal.aborted) setPerfState({ loading: false, data: res });
      })
      .catch(() => {
        if (!controller.signal.aborted) {
          setPerfState({
            loading: false,
            data: {
              has_data: false,
              emptyMessage: 'Unable to load performance metrics right now.',
            },
          });
        }
      });

    const p2 = authApi
      .getAnalyticsKeystrokeId(sig)
      .then((res) => {
        if (!controller.signal.aborted) setIdState({ loading: false, data: res });
      })
      .catch(() => {
        if (!controller.signal.aborted) {
          setIdState({
            loading: false,
            data: {
              has_data: false,
              emptyMessage: 'Unable to load Keystroke ID fingerprint right now.',
            },
          });
        }
      });

    const p3 = authApi
      .getAnalyticsTrend(sig)
      .then((res) => {
        if (!controller.signal.aborted) setTrendState({ loading: false, data: res });
      })
      .catch(() => {
        if (!controller.signal.aborted) {
          setTrendState({
            loading: false,
            data: {
              has_data: false,
              emptyMessage: 'Unable to load speed trend right now.',
            },
          });
        }
      });

    Promise.all([p1, p2, p3]);
    return () => controller.abort();
  }, []);

  // GSAP Opening Entrance Animation + 60ms Panel Stagger
  useEffect(() => {
    const card = modalRef.current;
    const grid = gridRef.current;
    if (!card) return undefined;

    const panels = grid ? Array.from(grid.children) : [];
    const ctx = gsap.context(() => {
      if (reducedMotion) {
        gsap.fromTo(card, { opacity: 0 }, { opacity: 1, duration: 0.16, ease: 'power1.out' });
        return;
      }

      gsap.fromTo(
        card,
        {
          opacity: 0,
          scale: 0.96,
          rotateX: 5,
          transformPerspective: 1000,
        },
        {
          opacity: 1,
          scale: 1,
          rotateX: 0,
          duration: 0.45,
          ease: 'expo.out',
          clearProps: 'willChange',
        }
      );

      if (panels.length) {
        gsap.fromTo(
          panels,
          { opacity: 0, y: 12, scale: 0.985 },
          {
            opacity: 1,
            y: 0,
            scale: 1,
            duration: 0.36,
            stagger: 0.06,
            delay: 0.08,
            ease: 'expo.out',
            clearProps: 'willChange',
          }
        );
      }
    }, modalRef);

    return () => ctx.revert();
  }, [reducedMotion]);

  const handleClose = useCallback(() => {
    if (closingRef.current) return;
    closingRef.current = true;
    if (sharedRafRef.current) {
      window.cancelAnimationFrame(sharedRafRef.current);
      sharedRafRef.current = 0;
    }

    const card = modalRef.current;
    if (!card) {
      onClose?.();
      return;
    }

    if (reducedMotion) {
      gsap.to(card, {
        opacity: 0,
        duration: 0.14,
        ease: 'power1.in',
        onComplete: () => onClose?.(),
      });
      return;
    }

    gsap.to(card, {
      opacity: 0,
      scale: 0.96,
      rotateX: 5,
      transformPerspective: 1000,
      duration: 0.28,
      ease: 'expo.in',
      onComplete: () => onClose?.(),
    });
  }, [onClose, reducedMotion]);

  // Escape key dismissal
  useEffect(() => {
    const onKeyDown = (e) => {
      if (e.key === 'Escape') {
        handleClose();
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [handleClose]);

  if (typeof document === 'undefined') return null;

  return createPortal(
    <div
      role="dialog"
      aria-modal="true"
      aria-label="Biometric Analytics"
      onClick={(e) => {
        if (e.target === e.currentTarget) {
          handleClose();
        }
      }}
      className="fixed inset-0 z-[100] flex items-center justify-center bg-[#07050D]/80 p-2 sm:p-5"
    >
      {/* Single outer glass modal carrying backdrop-filter */}
      <div
        ref={modalRef}
        className="glass glass-strong flex h-[calc(100dvh-1rem)] max-h-[calc(100dvh-1rem)] w-full max-w-6xl flex-col overflow-hidden p-4 sm:h-auto sm:max-h-[90dvh] sm:p-6"
        style={{ willChange: 'transform, opacity' }}
      >
        <div className="mb-4 flex shrink-0 items-center justify-between gap-3 border-b border-white/10 pb-3.5">
          <div className="flex items-center gap-2.5">
            <span className="flex h-9 w-9 items-center justify-center rounded-xl border border-[#B9A7E8]/40 bg-[#6B4FBB]/30">
              <Activity className="h-4 w-4 text-[#DCD3FA]" aria-hidden="true" />
            </span>
            <div>
              <p className="text-[10px] font-semibold tracking-[0.18em] text-[#B9A7E8] uppercase">
                MFBAS Live Telemetry
              </p>
              <h2 className="font-heading text-lg font-bold tracking-wide text-[#F5F3FA] sm:text-xl">
                BIOMETRIC ANALYTICS
              </h2>
            </div>
          </div>

          <button
            type="button"
            onClick={handleClose}
            aria-label="Close Biometric Analytics"
            className="glass-pill inline-flex h-9 w-9 items-center justify-center text-[#B9A7E8] hover:border-[#B9A7E8]/55 hover:text-[#F5F3FA]"
          >
            <X className="h-4 w-4" aria-hidden="true" />
          </button>
        </div>

        {/* Responsive 2x2 Grid (Desktop) / Stacked (Mobile & Tablet) */}
        <div
          ref={gridRef}
          className="grid flex-1 grid-cols-1 gap-4 overflow-y-auto pr-0.5 lg:grid-cols-2"
        >
          <div className="min-w-0">
            <PerformancePanel
              data={perfState.data}
              loading={perfState.loading}
              subscribeFrame={subscribeFrame}
              reducedMotion={reducedMotion}
            />
          </div>
          <div className="min-w-0">
            <KeystrokeGraphPanel
              subscribeFrame={subscribeFrame}
              reducedMotion={reducedMotion}
            />
          </div>
          <div className="min-w-0">
            <KeystrokeIdPanel
              data={idState.data}
              loading={idState.loading}
              subscribeFrame={subscribeFrame}
              reducedMotion={reducedMotion}
            />
          </div>
          <div className="min-w-0">
            <TrendPanel
              data={trendState.data}
              loading={trendState.loading}
              subscribeFrame={subscribeFrame}
              reducedMotion={reducedMotion}
            />
          </div>
        </div>
      </div>
    </div>,
    document.body
  );
}
