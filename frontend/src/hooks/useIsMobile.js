import { useEffect, useState } from 'react';
import {
  QUALITY_PRESETS,
  detectInitialQualityTier,
  probeDeviceFps,
} from '../config/quality';

const MOBILE_QUERY = '(max-width: 767px)';
const HOVER_NONE_QUERY = '(hover: none), (pointer: coarse)';
const REDUCED_MOTION_QUERY = '(prefers-reduced-motion: reduce)';

/**
 * Adaptive device & quality hook.
 * Detects mobile/touch/reduced-motion state, runs a 1-second startup FPS probe,
 * updates --glass-blur CSS variable, and exposes the active quality preset.
 */
export function useIsMobile() {
  const getInitial = () => {
    if (typeof window === 'undefined') {
      return {
        isMobile: false,
        isTouch: false,
        prefersReducedMotion: false,
        qualityTier: 'MEDIUM',
      };
    }

    const isMobile = window.matchMedia(MOBILE_QUERY).matches;
    // Allow desktop mouse/trackpad fine-pointer devices even when Windows laptops report maxTouchPoints > 0
    const hasFinePointer = window.matchMedia('(any-hover: hover) and (any-pointer: fine)').matches;
    const isTouch =
      window.matchMedia(HOVER_NONE_QUERY).matches ||
      (!hasFinePointer && navigator.maxTouchPoints > 0);
    const prefersReducedMotion = window.matchMedia(REDUCED_MOTION_QUERY).matches;
    const qualityTier = detectInitialQualityTier();

    return {
      isMobile,
      isTouch,
      prefersReducedMotion,
      qualityTier,
    };
  };

  const [state, setState] = useState(getInitial);

  useEffect(() => {
    if (typeof window === 'undefined') return undefined;

    const mqMobile = window.matchMedia(MOBILE_QUERY);
    const mqHover = window.matchMedia(HOVER_NONE_QUERY);
    const mqFine = window.matchMedia('(any-hover: hover) and (any-pointer: fine)');
    const mqMotion = window.matchMedia(REDUCED_MOTION_QUERY);

    const syncMedia = () => {
      setState((prev) => ({
        ...prev,
        isMobile: mqMobile.matches,
        isTouch: mqHover.matches || (!mqFine.matches && navigator.maxTouchPoints > 0),
        prefersReducedMotion: mqMotion.matches,
      }));
    };

    mqMobile.addEventListener('change', syncMedia);
    mqHover.addEventListener('change', syncMedia);
    mqFine.addEventListener('change', syncMedia);
    mqMotion.addEventListener('change', syncMedia);

    // Non-blocking 1s FPS probe to automatically step down quality if needed
    const stopProbe = probeDeviceFps(state.qualityTier, (nextTier) => {
      setState((prev) => ({ ...prev, qualityTier: nextTier }));
    });

    return () => {
      stopProbe();
      mqMobile.removeEventListener('change', syncMedia);
      mqHover.removeEventListener('change', syncMedia);
      mqFine.removeEventListener('change', syncMedia);
      mqMotion.removeEventListener('change', syncMedia);
    };
  }, [state.qualityTier]);

  const quality = QUALITY_PRESETS[state.qualityTier] || QUALITY_PRESETS.MEDIUM;

  // Keep CSS --glass-blur in sync with active quality preset (max 12px desktop, 6px mobile)
  useEffect(() => {
    if (typeof document === 'undefined') return;
    const blur = state.isMobile ? 6 : quality.blurPx;
    document.documentElement.style.setProperty('--glass-blur', `${blur}px`);
  }, [quality.blurPx, state.isMobile]);

  return {
    ...state,
    quality,
    dpr: state.isMobile ? 1 : quality.dpr,
  };
}

export default useIsMobile;
