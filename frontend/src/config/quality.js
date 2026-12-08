/**
 * Adaptive Quality Configuration & 1-Second FPS Probe
 * Automatically selects HIGH, MEDIUM, or LOW preset based on device hardware,
 * screen size, reduced-motion preference, and live frame timing.
 */
export const QUALITY_PRESETS = {
  HIGH: {
    tier: 'HIGH',
    waveSegments: 64,
    particleCount: 360,
    dpr: [1, 1.5],
    blurPx: 12,
    propCount: 5,
    antialias: true,
    enableTilt: true,
  },
  MEDIUM: {
    tier: 'MEDIUM',
    waveSegments: 48,
    particleCount: 220,
    dpr: [1, 1.25],
    blurPx: 9,
    propCount: 3,
    antialias: false,
    enableTilt: true,
  },
  LOW: {
    tier: 'LOW',
    waveSegments: 32,
    particleCount: 120,
    dpr: 1,
    blurPx: 6,
    propCount: 2,
    antialias: false,
    enableTilt: false,
  },
};

/**
 * Synchronous startup device tier detection (zero layout reflow).
 */
export function detectInitialQualityTier() {
  if (typeof window === 'undefined') return 'MEDIUM';

  const reducedMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  const isTouch =
    window.matchMedia('(hover: none), (pointer: coarse)').matches ||
    navigator.maxTouchPoints > 0;
  const width = window.innerWidth || 1280;
  const cores = navigator.hardwareConcurrency || 4;
  const memory = navigator.deviceMemory || 4;

  if (reducedMotion || width < 768 || (isTouch && cores <= 4) || memory <= 2) {
    return 'LOW';
  }

  if (cores <= 4 || memory <= 4 || width < 1080 || isTouch) {
    return 'MEDIUM';
  }

  return 'HIGH';
}

/**
 * Measures actual display FPS over ~1 second after first paint without blocking UI.
 * Invokes `onDowngrade` if average FPS drops below 44fps.
 */
export function probeDeviceFps(currentTier, onDowngrade) {
  if (typeof window === 'undefined' || currentTier === 'LOW') return () => {};

  let rafId = 0;
  let frames = 0;
  let start = 0;

  const sample = (now) => {
    if (!start) start = now;
    frames += 1;
    const elapsed = now - start;

    if (elapsed >= 1000) {
      const fps = (frames * 1000) / elapsed;
      if (fps < 44) {
        onDowngrade?.(currentTier === 'HIGH' ? 'MEDIUM' : 'LOW', Math.round(fps));
      }
      return;
    }

    rafId = window.requestAnimationFrame(sample);
  };

  rafId = window.requestAnimationFrame(sample);
  return () => window.cancelAnimationFrame(rafId);
}

/**
 * Checks whether a WebGL rendering context can be created synchronously.
 */
export function hasWebGLSupport() {
  if (typeof window === 'undefined') return true;
  try {
    const canvas = document.createElement('canvas');
    return Boolean(
      window.WebGLRenderingContext &&
        (canvas.getContext('webgl2') ||
          canvas.getContext('webgl') ||
          canvas.getContext('experimental-webgl'))
    );
  } catch {
    return false;
  }
}
