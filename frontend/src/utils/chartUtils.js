/**
 * Shared HiDPI Canvas & Biometric Chart Rendering Utilities
 * - Caps devicePixelRatio at 2 for sharp rendering without frame drops
 * - Uses ResizeObserver cleanly and never creates orphan rAF loops
 * - Muted purple/white/black/rose/sky palette (no neon)
 */

export const ANALYTICS_COLORS = {
  hold: '#B9A7E8', // Soft Lavender
  press: '#D58BA8', // Muted Rose
  release: '#8FB8DE', // Pale Sky
  excellent: '#6B4FBB',
  good: '#957CE0',
  average: '#C2B1EE',
  poor: '#C4738E',
  bandFill: 'rgba(107, 79, 187, 0.18)',
  graceFill: 'rgba(185, 167, 232, 0.08)',
  grid: 'rgba(185, 167, 232, 0.11)',
  axisText: 'rgba(220, 211, 250, 0.68)',
};

/**
 * Configures a canvas backing buffer for crisp HiDPI rendering (DPR <= 2).
 * Returns logical CSS width and height in pixels.
 */
export function fitCanvasToContainer(canvas) {
  if (!canvas || !canvas.parentElement) return { width: 0, height: 0, dpr: 1 };
  const rect = canvas.parentElement.getBoundingClientRect();
  const width = Math.max(120, Math.floor(rect.width));
  const height = Math.max(100, Math.floor(rect.height));
  const dpr = Math.min(2, window.devicePixelRatio || 1);

  const targetW = Math.floor(width * dpr);
  const targetH = Math.floor(height * dpr);
  if (canvas.width !== targetW || canvas.height !== targetH) {
    canvas.width = targetW;
    canvas.height = targetH;
  }
  const ctx = canvas.getContext('2d');
  if (ctx) {
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  }
  return { width, height, dpr, ctx };
}

/**
 * Draws smooth quadratic spline segments through valid (x, y) coordinates.
 * Null/undefined entries break segments cleanly so untyped slots are skipped.
 */
export function drawSmoothSeries(ctx, pts, { strokeStyle, lineWidth = 2, alpha = 1 } = {}) {
  if (!ctx || !pts.length) return;
  ctx.save();
  ctx.globalAlpha = alpha;
  ctx.strokeStyle = strokeStyle;
  ctx.lineWidth = lineWidth;
  ctx.lineCap = 'round';
  ctx.lineJoin = 'round';

  let segment = [];
  const flushSegment = () => {
    if (segment.length < 1) {
      segment = [];
      return;
    }
    ctx.beginPath();
    ctx.moveTo(segment[0].x, segment[0].y);
    if (segment.length === 1) {
      ctx.lineTo(segment[0].x + 0.5, segment[0].y);
    } else if (segment.length === 2) {
      ctx.lineTo(segment[1].x, segment[1].y);
    } else {
      for (let i = 1; i < segment.length - 1; i += 1) {
        const xc = (segment[i].x + segment[i + 1].x) * 0.5;
        const yc = (segment[i].y + segment[i + 1].y) * 0.5;
        ctx.quadraticCurveTo(segment[i].x, segment[i].y, xc, yc);
      }
      const last = segment[segment.length - 1];
      ctx.lineTo(last.x, last.y);
    }
    ctx.stroke();
    segment = [];
  };

  for (let i = 0; i < pts.length; i += 1) {
    const p = pts[i];
    if (p && Number.isFinite(p.x) && Number.isFinite(p.y)) {
      segment.push(p);
    } else {
      flushSegment();
    }
  }
  flushSegment();
  ctx.restore();
}

/**
 * Attaches a ResizeObserver to canvas container safely; invokes callback via rAF once per resize.
 */
export function observeCanvasSize(canvas, onResize) {
  if (!canvas || !canvas.parentElement || typeof ResizeObserver !== 'function') {
    return () => {};
  }
  let rafId = 0;
  const ro = new ResizeObserver(() => {
    if (rafId) return;
    rafId = window.requestAnimationFrame(() => {
      rafId = 0;
      onResize();
    });
  });
  ro.observe(canvas.parentElement);
  return () => {
    if (rafId) window.cancelAnimationFrame(rafId);
    ro.disconnect();
  };
}
