import { memo, useEffect, useRef } from 'react';
import gsap from 'gsap';
import useIsMobile from '../hooks/useIsMobile';

/**
 * Zero-State Custom Glass Cursor (Desktop Only)
 * Driven strictly via refs + GSAP quickTo (no React state updates on movement).
 * Hidden automatically on touch devices (hover: none) and reduced-motion.
 */
const CustomCursor = memo(function CustomCursor() {
  const { isTouch, isMobile, prefersReducedMotion } = useIsMobile();
  const rootRef = useRef(null);
  const dotRef = useRef(null);
  const ringRef = useRef(null);
  const circleRef = useRef(null);
  const labelRef = useRef(null);

  const disabled = isTouch || isMobile || prefersReducedMotion;

  useEffect(() => {
    if (disabled || typeof window === 'undefined') {
      document.body.classList.remove('custom-cursor-enabled');
      return undefined;
    }

    document.body.classList.add('custom-cursor-enabled');

    const dot = dotRef.current;
    const ring = ringRef.current;
    const circle = circleRef.current;
    const labelEl = labelRef.current;
    const root = rootRef.current;
    if (!dot || !ring || !circle || !labelEl || !root) return undefined;

    const dotX = gsap.quickTo(dot, 'x', { duration: 0.14, ease: 'power3.out' });
    const dotY = gsap.quickTo(dot, 'y', { duration: 0.14, ease: 'power3.out' });
    const ringX = gsap.quickTo(ring, 'x', { duration: 0.28, ease: 'power3.out' });
    const ringY = gsap.quickTo(ring, 'y', { duration: 0.28, ease: 'power3.out' });
    const scaleXTo = gsap.quickTo(circle, 'scaleX', { duration: 0.22, ease: 'expo.out' });
    const scaleYTo = gsap.quickTo(circle, 'scaleY', { duration: 0.22, ease: 'expo.out' });

    let currentLabel = '';
    let isVisible = false;

    const detectMode = (node) => {
      if (!(node instanceof Element)) return '';
      const explicit = node.closest('[data-cursor]');
      if (explicit) return explicit.getAttribute('data-cursor') || '';
      if (node.closest('.glass-key, input[type="text"], textarea')) return 'Type';
      if (node.closest('button, a, select, [role="button"]')) return 'Click';
      if (node.closest('[data-glass="window"]')) return 'View';
      return '';
    };

    const handlePointerMove = (event) => {
      if (event.pointerType === 'touch') return;
      if (!isVisible) {
        isVisible = true;
        root.style.opacity = '1';
      }

      dotX(event.clientX);
      dotY(event.clientY);
      ringX(event.clientX);
      ringY(event.clientY);

      const nextLabel = detectMode(event.target);
      if (nextLabel !== currentLabel) {
        currentLabel = nextLabel;
        labelEl.textContent = nextLabel;
        const targetScale = nextLabel ? 2.2 : 1;
        scaleXTo(targetScale);
        scaleYTo(targetScale);
        ring.style.opacity = nextLabel ? '0.45' : '0.85';
      }
    };

    const handlePointerLeave = () => {
      isVisible = false;
      root.style.opacity = '0';
    };

    window.addEventListener('pointermove', handlePointerMove, { passive: true });
    document.addEventListener('pointerleave', handlePointerLeave, { passive: true });

    return () => {
      window.removeEventListener('pointermove', handlePointerMove);
      document.removeEventListener('pointerleave', handlePointerLeave);
      document.body.classList.remove('custom-cursor-enabled');
    };
  }, [disabled]);

  if (disabled) return null;

  return (
    <div
      ref={rootRef}
      aria-hidden="true"
      className="pointer-events-none fixed inset-0 z-[9999] opacity-0 transition-opacity duration-200"
    >
      {/* Trailing ring */}
      <div
        ref={ringRef}
        className="fixed left-0 top-0 -ml-[18px] -mt-[18px] h-9 w-9 rounded-full border border-[#B9A7E8]/30 transition-opacity duration-200"
      />

      {/* Main glass circle + micro label (no backdrop-filter on cursor to save GPU pass) */}
      <div
        ref={dotRef}
        className="fixed left-0 top-0 -ml-[11px] -mt-[11px] flex h-[22px] w-[22px] items-center justify-center"
      >
        <div
          ref={circleRef}
          className="flex h-full w-full items-center justify-center rounded-full border border-[#F5F3FA]/45"
          style={{
            background:
              'radial-gradient(circle at 35% 35%, rgba(245, 243, 250, 0.35), rgba(107, 79, 187, 0.18))',
          }}
        >
          <span
            ref={labelRef}
            className="select-none font-heading font-semibold uppercase tracking-[0.06em] text-[#F5F3FA]"
            style={{ fontSize: '4.5px', lineHeight: 1 }}
          />
        </div>
      </div>
    </div>
  );
});

export default CustomCursor;
