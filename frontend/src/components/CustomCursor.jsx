import { memo, useEffect, useRef } from 'react';
import gsap from 'gsap';
import useIsMobile from '../hooks/useIsMobile';

/**
 * High-Contrast Smooth Glass Custom Cursor (Desktop & Laptop Fine-Pointer Devices)
 * - Uses refs + GSAP quickTo ONLY (zero React re-renders per frame, transform/opacity only)
 * - Supports hybrid touchscreen laptops (works whenever fine mouse/trackpad moves)
 * - Includes center precision dot, magnetic frosted lens with label, trailing halo ring, and click pulse
 */
const CustomCursor = memo(function CustomCursor() {
  const { isTouch, isMobile, prefersReducedMotion } = useIsMobile();
  const rootRef = useRef(null);
  const dotRef = useRef(null);
  const ringRef = useRef(null);
  const circleRef = useRef(null);
  const haloRef = useRef(null);
  const labelRef = useRef(null);
  const pipRef = useRef(null);
  const rippleRef = useRef(null);

  // Only disable completely on small touch screens or reduced-motion; keep fine-pointer desktops active
  const disabled = (isTouch && isMobile) || prefersReducedMotion;

  useEffect(() => {
    if (disabled || typeof window === 'undefined') {
      document.body.classList.remove('custom-cursor-enabled');
      return undefined;
    }

    const dot = dotRef.current;
    const ring = ringRef.current;
    const circle = circleRef.current;
    const halo = haloRef.current;
    const labelEl = labelRef.current;
    const pip = pipRef.current;
    const ripple = rippleRef.current;
    const root = rootRef.current;
    if (!dot || !ring || !circle || !halo || !labelEl || !pip || !ripple || !root) return undefined;

    const dotX = gsap.quickTo(dot, 'x', { duration: 0.08, ease: 'power3.out' });
    const dotY = gsap.quickTo(dot, 'y', { duration: 0.08, ease: 'power3.out' });
    const ringX = gsap.quickTo(ring, 'x', { duration: 0.24, ease: 'power3.out' });
    const ringY = gsap.quickTo(ring, 'y', { duration: 0.24, ease: 'power3.out' });
    const lensScaleX = gsap.quickTo(circle, 'scaleX', { duration: 0.22, ease: 'expo.out' });
    const lensScaleY = gsap.quickTo(circle, 'scaleY', { duration: 0.22, ease: 'expo.out' });
    const haloScaleX = gsap.quickTo(halo, 'scaleX', { duration: 0.28, ease: 'expo.out' });
    const haloScaleY = gsap.quickTo(halo, 'scaleY', { duration: 0.28, ease: 'expo.out' });

    let currentLabel = '';
    let isVisible = false;

    const detectMode = (node) => {
      if (!(node instanceof Element)) return '';
      const explicit = node.closest('[data-cursor]');
      if (explicit) return explicit.getAttribute('data-cursor') || '';
      if (node.closest('.glass-key, input:not([type="file"]):not([type="checkbox"]):not([type="radio"]), textarea')) {
        return 'Type';
      }
      if (node.closest('button, a, select, label[for], [role="button"]')) return 'Click';
      if (node.closest('[data-glass="window"], .glass')) return 'View';
      return '';
    };

    const showCursorAt = (clientX, clientY, target) => {
      if (!isVisible) {
        isVisible = true;
        document.body.classList.add('custom-cursor-enabled');
        root.style.opacity = '1';
      }

      dotX(clientX);
      dotY(clientY);
      ringX(clientX);
      ringY(clientY);

      const nextLabel = detectMode(target);
      if (nextLabel !== currentLabel) {
        currentLabel = nextLabel;
        labelEl.textContent = nextLabel;
        labelEl.style.opacity = nextLabel ? '1' : '0';
        pip.style.opacity = nextLabel ? '0' : '1';

        const targetScale = nextLabel ? 2.15 : 1;
        lensScaleX(targetScale);
        lensScaleY(targetScale);

        haloScaleX(nextLabel ? 1.38 : 1);
        haloScaleY(nextLabel ? 1.38 : 1);
        ring.style.opacity = nextLabel ? '0.68' : '0.95';
      }
    };

    const handlePointerMove = (event) => {
      if (event.pointerType === 'touch') {
        isVisible = false;
        root.style.opacity = '0';
        document.body.classList.remove('custom-cursor-enabled');
        return;
      }
      showCursorAt(event.clientX, event.clientY, event.target);
    };

    const handleMouseMove = (event) => {
      showCursorAt(event.clientX, event.clientY, event.target);
    };

    const handlePointerDown = (event) => {
      if (event.pointerType === 'touch') return;
      lensScaleX(currentLabel ? 1.85 : 0.78);
      lensScaleY(currentLabel ? 1.85 : 0.78);
      haloScaleX(0.84);
      haloScaleY(0.84);

      gsap.fromTo(
        ripple,
        { scaleX: 0.6, scaleY: 0.6, opacity: 0.75 },
        { scaleX: 2.3, scaleY: 2.3, opacity: 0, duration: 0.42, ease: 'expo.out', overwrite: 'auto' }
      );
    };

    const handlePointerUp = (event) => {
      if (event.pointerType === 'touch') return;
      const targetScale = currentLabel ? 2.15 : 1;
      lensScaleX(targetScale);
      lensScaleY(targetScale);
      haloScaleX(currentLabel ? 1.38 : 1);
      haloScaleY(currentLabel ? 1.38 : 1);
    };

    const handlePointerLeave = () => {
      isVisible = false;
      root.style.opacity = '0';
      document.body.classList.remove('custom-cursor-enabled');
    };

    window.addEventListener('pointermove', handlePointerMove, { passive: true });
    window.addEventListener('mousemove', handleMouseMove, { passive: true });
    window.addEventListener('pointerdown', handlePointerDown, { passive: true });
    window.addEventListener('pointerup', handlePointerUp, { passive: true });
    document.addEventListener('mouseleave', handlePointerLeave, { passive: true });
    window.addEventListener('blur', handlePointerLeave);

    return () => {
      window.removeEventListener('pointermove', handlePointerMove);
      window.removeEventListener('mousemove', handleMouseMove);
      window.removeEventListener('pointerdown', handlePointerDown);
      window.removeEventListener('pointerup', handlePointerUp);
      document.removeEventListener('mouseleave', handlePointerLeave);
      window.removeEventListener('blur', handlePointerLeave);
      gsap.killTweensOf([dot, ring, circle, halo, ripple]);
      document.body.classList.remove('custom-cursor-enabled');
    };
  }, [disabled]);

  if (disabled) return null;

  return (
    <div
      ref={rootRef}
      aria-hidden="true"
      className="pointer-events-none fixed inset-0 z-[9999] opacity-0 transition-opacity duration-150"
    >
      {/* Trailing glass aura halo + click ripple (GPU transform & opacity only) */}
      <div
        ref={ringRef}
        className="fixed left-0 top-0 -ml-[21px] -mt-[21px] flex h-[42px] w-[42px] items-center justify-center transition-opacity duration-200"
      >
        <div
          ref={haloRef}
          className="h-full w-full rounded-full border border-[#B9A7E8]/55"
          style={{
            background:
              'radial-gradient(circle, rgba(185, 167, 232, 0.14) 0%, rgba(107, 79, 187, 0.05) 58%, transparent 100%)',
            boxShadow: '0 0 18px rgba(107, 79, 187, 0.28)',
          }}
        />
        <div
          ref={rippleRef}
          className="pointer-events-none absolute inset-0 rounded-full border border-[#F5F3FA]/65 opacity-0"
        />
      </div>

      {/* Main frosted lens + bright center precision core + crisp micro label */}
      <div
        ref={dotRef}
        className="fixed left-0 top-0 -ml-[12px] -mt-[12px] flex h-6 w-6 items-center justify-center"
      >
        <div
          ref={circleRef}
          className="relative flex h-full w-full items-center justify-center rounded-full border border-[#F5F3FA]/70"
          style={{
            background:
              'radial-gradient(circle at 32% 30%, rgba(245, 243, 250, 0.5), rgba(107, 79, 187, 0.34))',
            boxShadow: '0 0 14px rgba(185, 167, 232, 0.42)',
          }}
        >
          <span
            ref={pipRef}
            className="pointer-events-none absolute h-[5px] w-[5px] rounded-full bg-[#F5F3FA] transition-opacity duration-150"
            style={{ boxShadow: '0 0 8px rgba(245, 243, 250, 0.9)' }}
          />
          <span
            ref={labelRef}
            className="relative z-10 select-none font-heading font-semibold uppercase tracking-[0.06em] text-[#07050D] opacity-0 transition-opacity duration-150"
            style={{ fontSize: '5px', lineHeight: 1 }}
          />
        </div>
      </div>
    </div>
  );
});

export default CustomCursor;
