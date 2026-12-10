import { useEffect, useRef } from 'react';
import gsap from 'gsap';

/**
 * Global Delegated Pointer & Glass Window Interaction Controller
 * - Uses ONE passive pointermove listener + requestAnimationFrame throttle
 * - Zero per-card DOM listeners: delegates via target.closest('[data-glass="window"]')
 * - Updates spotlight (--mx, --my), GSAP quickTo tilt/scale/z only on hovered card
 * - Adds will-change: transform on hover enter and clears it on hover leave
 * - Skips all hover logic on touch devices (matchMedia('(hover: none)'))
 */
export function useMouse({ disabled = false } = {}) {
  const mouseRef = useRef({
    x: typeof window !== 'undefined' ? window.innerWidth * 0.5 : 0,
    y: typeof window !== 'undefined' ? window.innerHeight * 0.5 : 0,
    nx: 0,
    ny: 0,
    active: false,
    target: null,
  });

  useEffect(() => {
    if (typeof window === 'undefined') return undefined;

    const hoverNone = window.matchMedia('(hover: none)').matches;
    if (disabled || hoverNone) return undefined;

    const setterCache = new WeakMap();
    let activeCard = null;
    let rafId = 0;
    let dirty = false;

    const getCardSetters = (el) => {
      let cached = setterCache.get(el);
      if (!cached) {
        gsap.set(el, { transformPerspective: 1000, force3D: true });
        cached = {
          scaleX: gsap.quickTo(el, 'scaleX', { duration: 0.25, ease: 'expo.out' }),
          scaleY: gsap.quickTo(el, 'scaleY', { duration: 0.25, ease: 'expo.out' }),
          z: gsap.quickTo(el, 'z', { duration: 0.25, ease: 'expo.out' }),
          rx: gsap.quickTo(el, 'rotationX', { duration: 0.25, ease: 'power3.out' }),
          ry: gsap.quickTo(el, 'rotationY', { duration: 0.25, ease: 'power3.out' }),
        };
        setterCache.set(el, cached);
      }
      return cached;
    };

    const clearFocusedCard = (el) => {
      if (!el) return;
      el.classList.remove('is-glass-focused');
      document.querySelectorAll('.is-glass-ancestor, .is-glass-descendant').forEach((n) => {
        n.classList.remove('is-glass-ancestor', 'is-glass-descendant');
      });
      document.body.classList.remove('glass-focus-active');

      const s = getCardSetters(el);
      s.scaleX(1);
      s.scaleY(1);
      s.z(0);
      s.rx(0);
      s.ry(0);

      // Remove will-change after return animation completes
      window.setTimeout(() => {
        if (activeCard !== el) {
          el.style.willChange = 'auto';
        }
      }, 320);
    };

    const markHierarchy = (el) => {
      el.classList.add('is-glass-focused');
      document.body.classList.add('glass-focus-active');

      let parent = el.parentElement?.closest('[data-glass="window"]');
      while (parent) {
        parent.classList.add('is-glass-ancestor');
        parent = parent.parentElement?.closest('[data-glass="window"]');
      }
    };

    const processFrame = () => {
      rafId = 0;
      if (!dirty) return;
      dirty = false;

      const { x, y, target } = mouseRef.current;
      const nextCard =
        target instanceof Element ? target.closest('[data-glass="window"]') : null;

      if (nextCard !== activeCard) {
        if (activeCard) clearFocusedCard(activeCard);
        activeCard = nextCard;
        if (activeCard) {
          activeCard.style.willChange = 'transform';
          markHierarchy(activeCard);
          const hoverScale = Number(activeCard.dataset.hoverScale || 1.04);
          const s = getCardSetters(activeCard);
          s.scaleX(hoverScale);
          s.scaleY(hoverScale);
          s.z(22);
        }
      }

      if (activeCard) {
        const rect = activeCard.getBoundingClientRect();
        if (rect.width > 0 && rect.height > 0) {
          const lx = x - rect.left;
          const ly = y - rect.top;
          activeCard.style.setProperty('--mx', `${lx.toFixed(0)}px`);
          activeCard.style.setProperty('--my', `${ly.toFixed(0)}px`);

          const maxTilt = Number(activeCard.dataset.maxTilt ?? 7);
          if (maxTilt > 0) {
            const nx = (lx / rect.width - 0.5) * 2;
            const ny = (ly / rect.height - 0.5) * 2;
            const s = getCardSetters(activeCard);
            s.ry(Math.max(-maxTilt, Math.min(maxTilt, nx * maxTilt)));
            s.rx(Math.max(-maxTilt, Math.min(maxTilt, -ny * maxTilt)));
          }
        }
      }
    };

    const handlePointerMove = (event) => {
      if (event.pointerType === 'touch') return;
      const w = window.innerWidth || 1;
      const h = window.innerHeight || 1;

      mouseRef.current.x = event.clientX;
      mouseRef.current.y = event.clientY;
      mouseRef.current.nx = (event.clientX / w) * 2 - 1;
      mouseRef.current.ny = -((event.clientY / h) * 2 - 1);
      mouseRef.current.active = true;
      mouseRef.current.target = event.target;

      dirty = true;
      if (!rafId) {
        rafId = window.requestAnimationFrame(processFrame);
      }
    };

    const handlePointerLeave = () => {
      mouseRef.current.active = false;
      mouseRef.current.nx = 0;
      mouseRef.current.ny = 0;
      mouseRef.current.target = null;
      if (activeCard) {
        clearFocusedCard(activeCard);
        activeCard = null;
      }
    };

    window.addEventListener('pointermove', handlePointerMove, { passive: true });
    document.addEventListener('pointerleave', handlePointerLeave, { passive: true });

    return () => {
      if (rafId) window.cancelAnimationFrame(rafId);
      window.removeEventListener('pointermove', handlePointerMove);
      document.removeEventListener('pointerleave', handlePointerLeave);
      if (activeCard) clearFocusedCard(activeCard);
    };
  }, [disabled]);

  return mouseRef;
}

export default useMouse;
