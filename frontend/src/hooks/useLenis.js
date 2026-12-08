import { useCallback, useEffect, useRef } from 'react';
import Lenis from 'lenis';
import gsap from 'gsap';
import { ScrollTrigger } from 'gsap/ScrollTrigger';

gsap.registerPlugin(ScrollTrigger);

/**
 * Single-RAF Smooth Scroll Controller
 * - Desktop: Lenis driven strictly by gsap.ticker with lagSmoothing(0)
 * - Touch devices & reduced-motion: Lenis disabled for instant native scrolling
 */
export function useLenis({ disabled = false } = {}) {
  const lenisRef = useRef(null);

  useEffect(() => {
    if (disabled || typeof window === 'undefined') {
      ScrollTrigger.refresh();
      return undefined;
    }

    const lenis = new Lenis({
      duration: 1.05,
      easing: (t) => Math.min(1, 1.001 - Math.pow(2, -10 * t)),
      smoothWheel: true,
      wheelMultiplier: 0.95,
    });

    lenisRef.current = lenis;
    lenis.on('scroll', ScrollTrigger.update);

    const tick = (time) => {
      lenis.raf(time * 1000);
    };

    gsap.ticker.add(tick);
    gsap.ticker.lagSmoothing(0);

    return () => {
      gsap.ticker.remove(tick);
      lenis.off('scroll', ScrollTrigger.update);
      lenis.destroy();
      lenisRef.current = null;
    };
  }, [disabled]);

  const scrollTo = useCallback((target, options = {}) => {
    if (lenisRef.current) {
      lenisRef.current.scrollTo(target, {
        offset: -16,
        duration: 1.05,
        ...options,
      });
      return;
    }

    const el = typeof target === 'string' ? document.querySelector(target) : target;
    if (el && typeof el.scrollIntoView === 'function') {
      el.scrollIntoView({ behavior: 'smooth', block: 'start' });
    }
  }, []);

  return { lenisRef, scrollTo };
}

export default useLenis;
