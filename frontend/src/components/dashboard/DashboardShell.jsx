import { useEffect, useRef } from 'react';
import { gsap } from 'gsap';
import { ScrollTrigger } from 'gsap/ScrollTrigger';

/**
 * Shared Centered Dashboard Shell
 * - Uses consistent 8px spacing scale (16px mobile / 24px desktop gaps, max-width 1200px)
 * - Orchestrates GPU-only entrance: top bar slides down; sections rise & fade (50ms stagger, 450ms expo.out)
 * - Degrades cleanly to plain fades under prefers-reduced-motion
 * - Pauses decorative CSS loops and GSAP timelines when browser tab is hidden; cleans up on unmount
 */
export default function DashboardShell({ topBar, children }) {
  const rootRef = useRef(null);

  useEffect(() => {
    const root = rootRef.current;
    if (!root) return undefined;

    const reduced =
      typeof window !== 'undefined' &&
      window.matchMedia?.('(prefers-reduced-motion: reduce)').matches;

    const ctx = gsap.context(() => {
      const topEl = root.querySelector('[data-dash-topbar]');
      const sections = root.querySelectorAll('[data-dash-section]');

      if (reduced) {
        if (topEl) {
          gsap.fromTo(topEl, { opacity: 0 }, { opacity: 1, duration: 0.18, ease: 'power1.out' });
        }
        if (sections.length) {
          gsap.fromTo(
            sections,
            { opacity: 0 },
            { opacity: 1, duration: 0.2, stagger: 0.03, ease: 'power1.out' }
          );
        }
        return;
      }

      if (topEl) {
        gsap.fromTo(
          topEl,
          { y: -14, opacity: 0 },
          { y: 0, opacity: 1, duration: 0.42, ease: 'expo.out', clearProps: 'transform,opacity' }
        );
      }

      if (sections.length) {
        gsap.fromTo(
          sections,
          { y: 16, opacity: 0 },
          {
            y: 0,
            opacity: 1,
            duration: 0.45,
            stagger: 0.05,
            ease: 'expo.out',
            clearProps: 'transform,opacity',
          }
        );
      }
    }, rootRef);

    const onVisibility = () => {
      const hidden = Boolean(document.hidden);
      document.body.classList.toggle('mfbas-tab-hidden', hidden);
      if (hidden) {
        gsap.globalTimeline.pause();
      } else {
        gsap.globalTimeline.resume();
      }
    };

    document.addEventListener('visibilitychange', onVisibility);
    return () => {
      document.removeEventListener('visibilitychange', onVisibility);
      document.body.classList.remove('mfbas-tab-hidden');
      gsap.globalTimeline.resume();
      ctx.revert();
      ScrollTrigger.getAll().forEach((st) => st.kill());
    };
  }, []);

  return (
    <div
      ref={rootRef}
      className="mx-auto flex w-full max-w-[1200px] flex-col gap-4 px-3 pt-2 pb-[calc(5.5rem+env(safe-area-inset-bottom))] sm:px-4 md:gap-6 md:pb-10"
    >
      {topBar}
      <div className="flex flex-col gap-4 md:gap-6">{children}</div>
    </div>
  );
}
