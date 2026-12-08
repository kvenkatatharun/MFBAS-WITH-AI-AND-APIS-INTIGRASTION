import { memo, useEffect, useRef } from 'react';
import gsap from 'gsap';
import { ScrollTrigger } from 'gsap/ScrollTrigger';
import { Shield } from 'lucide-react';

gsap.registerPlugin(ScrollTrigger);

const NAV_ITEMS = [
  { id: 'hero', label: 'Overview' },
  { id: 'keystroke', label: 'Keystroke' },
  { id: 'abac', label: 'ABAC' },
  { id: 'risk', label: 'AI & Malware' },
];

/**
 * Top Glass Nav & Scroll Progress Bar
 * - Progress bar scaleX driven directly by GSAP ScrollTrigger (zero React scroll state)
 * - Small nav pills use lightweight .glass-pill without backdrop-filter
 */
const ScrollProgress = memo(function ScrollProgress({ activeSection, onNavigate }) {
  const barRef = useRef(null);

  useEffect(() => {
    const bar = barRef.current;
    if (!bar) return undefined;

    const ctx = gsap.context(() => {
      gsap.fromTo(
        bar,
        { scaleX: 0 },
        {
          scaleX: 1,
          ease: 'none',
          scrollTrigger: {
            trigger: document.documentElement,
            start: 'top top',
            end: 'bottom bottom',
            scrub: true,
          },
        }
      );
    });

    return () => ctx.revert();
  }, []);

  return (
    <header className="pointer-events-none fixed inset-x-0 top-0 z-40 px-3 pt-3 sm:px-6 sm:pt-4">
      <div
        aria-hidden="true"
        className="mx-auto mb-2.5 h-[3px] w-full max-w-[1240px] overflow-hidden rounded-full bg-white/10"
      >
        <div
          ref={barRef}
          className="h-full w-full origin-left rounded-full"
          style={{
            transform: 'scaleX(0)',
            background: 'linear-gradient(90deg, #6B4FBB 0%, #B9A7E8 65%, #F5F3FA 100%)',
          }}
        />
      </div>

      <nav
        aria-label="Primary MFBAS navigation"
        className="glass glass-strong pointer-events-auto mx-auto flex max-w-[1240px] items-center justify-between rounded-full px-3.5 py-2 sm:px-5"
      >
        <a
          href="#hero"
          onClick={(e) => {
            e.preventDefault();
            onNavigate?.('#hero');
          }}
          data-cursor="Click"
          className="flex items-center gap-2 rounded-full px-2 py-1 text-sm font-semibold tracking-wider text-[#F5F3FA] transition-opacity hover:opacity-90"
        >
          <span className="glass-pill flex h-7 w-7 items-center justify-center rounded-full">
            <Shield className="h-3.5 w-3.5 text-[#B9A7E8]" aria-hidden="true" />
          </span>
          <span className="font-heading text-xs font-bold tracking-[0.18em] sm:text-sm">
            MFBAS
          </span>
        </a>

        <div className="flex items-center gap-1 sm:gap-2">
          {NAV_ITEMS.map((item) => {
            const isActive = activeSection === item.id;
            return (
              <button
                key={item.id}
                type="button"
                data-cursor="Click"
                onClick={() => onNavigate?.(`#${item.id}`)}
                aria-current={isActive ? 'page' : undefined}
                className={`rounded-full px-2.5 py-1.5 text-[11px] font-medium transition-colors duration-200 sm:px-3.5 sm:text-xs ${
                  isActive
                    ? 'glass-pill border-[#B9A7E8]/50 bg-[#6B4FBB]/45 text-[#F5F3FA]'
                    : 'text-[#B9A7E8]/80 hover:bg-white/10 hover:text-[#F5F3FA]'
                }`}
              >
                {item.label}
              </button>
            );
          })}
        </div>
      </nav>
    </header>
  );
});

export default ScrollProgress;
