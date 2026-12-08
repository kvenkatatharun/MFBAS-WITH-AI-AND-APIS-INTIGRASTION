import { memo, useEffect, useRef } from 'react';
import { AnimatePresence, motion } from 'framer-motion';
import gsap from 'gsap';
import { ArrowRight, Keyboard, Radar, ShieldCheck } from 'lucide-react';
import useIsMobile from '../hooks/useIsMobile';

const SECTION_CTA_MAP = {
  hero: {
    label: 'Get Started',
    icon: ArrowRight,
    aria: 'Get Started — explore Keystroke Authentication',
  },
  keystroke: {
    label: 'Try Typing Demo',
    icon: Keyboard,
    aria: 'Try Typing Demo — test live keystroke capture',
  },
  abac: {
    label: 'View Policies',
    icon: ShieldCheck,
    aria: 'View Policies — jump to interactive ABAC simulator',
  },
  risk: {
    label: 'Scan Now',
    icon: Radar,
    aria: 'Scan Now — run AI risk and malware scanner',
  },
};

/**
 * Fixed Morphing Magnetic CTA Button
 * - Uses GSAP quickTo + RAF-throttled pointermove for zero-render magnetic pull
 * - Framer Motion used strictly for morphing label transition and hover spring
 */
const GetStartedButton = memo(function GetStartedButton({
  activeSection = 'hero',
  onAction,
}) {
  const buttonRef = useRef(null);
  const { isTouch, isMobile, prefersReducedMotion } = useIsMobile();

  const config = SECTION_CTA_MAP[activeSection] || SECTION_CTA_MAP.hero;
  const Icon = config.icon;

  useEffect(() => {
    const el = buttonRef.current;
    if (!el || isTouch || isMobile || prefersReducedMotion) return undefined;

    const xTo = gsap.quickTo(el, 'x', { duration: 0.28, ease: 'power3.out' });
    const yTo = gsap.quickTo(el, 'y', { duration: 0.28, ease: 'power3.out' });
    let rafId = 0;
    let lastX = 0;
    let lastY = 0;

    const updateMagnet = () => {
      rafId = 0;
      const rect = el.getBoundingClientRect();
      const dx = lastX - (rect.left + rect.width * 0.5);
      const dy = lastY - (rect.top + rect.height * 0.5);
      const dist = Math.hypot(dx, dy);

      if (dist < 115) {
        const pull = (1 - dist / 115) * 0.3;
        xTo(Math.max(-14, Math.min(14, dx * pull)));
        yTo(Math.max(-14, Math.min(14, dy * pull)));
      } else {
        xTo(0);
        yTo(0);
      }
    };

    const handleMove = (event) => {
      if (event.pointerType === 'touch') return;
      lastX = event.clientX;
      lastY = event.clientY;
      if (!rafId) {
        rafId = window.requestAnimationFrame(updateMagnet);
      }
    };

    const handleLeave = () => {
      xTo(0);
      yTo(0);
    };

    window.addEventListener('pointermove', handleMove, { passive: true });
    document.addEventListener('pointerleave', handleLeave, { passive: true });

    return () => {
      if (rafId) window.cancelAnimationFrame(rafId);
      window.removeEventListener('pointermove', handleMove);
      document.removeEventListener('pointerleave', handleLeave);
    };
  }, [isMobile, isTouch, prefersReducedMotion]);

  return (
    <div className="pointer-events-none fixed inset-x-0 bottom-5 z-50 flex justify-center px-4 md:inset-x-auto md:bottom-7 md:right-7 md:justify-end md:px-0">
      <motion.button
        ref={buttonRef}
        type="button"
        data-cursor="Click"
        aria-label={config.aria}
        onClick={() => onAction?.(activeSection)}
        whileHover={prefersReducedMotion ? undefined : { scale: 1.04 }}
        whileTap={prefersReducedMotion ? undefined : { scale: 0.97 }}
        transition={{ type: 'spring', stiffness: 360, damping: 24 }}
        className="glass glass-strong glass-pill glass-pill-blur pointer-events-auto flex min-w-[178px] items-center justify-center gap-2.5 px-5 py-3 text-sm font-semibold tracking-wide text-[#F5F3FA]"
      >
        <span
          aria-hidden="true"
          className="h-2 w-2 rounded-full bg-[#B9A7E8]"
        />

        <AnimatePresence mode="wait" initial={false}>
          <motion.span
            key={activeSection}
            initial={prefersReducedMotion ? false : { opacity: 0, y: 6 }}
            animate={{ opacity: 1, y: 0 }}
            exit={prefersReducedMotion ? undefined : { opacity: 0, y: -6 }}
            transition={{ duration: 0.2, ease: 'easeOut' }}
            className="flex items-center gap-2 whitespace-nowrap font-heading text-xs uppercase tracking-[0.09em] sm:text-[13px]"
          >
            <span>{config.label}</span>
            <Icon className="h-4 w-4 text-[#B9A7E8]" aria-hidden="true" />
          </motion.span>
        </AnimatePresence>
      </motion.button>
    </div>
  );
});

export default GetStartedButton;
