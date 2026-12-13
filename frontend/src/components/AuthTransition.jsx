import { cloneElement, useEffect, useLayoutEffect, useRef, useState } from 'react';
import { AnimatePresence, motion, useReducedMotion } from 'framer-motion';
import { useLocation, useOutlet } from 'react-router-dom';
import gsap from 'gsap';

const ROUTE_ORDER = {
  register: 0,
  login: 1,
  dashboard: 2,
  vault: 3,
  abac: 4,
};

function getRouteRank(pathname) {
  if (pathname.includes('/register')) return ROUTE_ORDER.register;
  if (pathname.includes('/dashboard/abac')) return ROUTE_ORDER.abac;
  if (pathname.includes('/dashboard/vault')) return ROUTE_ORDER.vault;
  if (pathname.includes('/dashboard')) return ROUTE_ORDER.dashboard;
  return ROUTE_ORDER.login;
}

const EXPO_OUT = [0.16, 1, 0.3, 1];

const pageVariants = {
  enter: ({ dir, reduced }) =>
    reduced
      ? { opacity: 0 }
      : {
          opacity: 0,
          x: dir >= 0 ? 38 : -38,
          rotateY: dir >= 0 ? 4 : -4,
          scale: 0.99,
        },
  center: ({ reduced }) =>
    reduced
      ? { opacity: 1, transition: { duration: 0.14 } }
      : {
          opacity: 1,
          x: 0,
          rotateY: 0,
          scale: 1,
          transition: { duration: 0.26, ease: EXPO_OUT },
        },
  exit: ({ dir, reduced }) =>
    reduced
      ? { opacity: 0, transition: { duration: 0.1 } }
      : {
          opacity: 0,
          x: dir >= 0 ? -24 : 24,
          scale: 0.99,
          transition: { duration: 0.18, ease: EXPO_OUT },
        },
};

/**
 * Isolates entering/exiting route outlet snapshot and drives 40ms GSAP staggered entry
 * (transform + opacity only, temporary will-change cleared cleanly, ctx.revert() on unmount).
 */
function RouteSlideSlot({ element, reduced }) {
  const [frozenElement] = useState(() => (element ? cloneElement(element) : null));
  const slotRef = useRef(null);

  useLayoutEffect(() => {
    const root = slotRef.current;
    if (!root || reduced) return undefined;

    const targets = root.querySelectorAll('form > *, [data-auth-stagger], h1, .glass-tile');
    if (!targets.length) return undefined;

    const ctx = gsap.context(() => {
      gsap.set(targets, { willChange: 'transform, opacity' });
      gsap.fromTo(
        targets,
        { y: 10, opacity: 0 },
        {
          y: 0,
          opacity: 1,
          duration: 0.24,
          stagger: 0.022,
          ease: 'expo.out',
          clearProps: 'transform,opacity,willChange',
        }
      );
    }, root);

    return () => ctx.revert();
  }, [reduced]);

  return (
    <div ref={slotRef} style={{ transformStyle: 'preserve-3d' }}>
      {frozenElement}
    </div>
  );
}

/**
 * Direction-aware 3D page slide & crossfade wrapper for /auth/* routes.
 */
export default function AuthTransition({ onRouteTransition }) {
  const location = useLocation();
  const outlet = useOutlet();
  const reduced = useReducedMotion();

  const rank = getRouteRank(location.pathname);
  const [rankPair, setRankPair] = useState({ prev: rank, curr: rank });
  if (rankPair.curr !== rank) {
    setRankPair({ prev: rankPair.curr, curr: rank });
  }
  const direction = rank >= rankPair.prev ? 1 : -1;

  useEffect(() => {
    if (rankPair.prev !== rankPair.curr) {
      onRouteTransition?.(direction);
    }
  }, [rankPair.prev, rankPair.curr, direction, onRouteTransition]);

  return (
    <AnimatePresence mode="popLayout" initial={false} custom={{ dir: direction, reduced }}>
      <motion.div
        key={location.pathname}
        custom={{ dir: direction, reduced }}
        variants={pageVariants}
        initial="enter"
        animate="center"
        exit="exit"
        style={{ willChange: reduced ? 'opacity' : 'transform, opacity' }}
      >
        <RouteSlideSlot element={outlet} reduced={Boolean(reduced)} />
      </motion.div>
    </AnimatePresence>
  );
}
