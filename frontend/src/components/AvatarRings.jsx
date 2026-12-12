import { useEffect, useId, useRef, useState } from 'react';

/**
 * 3 Concentric Multi-Color Decorative Animated Rings Around Profile Avatar / Live Selfie Preview
 * - Ring 1 (Inner 1.25x): Soft Lavender Violet (#C4B0FF) dashed arc, clockwise 12s
 * - Ring 2 (Middle 1.45x): Muted Orchid Rose (#E39BB8 -> #B55C84) 70% gradient arc, counter-clockwise 18s
 * - Ring 3 (Outer 1.65x): Pale Ice Sky (#8FB8DE) dotted orbit + 3 tri-color orbiting beads, clockwise 28s
 * - Purely decorative (aria-hidden, pointer-events: none), animates transform & opacity only
 * - Pauses via IntersectionObserver when off-screen or when document.visibilityState === 'hidden'
 */
export default function AvatarRings({
  children,
  status = 'idle', // 'idle' | 'uploading' | 'success' | 'error'
  mode = 'profile', // 'profile' (96px->128px, 1.25/1.45/1.65x) | 'selfie' (compact framing inside video dialog)
  className = '',
}) {
  const hostRef = useRef(null);
  const uid = useId().replace(/:/g, '');
  const [inViewport, setInViewport] = useState(true);
  const [tabVisible, setTabVisible] = useState(() =>
    typeof document === 'undefined' ? true : document.visibilityState === 'visible'
  );

  useEffect(() => {
    const onVisibility = () => {
      setTabVisible(document.visibilityState === 'visible');
    };
    document.addEventListener('visibilitychange', onVisibility);
    return () => document.removeEventListener('visibilitychange', onVisibility);
  }, []);

  useEffect(() => {
    const el = hostRef.current;
    if (!el || typeof IntersectionObserver !== 'function') return undefined;

    const io = new IntersectionObserver(
      (entries) => {
        if (entries[0]) {
          setInViewport(entries[0].isIntersecting);
        }
      },
      { threshold: 0.05 }
    );
    io.observe(el);
    return () => io.disconnect();
  }, []);

  const paused = !inViewport || !tabVisible;
  const isSelfie = mode === 'selfie';
  const isCompact = mode === 'compact';

  const statusClasses = [
    'mfbas-rings-host',
    status === 'uploading' ? 'is-uploading' : '',
    status === 'success' ? 'is-success' : '',
    status === 'error' ? 'is-error' : '',
    paused ? 'is-paused' : '',
  ]
    .filter(Boolean)
    .join(' ');

  const scales = isSelfie
    ? { inner: '112%', middle: '122%', outer: '132%' }
    : isCompact
      ? { inner: '122%', middle: '140%', outer: '158%' }
      : { inner: '125%', middle: '145%', outer: '165%' };

  const coreStyle = isSelfie
    ? { width: 'clamp(160px, 36vw, 204px)', height: 'clamp(160px, 36vw, 204px)' }
    : isCompact
      ? { width: '50px', height: '50px' }
      : { width: 'clamp(96px, 9vw, 128px)', height: 'clamp(96px, 9vw, 128px)' };

  const outerWrapperPadding = isSelfie ? 'p-7 sm:p-8' : isCompact ? 'p-4' : 'p-7 sm:p-9';

  return (
    <div
      ref={hostRef}
      className={`relative inline-flex shrink-0 items-center justify-center ${outerWrapperPadding} ${statusClasses} ${className}`.trim()}
    >
      <div className="relative flex items-center justify-center" style={coreStyle}>
        {/* Pre-rendered ambient tri-tone radial halo (opacity only, pointer-events: none) */}
        <div
          aria-hidden="true"
          className="mfbas-ring-glow pointer-events-none absolute rounded-full"
          style={{ width: scales.outer, height: scales.outer }}
        />

        {/* Soft one-shot flash overlay on upload success (pointer-events: none) */}
        <div
          aria-hidden="true"
          className="mfbas-ring-flash pointer-events-none absolute inset-[-14%] rounded-full border-2 border-[#C4B0FF] opacity-0"
        />

        {/* Ring 1 (Inner 1.25x): Soft Lavender Violet dashed arc, CW 12s */}
        <svg
          aria-hidden="true"
          viewBox="0 0 100 100"
          className="mfbas-ring-1 pointer-events-none absolute"
          style={{ width: scales.inner, height: scales.inner }}
        >
          <defs>
            <linearGradient id={`ring1-${uid}`} x1="0%" y1="0%" x2="100%" y2="100%">
              <stop offset="0%" stopColor={status === 'error' ? '#E39BB8' : '#E0D5FF'} stopOpacity="0.95" />
              <stop offset="100%" stopColor={status === 'error' ? '#B55C84' : '#8E6CE6'} stopOpacity="0.88" />
            </linearGradient>
          </defs>
          <circle
            cx="50"
            cy="50"
            r="47.5"
            fill="none"
            stroke={`url(#ring1-${uid})`}
            strokeWidth="2"
            strokeLinecap="round"
            strokeDasharray="36 14 16 18"
          />
        </svg>

        {/* Ring 2 (Middle 1.45x): Muted Orchid Rose 70% gradient arc, CCW 18s */}
        <svg
          aria-hidden="true"
          viewBox="0 0 120 120"
          className="mfbas-ring-2 pointer-events-none absolute"
          style={{ width: scales.middle, height: scales.middle }}
        >
          <defs>
            <linearGradient id={`ring2-${uid}`} x1="0%" y1="0%" x2="100%" y2="100%">
              <stop offset="0%" stopColor="#F0B8CF" stopOpacity="0.95" />
              <stop offset="50%" stopColor="#D58BA8" stopOpacity="0.95" />
              <stop offset="100%" stopColor="#8E3F64" stopOpacity="0.25" />
            </linearGradient>
          </defs>
          <circle
            cx="60"
            cy="60"
            r="56"
            fill="none"
            stroke={`url(#ring2-${uid})`}
            strokeWidth="2.3"
            strokeLinecap="round"
            strokeDasharray="244 108"
          />
        </svg>

        {/* Ring 3 (Outer 1.65x): Pale Ice Sky dotted orbit + 3 tri-color orbiting beads, CW 28s */}
        <svg
          aria-hidden="true"
          viewBox="0 0 140 140"
          className="mfbas-ring-3 pointer-events-none absolute"
          style={{ width: scales.outer, height: scales.outer }}
        >
          <circle
            cx="70"
            cy="70"
            r="65.5"
            fill="none"
            stroke={status === 'error' ? 'rgba(213, 139, 168, 0.45)' : 'rgba(143, 184, 222, 0.58)'}
            strokeWidth="1.5"
            strokeDasharray="3 7"
          />
          <circle cx="70" cy="4.5" r="2.8" fill="#8FB8DE" opacity="0.95" />
          <circle cx="126.8" cy="103" r="2.6" fill="#D58BA8" opacity="0.95" />
          <circle cx="13.2" cy="103" r="2.6" fill="#C4B0FF" opacity="0.95" />
        </svg>

        {/* Interactive Core Slot (Avatar image or Live Selfie Video) */}
        <div className="mfbas-ring-core relative z-10 h-full w-full rounded-full">
          {children}
        </div>
      </div>
    </div>
  );
}
