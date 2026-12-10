import { useEffect, useState } from 'react';

const MOBILE_UA_RE =
  /Android.*Mobile|iPhone|iPod|Windows Phone|IEMobile|BlackBerry|Opera Mini/i;
const TABLET_UA_RE = /iPad|Tablet|Silk|Kindle|PlayBook|SM-T|GT-P/i;
const ANDROID_ANY_RE = /Android/i;

/**
 * Classifies client device into "desktop" | "tablet" | "mobile".
 * Rules:
 * - Honors navigator.userAgentData.mobile when available
 * - Parses UA for Android, iPhone, iPod, iPad, Windows Phone, Tablet, Silk, Kindle
 * - Detects iPadOS masquerading as Mac ("MacIntel" with maxTouchPoints > 1) as "tablet"
 * - Treats touch-first (pointer: coarse + hover: none + small screen) as touch device,
 *   while preserving Windows touch laptops (Windows NT / fine pointer) and real Macs (maxTouchPoints === 0) as "desktop"
 */
export function detectDeviceClass() {
  if (typeof window === 'undefined' || typeof navigator === 'undefined') {
    return 'desktop';
  }

  const ua = navigator.userAgent || '';
  const platform = navigator.platform || '';
  const maxTouch = Number(navigator.maxTouchPoints || 0);

  if (navigator.userAgentData && typeof navigator.userAgentData.mobile === 'boolean') {
    if (navigator.userAgentData.mobile) {
      return 'mobile';
    }
  }

  if (MOBILE_UA_RE.test(ua)) {
    return 'mobile';
  }

  if (TABLET_UA_RE.test(ua) || (ANDROID_ANY_RE.test(ua) && !/Mobile/i.test(ua))) {
    return 'tablet';
  }

  // iPadOS Safari reports Macintosh / MacIntel but has multi-touch hardware (> 1 point)
  if ((platform === 'MacIntel' || /Macintosh/i.test(ua)) && maxTouch > 1) {
    return 'tablet';
  }

  // Small touch-first device without any fine mouse/trackpad pointer (keeps Windows touch laptops & real Macs as desktop)
  const isWindowsDesktop = /Windows NT/i.test(ua) && !/Windows Phone/i.test(ua);
  const isRealMac = /Macintosh/i.test(ua) && maxTouch === 0;
  if (!isWindowsDesktop && !isRealMac && typeof window.matchMedia === 'function') {
    const coarsePointer = window.matchMedia('(pointer: coarse)').matches;
    const noHover = window.matchMedia('(hover: none)').matches;
    const anyFine = window.matchMedia('(any-pointer: fine)').matches;
    const minSide = Math.min(window.innerWidth || 0, window.innerHeight || 0);
    if (coarsePointer && noHover && !anyFine && minSide > 0 && minSide <= 1024) {
      return minSide <= 600 ? 'mobile' : 'tablet';
    }
  }

  return 'desktop';
}

let cachedSnapshot = null;

export function getDeviceInfo() {
  if (cachedSnapshot) return cachedSnapshot;
  const cls = detectDeviceClass();
  cachedSnapshot = {
    deviceClass: cls,
    supportsKeystroke: cls === 'desktop',
  };
  return cachedSnapshot;
}

const initialInfo = getDeviceInfo();
export const deviceClass = initialInfo.deviceClass;
export const supportsKeystroke = initialInfo.supportsKeystroke;

export function triggerDeviceNotice() {
  if (typeof window === 'undefined') return;
  try {
    window.sessionStorage.removeItem('mfbas_device_notice_dismissed');
  } catch {
    // Ignore storage restriction
  }
  window.dispatchEvent(new CustomEvent('mfbas:show-device-notice'));
}

/**
 * React hook returning { deviceClass, supportsKeystroke }.
 * Re-evaluates cheaply only when viewport crosses orientation/breakpoint threshold.
 */
export function useDeviceCapability() {
  const [info, setInfo] = useState(() => getDeviceInfo());

  useEffect(() => {
    let rafId = 0;
    const recheck = () => {
      if (rafId) return;
      rafId = window.requestAnimationFrame(() => {
        rafId = 0;
        const nextCls = detectDeviceClass();
        cachedSnapshot = {
          deviceClass: nextCls,
          supportsKeystroke: nextCls === 'desktop',
        };
        setInfo((prev) => (prev.deviceClass === nextCls ? prev : cachedSnapshot));
      });
    };

    window.addEventListener('resize', recheck, { passive: true });
    window.addEventListener('orientationchange', recheck, { passive: true });
    return () => {
      if (rafId) window.cancelAnimationFrame(rafId);
      window.removeEventListener('resize', recheck);
      window.removeEventListener('orientationchange', recheck);
    };
  }, []);

  return info;
}
