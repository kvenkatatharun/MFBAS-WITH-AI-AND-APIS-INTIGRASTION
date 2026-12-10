import { useEffect, useState } from 'react';
import { AnimatePresence, motion, useReducedMotion } from 'framer-motion';
import { Info, X } from 'lucide-react';
import { useDeviceCapability } from '../utils/device';

const DISMISS_STORAGE_KEY = 'mfbas_device_notice_dismissed';

const NOTICE_TEXT =
  'For full MFBAS features, including Keystroke Analysis, open MFBAS on a desktop or laptop. Phones and tablets sign in with OTP ZEN.';

/**
 * Dismissible Purple Glass Notice Card for Phones and Tablets
 * - Shown once per session automatically on mobile/tablet
 * - Re-appears whenever triggered by 'mfbas:show-device-notice'
 * - Sidebar placement on tablet (`variant="sidebar"`), top slide-down glass banner on mobile (`variant="floating"`)
 */
export default function DeviceNotice({ variant = 'sidebar' }) {
  const { supportsKeystroke } = useDeviceCapability();
  const reduced = useReducedMotion();

  const [open, setOpen] = useState(() => {
    if (typeof window === 'undefined') return false;
    try {
      return window.sessionStorage.getItem(DISMISS_STORAGE_KEY) !== '1';
    } catch {
      return true;
    }
  });

  useEffect(() => {
    const onShow = () => setOpen(true);
    window.addEventListener('mfbas:show-device-notice', onShow);
    return () => window.removeEventListener('mfbas:show-device-notice', onShow);
  }, []);

  if (supportsKeystroke) return null;

  const dismiss = () => {
    setOpen(false);
    try {
      window.sessionStorage.setItem(DISMISS_STORAGE_KEY, '1');
    } catch {
      // Ignore storage errors
    }
  };

  const isSidebar = variant === 'sidebar';

  return (
    <AnimatePresence>
      {open && (
        <motion.div
          role="status"
          aria-live="polite"
          initial={reduced ? { opacity: 0 } : { opacity: 0, y: isSidebar ? 12 : -18 }}
          animate={reduced ? { opacity: 1 } : { opacity: 1, y: 0 }}
          exit={reduced ? { opacity: 0 } : { opacity: 0, y: isSidebar ? 8 : -16 }}
          transition={{ duration: 0.28, ease: [0.16, 1, 0.3, 1] }}
          className={
            isSidebar
              ? 'mt-4 rounded-xl border border-[#B9A7E8]/40 bg-gradient-to-br from-[#2A1B4E]/80 to-[#140C24]/90 p-3.5 text-xs text-[#F5F3FA] shadow-[0_10px_28px_rgba(7,5,13,0.45)]'
              : 'glass glass-strong mb-4 flex items-start gap-2.5 border-[#B9A7E8]/45 p-3.5 text-xs text-[#F5F3FA] md:hidden'
          }
          style={{ willChange: reduced ? 'opacity' : 'transform, opacity' }}
        >
          <div className="flex w-full items-start gap-2.5">
            <span className="mt-0.5 flex h-6 w-6 shrink-0 items-center justify-center rounded-full border border-[#B9A7E8]/45 bg-[#6B4FBB]/35">
              <Info className="h-3.5 w-3.5 text-[#DCD3FA]" aria-hidden="true" />
            </span>
            <p className="flex-1 leading-relaxed text-[#E5DFF5]">{NOTICE_TEXT}</p>
            <button
              type="button"
              aria-label="Dismiss desktop feature notice"
              onClick={dismiss}
              className="rounded-lg p-1 text-[#B9A7E8] hover:bg-white/10 hover:text-[#F5F3FA]"
            >
              <X className="h-3.5 w-3.5" aria-hidden="true" />
            </button>
          </div>
        </motion.div>
      )}
    </AnimatePresence>
  );
}
