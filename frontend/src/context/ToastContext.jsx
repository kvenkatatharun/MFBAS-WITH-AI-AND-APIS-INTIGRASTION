import { createContext, memo, useCallback, useContext, useEffect, useMemo, useRef, useState } from 'react';
import { CheckCircle2, Info, ShieldAlert, X } from 'lucide-react';

const ToastContext = createContext(null);

const TONE_STYLES = {
  success: {
    border: 'border-[#B9A7E8]/55',
    bg: 'bg-[#2A1B4E]/88',
    icon: CheckCircle2,
    iconColor: 'text-[#DCD3FA]',
  },
  error: {
    border: 'border-[#C4738E]/55',
    bg: 'bg-[#421C2E]/90',
    icon: ShieldAlert,
    iconColor: 'text-[#E8B8C8]',
  },
  info: {
    border: 'border-[#957CE0]/55',
    bg: 'bg-[#1D1438]/88',
    icon: Info,
    iconColor: 'text-[#B9A7E8]',
  },
};

const ToastItem = memo(function ToastItem({ toast, onDismiss }) {
  const tone = TONE_STYLES[toast.type] || TONE_STYLES.info;
  const Icon = tone.icon;

  return (
    <div
      role="status"
      className={`glass glass-strong pointer-events-auto flex w-full max-w-sm items-start justify-between gap-3 px-4 py-3 text-xs text-[#F5F3FA] transition-transform duration-200 sm:text-sm ${tone.border} ${tone.bg}`}
    >
      <div className="flex items-start gap-2.5">
        <Icon className={`mt-0.5 h-4 w-4 shrink-0 ${tone.iconColor}`} aria-hidden="true" />
        <p className="leading-snug">{toast.message}</p>
      </div>
      <button
        type="button"
        aria-label="Close notification"
        onClick={() => onDismiss(toast.id)}
        className="rounded-full p-1 text-[#B9A7E8]/80 hover:bg-white/10 hover:text-[#F5F3FA]"
      >
        <X className="h-3.5 w-3.5" aria-hidden="true" />
      </button>
    </div>
  );
});

export function ToastProvider({ children }) {
  const [toasts, setToasts] = useState([]);
  const seqRef = useRef(0);

  const dismiss = useCallback((id) => {
    setToasts((prev) => prev.filter((t) => t.id !== id));
  }, []);

  const showToast = useCallback(
    (message, type = 'info') => {
      seqRef.current += 1;
      const id = `toast-${seqRef.current}`;
      setToasts((prev) => [...prev.slice(-3), { id, message, type }]);
      window.setTimeout(() => {
        dismiss(id);
      }, 5000);
    },
    [dismiss]
  );

  const value = useMemo(() => ({ showToast, dismiss }), [dismiss, showToast]);

  // Listen for live Phase A Risk Score delta events emitted by riskStore
  useEffect(() => {
    const handleRiskDelta = (event) => {
      const detail = event?.detail;
      if (detail?.message) {
        showToast(detail.message, detail.type || 'info');
      }
    };
    window.addEventListener('mfbas:risk-delta', handleRiskDelta);
    return () => window.removeEventListener('mfbas:risk-delta', handleRiskDelta);
  }, [showToast]);

  return (
    <ToastContext.Provider value={value}>
      {children}
      {/* Bottom-right glass toast stack (aria-live polite, auto-dismiss 5s) */}
      <div
        aria-live="polite"
        aria-atomic="false"
        className="pointer-events-none fixed right-4 bottom-4 left-4 z-[9995] flex flex-col items-end gap-2.5 sm:left-auto sm:right-6 sm:bottom-6"
      >
        {toasts.map((toast) => (
          <ToastItem key={toast.id} toast={toast} onDismiss={dismiss} />
        ))}
      </div>
    </ToastContext.Provider>
  );
}

// eslint-disable-next-line react-refresh/only-export-components
export function useToast() {
  const ctx = useContext(ToastContext);
  if (!ctx) {
    throw new Error('useToast must be used within ToastProvider');
  }
  return ctx;
}
