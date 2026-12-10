import { BarChart3 } from 'lucide-react';

/**
 * Compact Dashboard Header Pill Button to open Biometric Analytics Modal
 * Lightweight pill (gradient + border, NO backdrop-filter).
 */
export default function AnalyticsButton({ onClick, disabled = false }) {
  return (
    <button
      type="button"
      data-cursor="Analyze"
      onClick={onClick}
      disabled={disabled}
      aria-label="Open Biometric Analytics"
      className="glass-pill inline-flex items-center gap-2 border-[#B9A7E8]/45 bg-[#2A1B4E]/60 px-3.5 py-2 text-xs font-semibold tracking-[0.08em] text-[#F5F3FA] uppercase hover:border-[#DCD3FA]/65 disabled:opacity-50"
    >
      <BarChart3 className="h-3.5 w-3.5 text-[#B9A7E8]" aria-hidden="true" />
      <span>ANALYTICS</span>
    </button>
  );
}
