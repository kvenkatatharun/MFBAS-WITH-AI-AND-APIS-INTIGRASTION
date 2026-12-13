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
      className="glass-pill inline-flex min-h-[44px] items-center gap-2 border-[#B9A7E8]/60 bg-[#6B4FBB]/55 px-4 py-2 text-xs font-bold tracking-[0.08em] text-[#F5F3FA] uppercase hover:border-[#DCD3FA]/75 hover:bg-[#6B4FBB]/75 disabled:opacity-50"
    >
      <BarChart3 className="h-4 w-4 text-[#DCD3FA]" aria-hidden="true" />
      <span>ANALYTICS</span>
    </button>
  );
}
