import { KeyRound, MailCheck } from 'lucide-react';

const GATEWAYS = [
  {
    id: 'keystroke',
    label: 'Keystroke Analysis',
    caption: 'Type your phrase',
    icon: KeyRound,
  },
  {
    id: 'otp_zen',
    label: 'OTP ZEN',
    caption: 'Get a code by email',
    icon: MailCheck,
  },
];

/**
 * Accessible glass segmented switch between Keystroke Analysis and OTP ZEN.
 * Uses pure GPU transform glide (no backdrop-filter on small pills, instant click response).
 */
export default function GatewaySwitch({ gateway, onChange }) {
  const activeIdx = gateway === 'otp_zen' ? 1 : 0;

  const handleKeyDown = (event) => {
    if (event.key === 'ArrowRight') {
      event.preventDefault();
      onChange('otp_zen');
    } else if (event.key === 'ArrowLeft') {
      event.preventDefault();
      onChange('keystroke');
    }
  };

  return (
    <div
      role="tablist"
      aria-label="Choose authentication gateway"
      onKeyDown={handleKeyDown}
      className="relative grid grid-cols-2 rounded-2xl border border-[#B9A7E8]/25 bg-[#0A0614]/85 p-1"
    >
      {/* Pure transform sliding highlight pill */}
      <div
        aria-hidden="true"
        className="pointer-events-none absolute top-1 bottom-1 left-1 w-[calc(50%-4px)] rounded-xl border border-[#B9A7E8]/45 bg-gradient-to-br from-[#6B4FBB]/55 to-[#2A1B4E]/80 shadow-[0_6px_18px_rgba(107,79,187,0.32)] transition-transform duration-300 ease-[cubic-bezier(0.16,1,0.3,1)]"
        style={{
          transform: `translate3d(${activeIdx * 100}%, 0, 0)`,
        }}
      />

      {GATEWAYS.map((item) => {
        const Icon = item.icon;
        const selected = gateway === item.id;
        return (
          <button
            key={item.id}
            role="tab"
            type="button"
            aria-selected={selected}
            tabIndex={selected ? 0 : -1}
            data-cursor="Click"
            onClick={() => onChange(item.id)}
            className={`relative z-10 flex items-center gap-2.5 rounded-xl px-3 py-2.5 text-left transition-opacity duration-150 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#B9A7E8] active:scale-[0.98] sm:px-4 ${
              selected ? 'text-[#F5F3FA]' : 'text-[#B9A7E8]/75 hover:text-[#F5F3FA]'
            }`}
          >
            <span
              className={`flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border transition-colors ${
                selected
                  ? 'border-[#B9A7E8]/45 bg-[#6B4FBB]/35 text-[#F5F3FA]'
                  : 'border-white/10 bg-white/5 text-[#B9A7E8]/75'
              }`}
            >
              <Icon className="h-4 w-4" aria-hidden="true" />
            </span>
            <span className="min-w-0">
              <span className="block truncate font-heading text-xs font-bold tracking-wide sm:text-sm">
                {item.label}
              </span>
              <span className="block truncate text-[11px] text-[#B9A7E8]/80">
                {item.caption}
              </span>
            </span>
          </button>
        );
      })}
    </div>
  );
}
