import { Monitor, Smartphone, Tablet } from 'lucide-react';

const REASON_MAP = {
  VERIFIED_OTP_ZEN: { label: 'Email OTP verified', method: 'OTP ZEN' },
  VERIFIED: { label: 'Keystroke verified', method: 'Keystroke' },
  KEYSTROKE_VERIFIED: { label: 'Keystroke verified', method: 'Keystroke' },
  INVALID_CREDENTIALS: { label: 'Wrong credentials', method: 'Credentials' },
  OTP_INVALID: { label: 'Invalid OTP code', method: 'OTP ZEN' },
  OTP_EXPIRED: { label: 'OTP code expired', method: 'OTP ZEN' },
  OTP_LOCKED: { label: 'OTP gateway locked', method: 'OTP ZEN' },
  OTP_RATE_LIMITED: { label: 'OTP rate limited', method: 'OTP ZEN' },
  MAIL_SEND_FAILED: { label: 'OTP email failed', method: 'OTP ZEN' },
  PATTERN_MISMATCH: { label: 'Rhythm did not match', method: 'Keystroke' },
  TIER_SPEED_MISMATCH: { label: 'Speed outside band', method: 'Keystroke' },
  TOO_SLOW: { label: 'Speed below 65 WPM', method: 'Keystroke' },
  BELOW_MFBAS: { label: 'Speed below 75 WPM', method: 'Keystroke' },
  PHRASE_MISMATCH: { label: 'Phrase did not match', method: 'Keystroke' },
  INVALID_KEYSTROKES: { label: 'Invalid typing capture', method: 'Keystroke' },
  KEYSTROKE_DESKTOP_ONLY: { label: 'Keystroke desktop-only', method: 'Keystroke' },
  SUB_ACCOUNT_CREATED: { label: 'Sub account added', method: 'Accounts' },
  SUB_ACCOUNT_REMOVED: { label: 'Sub account removed', method: 'Accounts' },
  SHIFT_PRIMARY_TO_SUB_1: { label: 'Primary -> Sub Account 1', method: 'Primary Switch' },
  SHIFT_PRIMARY_TO_SUB_2: { label: 'Primary -> Sub Account 2', method: 'Primary Switch' },
  SHIFT_TO_SUB_1: { label: 'Primary -> Sub Account 1', method: 'Account Switch' },
  SHIFT_TO_SUB_2: { label: 'Primary -> Sub Account 2', method: 'Account Switch' },
  SHIFT_SUB_1_TO_PRIMARY: { label: 'Sub Account 1 -> Primary', method: 'Account Switch' },
  SHIFT_SUB_2_TO_PRIMARY: { label: 'Sub Account 2 -> Primary', method: 'Account Switch' },
  RETURNED_FROM_SUB_1: { label: 'Sub Account 1 -> Primary', method: 'Account Switch' },
  RETURNED_FROM_SUB_2: { label: 'Sub Account 2 -> Primary', method: 'Account Switch' },
  BACKUP_ADDED: { label: 'Backup recovery added', method: 'Recovery' },
  BACKUP_VERIFIED: { label: 'Backup recovery verified', method: 'Recovery' },
  BACKUP_CHANGED: { label: 'Backup email changed', method: 'Recovery' },
  BACKUP_REMOVED: { label: 'Backup recovery removed', method: 'Recovery' },
  LOGIN_VIA_BACKUP: { label: 'Signed in via backup email', method: 'Backup Access' },
  ACCOUNT_LOCKED: { label: 'Login temporarily locked', method: 'Security' },
};

function parseAttempt(attempt) {
  const rawReason = String(attempt?.reason || 'UNKNOWN').trim().toUpperCase();
  let deviceClass = 'desktop';
  let baseCode = rawReason;

  if (rawReason.endsWith('__MOBILE')) {
    deviceClass = 'mobile';
    baseCode = rawReason.slice(0, -'__MOBILE'.length);
  } else if (rawReason.endsWith('__TABLET')) {
    deviceClass = 'tablet';
    baseCode = rawReason.slice(0, -'__TABLET'.length);
  } else if (rawReason.endsWith('__DESKTOP')) {
    deviceClass = 'desktop';
    baseCode = rawReason.slice(0, -'__DESKTOP'.length);
  }

  const mapped = REASON_MAP[baseCode] || {
    label: baseCode
      .toLowerCase()
      .replace(/_/g, ' ')
      .replace(/^\w/, (c) => c.toUpperCase()),
    method: baseCode.includes('OTP') ? 'OTP ZEN' : 'Keystroke',
  };

  let localTime = 'Just now';
  if (attempt?.created_at) {
    try {
      localTime = new Intl.DateTimeFormat(undefined, {
        dateStyle: 'medium',
        timeStyle: 'short',
      }).format(new Date(attempt.created_at));
    } catch {
      localTime = new Date(attempt.created_at).toLocaleString();
    }
  }

  return {
    id: attempt.id,
    label: mapped.label,
    method: mapped.method,
    success: Boolean(attempt.success),
    ip: attempt.ip || 'Unknown',
    deviceClass,
    localTime,
  };
}

function DeviceIcon({ deviceClass }) {
  if (deviceClass === 'mobile') {
    return <Smartphone className="h-3.5 w-3.5 text-[#B9A7E8]" aria-label="Mobile" />;
  }
  if (deviceClass === 'tablet') {
    return <Tablet className="h-3.5 w-3.5 text-[#B9A7E8]" aria-label="Tablet" />;
  }
  return <Monitor className="h-3.5 w-3.5 text-[#B9A7E8]" aria-label="Desktop" />;
}

/**
 * Responsive Recent Login Attempts View (Latest 10)
 * - Desktop: structured compact table inside scrollable glass container
 * - Mobile: clean stacked cards with zero horizontal overflow
 */
export default function RecentAttemptsList({ attempts = [], loading = false }) {
  const rows = attempts.slice(0, 10).map(parseAttempt);

  if (loading) {
    return (
      <div className="space-y-2.5 py-1" aria-busy="true">
        {[0, 1, 2].map((idx) => (
          <div
            key={idx}
            className="glass-tile flex animate-pulse items-center justify-between gap-3 rounded-xl px-4 py-3"
          >
            <div className="space-y-1.5">
              <div className="h-3.5 w-40 rounded bg-white/15" />
              <div className="h-2.5 w-24 rounded bg-white/10" />
            </div>
            <div className="h-5 w-14 rounded-full bg-white/15" />
          </div>
        ))}
      </div>
    );
  }

  if (rows.length === 0) {
    return <p className="text-sm text-[#B9A7E8]/75">No recent login attempts logged.</p>;
  }

  return (
    <div className="mfbas-content-fade max-h-[360px] overflow-y-auto pr-1">
      {/* Desktop Table */}
      <table className="hidden w-full border-collapse text-left text-xs md:table">
        <thead className="sticky top-0 z-10 bg-[#140E26]/95 text-[10px] tracking-wider text-[#B9A7E8]/80 uppercase">
          <tr className="border-b border-white/10">
            <th className="py-2.5 pr-2 font-semibold">Event</th>
            <th className="px-2 py-2.5 font-semibold">Method</th>
            <th className="px-2 py-2.5 font-semibold">Device</th>
            <th className="px-2 py-2.5 font-semibold">When</th>
            <th className="py-2.5 pl-2 text-right font-semibold">Result</th>
          </tr>
        </thead>
        <tbody className="divide-y divide-white/10">
          {rows.map((item) => (
            <tr key={item.id} className="mfbas-row-enter hover:bg-white/[0.03]">
              <td className="py-2.5 pr-2 font-medium text-[#F5F3FA]">
                <div>{item.label}</div>
                <div className="text-[10px] text-[#B9A7E8]/65">IP {item.ip}</div>
              </td>
              <td className="px-2 py-2.5">
                <span className="glass-pill inline-block px-2 py-0.5 text-[10px] font-medium text-[#DCD3FA]">
                  {item.method}
                </span>
              </td>
              <td className="px-2 py-2.5">
                <span className="inline-flex items-center gap-1.5 capitalize text-[#DCD3FA]">
                  <DeviceIcon deviceClass={item.deviceClass} />
                  <span>{item.deviceClass}</span>
                </span>
              </td>
              <td className="px-2 py-2.5 text-[11px] font-medium text-[#DCD3FA]/90">{item.localTime}</td>
              <td className="py-2.5 pl-2 text-right">
                <span
                  className={`glass-pill inline-block px-2 py-0.5 text-[10px] font-semibold ${
                    item.success
                      ? 'border-[#B9A7E8]/55 text-[#DCD3FA]'
                      : 'border-[#C4738E]/50 text-[#E8B8C8]'
                  }`}
                >
                  {item.success ? 'PASS' : 'FAIL'}
                </span>
              </td>
            </tr>
          ))}
        </tbody>
      </table>

      {/* Mobile Stacked Cards (zero horizontal scroll) */}
      <div className="space-y-2 md:hidden">
        {rows.map((item) => (
          <div key={item.id} className="glass-tile mfbas-row-enter space-y-1.5 p-3.5 text-xs">
            <div className="flex items-start justify-between gap-2">
              <div className="font-medium text-[#F5F3FA]">{item.label}</div>
              <span
                className={`glass-pill shrink-0 px-2 py-0.5 text-[10px] font-semibold ${
                  item.success
                    ? 'border-[#B9A7E8]/55 text-[#DCD3FA]'
                    : 'border-[#C4738E]/50 text-[#E8B8C8]'
                }`}
              >
                {item.success ? 'PASS' : 'FAIL'}
              </span>
            </div>

            <div className="flex flex-wrap items-center gap-2 text-[11px] text-[#B9A7E8]/85">
              <span className="glass-pill px-2 py-0.5 text-[10px] font-medium text-[#DCD3FA]">
                {item.method}
              </span>
              <span className="inline-flex items-center gap-1 capitalize">
                <DeviceIcon deviceClass={item.deviceClass} />
                <span>{item.deviceClass}</span>
              </span>
              <span>&middot; IP {item.ip}</span>
            </div>

            <div className="text-[11px] font-medium text-[#DCD3FA]/85">{item.localTime}</div>
          </div>
        ))}
      </div>
    </div>
  );
}
