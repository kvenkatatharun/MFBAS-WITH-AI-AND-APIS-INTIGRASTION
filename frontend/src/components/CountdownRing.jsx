import { useMemo } from 'react';

/**
 * SVG stroke-dashoffset countdown ring for OTP ZEN.
 * Transitions smoothly from Soft Lavender (#B9A7E8) to Muted Rose (#C4738E) in the final 30s.
 */
export default function CountdownRing({ remainingSeconds, totalSeconds = 300 }) {
  const radius = 26;
  const circumference = 2 * Math.PI * radius;

  const clamped = Math.max(0, Math.min(totalSeconds, remainingSeconds));
  const ratio = totalSeconds > 0 ? clamped / totalSeconds : 0;
  const dashOffset = circumference * (1 - ratio);
  const urgent = clamped <= 30;
  const strokeColor = urgent ? '#C4738E' : '#B9A7E8';

  const formattedTime = useMemo(() => {
    const mins = Math.floor(clamped / 60);
    const secs = clamped % 60;
    return `${mins}:${String(secs).padStart(2, '0')}`;
  }, [clamped]);

  // Announce only key milestones to avoid noisy screen reader interruptions every second
  const milestoneAnnouncement = useMemo(() => {
    if (clamped === 0) return 'Verification code expired. Generate a new one.';
    if (clamped === 30) return '30 seconds remaining for your verification code.';
    if (clamped === 60) return '1 minute remaining for your verification code.';
    return '';
  }, [clamped]);

  return (
    <div className="flex items-center gap-3">
      <div className="relative flex h-16 w-16 shrink-0 items-center justify-center">
        <svg className="h-16 w-16 -rotate-90" viewBox="0 0 64 64" aria-hidden="true">
          <circle
            cx="32"
            cy="32"
            r={radius}
            fill="none"
            stroke="rgba(185, 167, 232, 0.16)"
            strokeWidth="4"
          />
          <circle
            cx="32"
            cy="32"
            r={radius}
            fill="none"
            stroke={strokeColor}
            strokeWidth="4"
            strokeLinecap="round"
            strokeDasharray={circumference}
            strokeDashoffset={dashOffset}
            style={{
              transition: 'stroke-dashoffset 0.9s linear, stroke 260ms ease',
            }}
          />
        </svg>
        <span
          className={`absolute font-mono text-xs font-bold tracking-tight ${
            urgent ? 'text-[#E8B8C8]' : 'text-[#F5F3FA]'
          }`}
        >
          {formattedTime}
        </span>
      </div>

      <div className="text-xs">
        <div className="font-semibold text-[#F5F3FA]">
          {clamped > 0 ? 'Code active' : 'Code expired'}
        </div>
        <div className={urgent ? 'text-[#E8B8C8]' : 'text-[#B9A7E8]/80'}>
          {clamped > 0
            ? urgent
              ? 'Less than 30 seconds left'
              : 'Expires 5 minutes after issue'
            : 'Click Resend or Generate OTP'}
        </div>
      </div>

      <span className="sr-only" aria-live="polite">
        {milestoneAnnouncement}
      </span>
    </div>
  );
}
