import { useEffect, useRef } from 'react';
import { OTP_LENGTH } from '../config/rules';

/**
 * 5 Separate Glass Digit Boxes for OTP ZEN
 * - inputMode="numeric", autoComplete="one-time-code"
 * - Auto-advance on digit entry, Backspace moves backward cleanly
 * - PASTE ALLOWED (distributes numeric digits across boxes & auto-submits when complete)
 * - No backdrop-filter on small boxes (GPU gradient + border only)
 */
export default function OtpBoxes({
  digits,
  onChange,
  disabled = false,
  errorShake = 0,
  successPulse = false,
  firstInputRef,
  onCompleteSubmit,
}) {
  const inputRefs = useRef([]);

  useEffect(() => {
    if (firstInputRef) {
      firstInputRef.current = inputRefs.current[0] || null;
    }
  }, [firstInputRef]);

  const focusBox = (idx) => {
    const clamped = Math.max(0, Math.min(OTP_LENGTH - 1, idx));
    inputRefs.current[clamped]?.focus();
    inputRefs.current[clamped]?.select?.();
  };

  const applyDigitsAndMaybeSubmit = (nextDigits, nextFocusIdx) => {
    onChange(nextDigits);
    if (typeof nextFocusIdx === 'number') {
      focusBox(nextFocusIdx);
    }
    const joined = nextDigits.join('');
    if (joined.length === OTP_LENGTH && /^\d+$/.test(joined)) {
      onCompleteSubmit?.(joined);
    }
  };

  const handleChange = (idx, rawValue) => {
    if (disabled) return;
    const clean = rawValue.replace(/\D/g, '');
    if (!clean) {
      const next = [...digits];
      next[idx] = '';
      onChange(next);
      return;
    }

    // Handle mobile OS autofill / multi-character input gracefully
    if (clean.length > 1) {
      const next = [...digits];
      for (let offset = 0; offset < clean.length && idx + offset < OTP_LENGTH; offset += 1) {
        next[idx + offset] = clean[offset];
      }
      const lastFilled = Math.min(OTP_LENGTH - 1, idx + clean.length);
      applyDigitsAndMaybeSubmit(next, lastFilled);
      return;
    }

    const next = [...digits];
    next[idx] = clean;
    const targetFocus = idx < OTP_LENGTH - 1 ? idx + 1 : idx;
    applyDigitsAndMaybeSubmit(next, targetFocus);
  };

  const handleKeyDown = (idx, event) => {
    if (disabled) return;
    if (event.key === 'Backspace') {
      event.preventDefault();
      const next = [...digits];
      if (next[idx]) {
        next[idx] = '';
        onChange(next);
        return;
      }
      if (idx > 0) {
        next[idx - 1] = '';
        onChange(next);
        focusBox(idx - 1);
      }
    } else if (event.key === 'ArrowLeft' && idx > 0) {
      event.preventDefault();
      focusBox(idx - 1);
    } else if (event.key === 'ArrowRight' && idx < OTP_LENGTH - 1) {
      event.preventDefault();
      focusBox(idx + 1);
    } else if (event.key === 'Enter') {
      const joined = digits.join('');
      if (joined.length === OTP_LENGTH) {
        event.preventDefault();
        onCompleteSubmit?.(joined);
      }
    }
  };

  const handlePaste = (idx, event) => {
    if (disabled) return;
    const text = event.clipboardData?.getData('text') || '';
    const pastedDigits = text.replace(/\D/g, '').slice(0, OTP_LENGTH);
    if (!pastedDigits) return;

    event.preventDefault();
    const startIdx = pastedDigits.length >= OTP_LENGTH ? 0 : idx;
    const next = [...digits];
    for (let i = 0; i < pastedDigits.length && startIdx + i < OTP_LENGTH; i += 1) {
      next[startIdx + i] = pastedDigits[i];
    }
    const targetFocus = Math.min(OTP_LENGTH - 1, startIdx + pastedDigits.length);
    applyDigitsAndMaybeSubmit(next, targetFocus);
  };

  return (
    <div
      key={`shake-${errorShake}`}
      role="group"
      aria-label="5-digit verification code"
      className={`flex items-center justify-between gap-2 sm:justify-start sm:gap-3 ${
        errorShake > 0 ? 'auth-shake' : ''
      } ${successPulse ? 'otp-pulse' : ''}`}
    >
      {Array.from({ length: OTP_LENGTH }, (_, idx) => (
        <input
          key={idx}
          ref={(el) => {
            inputRefs.current[idx] = el;
          }}
          type="text"
          inputMode="numeric"
          pattern="[0-9]*"
          maxLength={OTP_LENGTH}
          autoComplete={idx === 0 ? 'one-time-code' : 'off'}
          aria-label={`Verification digit ${idx + 1} of ${OTP_LENGTH}`}
          disabled={disabled}
          value={digits[idx] || ''}
          onChange={(e) => handleChange(idx, e.target.value)}
          onKeyDown={(e) => handleKeyDown(idx, e)}
          onPaste={(e) => handlePaste(idx, e)}
          className={`otp-digit-box h-14 w-12 rounded-xl text-center font-mono text-xl font-bold text-[#F5F3FA] disabled:opacity-50 sm:h-16 sm:w-14 sm:text-2xl ${
            successPulse
              ? 'border-[#B9A7E8] shadow-[0_0_22px_rgba(185,167,232,0.45)]'
              : ''
          }`}
        />
      ))}
    </div>
  );
}
