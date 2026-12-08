import { memo } from 'react';
import { Keyboard, RotateCcw } from 'lucide-react';
import { ENROLLMENT_PHRASE, TIERS } from '../config/rules';

/**
 * Reusable Biometric Phrase Typing Panel (Register, Login, Dashboard Keystroke Reset)
 * Updates character highlights, live WPM bar, and tier pills via refs (zero keystroke re-renders).
 */
const KeystrokePhraseBox = memo(function KeystrokePhraseBox({
  idPrefix = 'keystroke',
  title = 'Type the following phrase to enroll your pattern:',
  keystroke,
  disabled = false,
}) {
  const { refs, handlers, resetKeystrokes } = keystroke;

  return (
    <div className="glass-tile space-y-3.5 p-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <label
          htmlFor={`${idPrefix}-phrase-input`}
          className="flex items-center gap-2 text-xs font-medium text-[#B9A7E8]"
        >
          <Keyboard className="h-3.5 w-3.5" aria-hidden="true" />
          <span>{title}</span>
        </label>

        <button
          type="button"
          data-cursor="Click"
          onClick={resetKeystrokes}
          disabled={disabled}
          className="glass-pill inline-flex items-center gap-1.5 px-3 py-1 text-[11px] font-semibold text-[#F5F3FA] hover:border-[#B9A7E8]/50 disabled:opacity-50"
        >
          <RotateCcw className="h-3 w-3 text-[#B9A7E8]" aria-hidden="true" />
          <span>RESET KEYSTROKES</span>
        </button>
      </div>

      {/* Target Phrase with Per-Character Highlighting */}
      <div
        aria-label={`Target phrase: ${ENROLLMENT_PHRASE}`}
        className="rounded-xl border border-white/10 bg-[#07050D]/55 px-3.5 py-2.5 font-mono text-sm leading-relaxed tracking-wide select-none sm:text-[15px]"
      >
        {ENROLLMENT_PHRASE.split('').map((ch, idx) => (
          <span
            key={idx}
            ref={(el) => {
              refs.charSpanRefs.current[idx] = el;
            }}
            className="text-[#B9A7E8]/40"
          >
            {ch}
          </span>
        ))}
      </div>

      {/* Paste/Drop/Autofill-Blocked Typing Input */}
      <input
        id={`${idPrefix}-phrase-input`}
        ref={refs.inputRef}
        type="text"
        disabled={disabled}
        autoComplete="new-password"
        autoCorrect="off"
        autoCapitalize="off"
        spellCheck={false}
        data-lpignore="true"
        data-form-type="other"
        placeholder="Start typing the exact phrase above..."
        onKeyDown={handlers.onKeyDown}
        onKeyUp={handlers.onKeyUp}
        onInput={handlers.onInput}
        onPaste={handlers.onPaste}
        onDrop={handlers.onDrop}
        className="w-full rounded-xl border border-white/15 bg-[#07050D]/70 px-3.5 py-2.5 font-mono text-sm text-[#F5F3FA] placeholder:text-[#B9A7E8]/40 focus:border-[#B9A7E8]/60 focus:outline-none disabled:opacity-50"
      />

      {/* Real-Time Speed Glass Progress Bar */}
      <div className="space-y-2">
        <div className="flex items-center justify-between text-xs">
          <span ref={refs.zoneLabelRef} className="text-[#B9A7E8]/85">
            Start typing to measure speed
          </span>
          <strong ref={refs.wpmTextRef} className="font-heading text-[#F5F3FA]">
            0 WPM
          </strong>
        </div>

        <div className="h-2.5 w-full overflow-hidden rounded-full border border-white/10 bg-[#07050D]/70">
          <div
            ref={refs.speedFillRef}
            className="h-full w-full origin-left rounded-full transition-transform duration-75"
            style={{
              transform: 'scaleX(0.02)',
              background: 'linear-gradient(90deg, #8E3E5C, #C4738E)',
            }}
          />
        </div>

        {/* Tier Labels Under Bar */}
        <div className="grid grid-cols-2 gap-1.5 pt-1 sm:grid-cols-4">
          {TIERS.map((tier, idx) => (
            <div
              key={tier.name}
              ref={(el) => {
                refs.tierBadgeRefs.current[idx] = el;
              }}
              className="glass-pill flex items-center justify-between px-2.5 py-1 text-[10px] font-medium text-[#B9A7E8]/70 transition-colors"
            >
              <span>{tier.name}</span>
              <span className="font-heading font-semibold">{tier.minWpm}+</span>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
});

export default KeystrokePhraseBox;
