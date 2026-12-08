import { memo, useState } from 'react';
import { Bug, Keyboard, RotateCcw } from 'lucide-react';
import { ENROLLMENT_PHRASE, TIERS } from '../config/rules';

/**
 * Reusable Biometric Phrase Typing Panel (Register, Login, Dashboard Keystroke Reset)
 * Updates character highlights, live WPM bar, live tier badge, and dev debug inspector via refs.
 */
const KeystrokePhraseBox = memo(function KeystrokePhraseBox({
  idPrefix = 'keystroke',
  title = 'Type the following phrase to enroll your pattern:',
  keystroke,
  disabled = false,
}) {
  const { refs, handlers, resetKeystrokes } = keystroke;
  const [showDebug, setShowDebug] = useState(false);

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

        <div className="flex items-center gap-2">
          {import.meta.env.DEV && (
            <button
              type="button"
              onClick={() => setShowDebug((v) => !v)}
              className="glass-pill inline-flex items-center gap-1 px-2.5 py-1 text-[10px] font-medium text-[#B9A7E8] hover:text-[#F5F3FA]"
            >
              <Bug className="h-3 w-3" aria-hidden="true" />
              <span>{showDebug ? 'Hide Debug' : 'Debug'}</span>
            </button>
          )}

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

      {/* Real <input> directly receives keydown/keyup/input with clipboard blocked */}
      <input
        id={`${idPrefix}-phrase-input`}
        ref={refs.inputRef}
        type="text"
        disabled={disabled}
        autoComplete="off"
        autoCorrect="off"
        autoCapitalize="off"
        spellCheck={false}
        data-lpignore="true"
        data-form-type="other"
        placeholder="Type the exact phrase above..."
        onKeyDown={handlers.onKeyDown}
        onKeyUp={handlers.onKeyUp}
        onInput={handlers.onInput}
        onPaste={handlers.onPaste}
        onCopy={handlers.onCopy}
        onCut={handlers.onCut}
        onDrop={handlers.onDrop}
        onContextMenu={handlers.onContextMenu}
        className="w-full rounded-xl border border-white/15 bg-[#07050D]/70 px-3.5 py-2.5 font-mono text-sm text-[#F5F3FA] placeholder:text-[#B9A7E8]/40 focus:border-[#B9A7E8]/60 focus:outline-none disabled:opacity-50"
      />

      {/* Live Speed Bar (transform: scaleX only) + Live Accuracy + Live Tier */}
      <div className="space-y-2">
        <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
          <span ref={refs.zoneLabelRef} className="text-[#B9A7E8]/85">
            Start typing to measure speed
          </span>
          <div className="flex items-center gap-2.5">
            <span ref={refs.accuracyTextRef} className="text-[11px] text-[#B9A7E8]/80">
              100% acc
            </span>
            <span
              ref={refs.tierLiveRef}
              className="glass-pill px-2 py-0.5 text-[11px] font-medium text-[#B9A7E8]"
            >
              Tier: —
            </span>
            <strong ref={refs.wpmTextRef} className="font-heading text-[#F5F3FA]">
              0 WPM
            </strong>
          </div>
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

      {/* Dev-Only Keystroke Telemetry Inspector */}
      {import.meta.env.DEV && showDebug && (
        <pre
          ref={refs.debugPreRef}
          className="max-h-40 overflow-auto rounded-xl border border-white/10 bg-[#07050D]/90 p-2.5 font-mono text-[10px] text-[#B9A7E8]"
        />
      )}
    </div>
  );
});

export default KeystrokePhraseBox;
