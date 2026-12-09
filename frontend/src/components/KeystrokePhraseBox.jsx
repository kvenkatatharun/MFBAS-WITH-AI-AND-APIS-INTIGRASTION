import { memo, useState } from 'react';
import { Bug, Keyboard, RotateCcw } from 'lucide-react';
import {
  BANDS,
  ENROLLMENT_PHRASE,
  MIN_MFBAS_WPM,
  getAllowedLoginRange,
} from '../config/rules';

/**
 * Reusable Biometric Phrase Typing Panel (Register, Login, Dashboard Reset)
 * - Displays Round X of 3, live best-2 estimate, live speed bar with band range window, and all 5 bands
 * - Zero per-keystroke React state updates; zero backdrop-filter on small badges
 */
const KeystrokePhraseBox = memo(function KeystrokePhraseBox({
  idPrefix = 'keystroke',
  title = 'Type the following phrase:',
  roundLabel = '',
  showEstimate = false,
  targetTierName = null,
  requireMfbasPass = false,
  keystroke,
  disabled = false,
}) {
  const { refs, handlers, resetKeystrokes } = keystroke;
  const [showDebug, setShowDebug] = useState(false);

  const range = requireMfbasPass
    ? getAllowedLoginRange(targetTierName)
    : { allowedLow: MIN_MFBAS_WPM, allowedHigh: Infinity };
  const rangeLeftPct = Math.min(92, Math.max(0, (range.allowedLow / 110) * 100));
  const rangeRightPct = Number.isFinite(range.allowedHigh)
    ? Math.max(0, 100 - Math.min(100, (range.allowedHigh / 110) * 100))
    : 0;
  const mfbasLinePct = (MIN_MFBAS_WPM / 110) * 100;

  return (
    <div className="glass-tile space-y-3.5 p-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <label
            htmlFor={`${idPrefix}-phrase-input`}
            className="flex items-center gap-2 text-xs font-medium text-[#B9A7E8]"
          >
            <Keyboard className="h-3.5 w-3.5" aria-hidden="true" />
            <span>{title}</span>
          </label>
          {roundLabel && (
            <span className="glass-pill border-[#B9A7E8]/45 bg-[#6B4FBB]/35 px-2.5 py-0.5 text-[10px] font-semibold tracking-wider text-[#F5F3FA] uppercase">
              {roundLabel}
            </span>
          )}
        </div>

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

      {/* Real <input> uses readOnly instead of disabled while submitting so .focus() never blurs on retry */}
      <input
        id={`${idPrefix}-phrase-input`}
        ref={refs.inputRef}
        type="text"
        readOnly={disabled}
        autoComplete="off"
        autoCorrect="off"
        autoCapitalize="off"
        spellCheck={false}
        data-lpignore="true"
        data-form-type="other"
        placeholder="Type naturally — Backspace typos are OK..."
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

      {/* Live Speed Bar (transform: scaleX only) + Locked Band Range + Estimate */}
      <div className="space-y-2">
        <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
          <span ref={refs.zoneLabelRef} className="text-[#B9A7E8]/85">
            {requireMfbasPass && targetTierName
              ? `Your band: ${targetTierName}`
              : 'Start typing to measure speed'}
          </span>
          <div className="flex items-center gap-2.5">
            <span ref={refs.accuracyTextRef} className="text-[11px] text-[#B9A7E8]/80">
              100% acc
            </span>
            <span
              ref={refs.tierLiveRef}
              className="glass-pill px-2 py-0.5 text-[11px] font-medium text-[#B9A7E8]"
            >
              Band: —
            </span>
            <strong ref={refs.wpmTextRef} className="font-heading text-[#F5F3FA]">
              0 WPM
            </strong>
          </div>
        </div>

        <div className="relative h-3 w-full overflow-hidden rounded-full border border-white/10 bg-[#07050D]/75">
          {/* Shaded User Band Pass Window [allowedLow .. allowedHigh] */}
          <div
            aria-hidden="true"
            className="pointer-events-none absolute inset-y-0 bg-[#6B4FBB]/25"
            style={{
              left: `${rangeLeftPct.toFixed(1)}%`,
              right: `${rangeRightPct.toFixed(1)}%`,
            }}
          />
          {/* 75 WPM MFBAS Floor Marker */}
          <div
            aria-hidden="true"
            title="75+ WPM MFBAS minimum"
            className="pointer-events-none absolute inset-y-0 z-10 w-px bg-[#F5F3FA]/45"
            style={{ left: `${mfbasLinePct.toFixed(1)}%` }}
          />
          <div
            ref={refs.speedFillRef}
            className="relative z-20 h-full w-full origin-left rounded-full transition-transform duration-75"
            style={{
              transform: 'scaleX(0.02)',
              background: 'linear-gradient(90deg, #8E3E5C, #C4738E)',
            }}
          />
        </div>

        {showEstimate && (
          <div
            ref={refs.estimateTextRef}
            className="text-[11px] font-medium text-[#DCD3FA]"
          >
            Current estimate: —
          </div>
        )}

        {/* Five 5-WPM Band Pills Under Bar */}
        <div className="grid grid-cols-2 gap-1.5 pt-1 sm:grid-cols-5">
          {BANDS.map((band, idx) => {
            const isUserTarget = targetTierName && band.name === targetTierName;
            const rangeText = Number.isFinite(band.maxWpm)
              ? `${band.minWpm}–${band.maxWpm}`
              : `${band.minWpm}+`;
            return (
              <div
                key={band.name}
                ref={(el) => {
                  refs.tierBadgeRefs.current[idx] = el;
                }}
                className={`glass-pill flex items-center justify-between px-2 py-1 text-[10px] font-medium transition-colors ${
                  isUserTarget
                    ? 'ring-1 ring-[#B9A7E8]/75 text-[#F5F3FA]'
                    : 'text-[#B9A7E8]/70'
                }`}
              >
                <span className="truncate">
                  {band.name}
                  {isUserTarget ? ' ★' : ''}
                </span>
                <span className="font-heading font-semibold">{rangeText}</span>
              </div>
            );
          })}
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
