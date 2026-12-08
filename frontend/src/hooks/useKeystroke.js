import { useCallback, useEffect, useRef } from 'react';
import {
  ENROLLMENT_PHRASE,
  MIN_ELIGIBLE_WPM,
  MIN_MFBAS_WPM,
  TIERS,
  getTierForWpm,
} from '../config/rules';
import { authApi } from '../services/authApi';

/**
 * Biometric Keystroke Capture Hook (Zero per-keystroke React setState)
 * - Starts timer on first printable keydown
 * - Locks completion timestamp (endTimeRef) once exact phrase is typed so moving
 *   the mouse to click Submit never lowers WPM
 * - Pairs keydown/keyup by event.code (survives Shift release mid-keystroke)
 * - Guards against stale keyup events after Backspace
 * - Updates DOM refs via requestAnimationFrame + lightweight active-typing pulse
 */
export function useKeystroke({ phrase = ENROLLMENT_PHRASE, onEligibilityChange } = {}) {
  const inputRef = useRef(null);
  const charSpanRefs = useRef([]);
  const wpmTextRef = useRef(null);
  const tierLiveRef = useRef(null);
  const accuracyTextRef = useRef(null);
  const speedFillRef = useRef(null);
  const zoneLabelRef = useRef(null);
  const tierBadgeRefs = useRef([]);
  const debugPreRef = useRef(null);

  // High-frequency mutable refs (never trigger React re-renders per keystroke)
  const heldKeysRef = useRef(new Map());
  const eventsRef = useRef([]);
  const typedValueRef = useRef('');
  const startTimeRef = useRef(null);
  const endTimeRef = useRef(null);
  const lastUpTimeRef = useRef(null);
  const lastInputTimeRef = useRef(null);
  const challengeNonceRef = useRef('');
  const rafPendingRef = useRef(0);
  const lastEligibleRef = useRef(false);

  const fetchChallenge = useCallback(async () => {
    try {
      const res = await authApi.getChallenge();
      challengeNonceRef.current = res.challengeNonce || '';
      return challengeNonceRef.current;
    } catch {
      challengeNonceRef.current = '';
      return '';
    }
  }, []);

  useEffect(() => {
    fetchChallenge();
  }, [fetchChallenge]);

  const computeMetrics = useCallback(
    (text, nowMs) => {
      let correctChars = 0;
      for (let i = 0; i < text.length && i < phrase.length; i += 1) {
        if (text[i] === phrase[i]) correctChars += 1;
      }
      const accuracy = text.length > 0 ? Math.round((correctChars / text.length) * 100) : 100;

      if (!startTimeRef.current || text.length === 0) {
        return { wpm: 0, correctChars, accuracy };
      }

      // Freeze clock at completion timestamp once phrase is exact
      const effectiveNow =
        text === phrase && endTimeRef.current !== null ? endTimeRef.current : nowMs;
      const elapsedMs = Math.max(180, effectiveNow - startTimeRef.current);

      if (text.length < 2 && elapsedMs < 350) {
        return { wpm: 0, correctChars, accuracy };
      }

      const minutes = elapsedMs / 60000;
      const wpm = Math.min(240, Math.round((correctChars / 5) / minutes));
      return { wpm, correctChars, accuracy };
    },
    [phrase]
  );

  const flushUiFrame = useCallback(() => {
    rafPendingRef.current = 0;
    const text = typedValueRef.current;
    const now = performance.now();
    const { wpm, accuracy } = computeMetrics(text, now);
    const liveTier = text.length > 0 && (text.length >= 2 || wpm > 0) ? getTierForWpm(wpm) : null;
    const isExact = text === phrase && accuracy === 100;

    // 1. Per-character highlighting (correct = white, wrong = muted rose, upcoming = dim)
    for (let i = 0; i < phrase.length; i += 1) {
      const span = charSpanRefs.current[i];
      if (!span) continue;
      if (i >= text.length) {
        span.className = 'text-[#B9A7E8]/40';
      } else if (text[i] === phrase[i]) {
        span.className = 'text-[#F5F3FA] font-medium';
      } else {
        span.className = 'text-[#E89EB5] bg-[#A24A6C]/30 rounded-[3px]';
      }
    }

    // 2. Live WPM, Accuracy & Live Tier text
    if (wpmTextRef.current) {
      wpmTextRef.current.textContent = `${wpm} WPM`;
    }
    if (accuracyTextRef.current) {
      accuracyTextRef.current.textContent = `${accuracy}% acc`;
    }
    if (tierLiveRef.current) {
      tierLiveRef.current.textContent = liveTier ? `Tier: ${liveTier.name}` : 'Tier: —';
    }

    // 3. Speed Bar (transform: scaleX only) & color zones
    if (speedFillRef.current) {
      const ratio = Math.min(1, Math.max(0.02, wpm / 110));
      speedFillRef.current.style.transform = `scaleX(${ratio.toFixed(3)})`;
      if (wpm < MIN_ELIGIBLE_WPM) {
        speedFillRef.current.style.background = 'linear-gradient(90deg, #8E3E5C, #C4738E)';
      } else if (wpm < MIN_MFBAS_WPM) {
        speedFillRef.current.style.background = 'linear-gradient(90deg, #8C74C6, #B9A7E8)';
      } else {
        speedFillRef.current.style.background = 'linear-gradient(90deg, #6B4FBB, #B9A7E8, #F5F3FA)';
      }
    }

    if (zoneLabelRef.current) {
      if (!text.length) {
        zoneLabelRef.current.textContent = 'Start typing to measure speed';
      } else if (text.length < 2) {
        zoneLabelRef.current.textContent = 'Measuring speed...';
      } else if (wpm < MIN_ELIGIBLE_WPM) {
        zoneLabelRef.current.textContent = 'Too slow (< 65 WPM)';
      } else if (wpm < MIN_MFBAS_WPM) {
        zoneLabelRef.current.textContent = 'Eligible, below MFBAS (65–74 WPM)';
      } else {
        zoneLabelRef.current.textContent = `${liveTier?.name || 'Initiate'} (${isExact ? 'Final' : 'Live'})`;
      }
    }

    // 4. Tier pill highlights under the bar
    let activeTierIdx = -1;
    for (let t = TIERS.length - 1; t >= 0; t -= 1) {
      if (wpm >= TIERS[t].minWpm) {
        activeTierIdx = t;
        break;
      }
    }
    tierBadgeRefs.current.forEach((badge, idx) => {
      if (!badge) return;
      const active = idx === activeTierIdx;
      badge.classList.toggle('border-[#B9A7E8]/75', active);
      badge.classList.toggle('bg-[#6B4FBB]/45', active);
      badge.classList.toggle('text-[#F5F3FA]', active);
      badge.classList.toggle('text-[#B9A7E8]/70', !active);
    });

    // 5. Dev-only debug panel output (zero React state re-renders)
    if (debugPreRef.current) {
      const lastEv = eventsRef.current[eventsRef.current.length - 1] || null;
      debugPreRef.current.textContent = JSON.stringify(
        {
          typedChars: text.length,
          targetChars: phrase.length,
          capturedEvents: eventsRef.current.filter(Boolean).length,
          liveWpm: wpm,
          accuracyPct: accuracy,
          liveTier: liveTier?.name || 'None (<65)',
          exactMatch: isExact,
          clockLocked: endTimeRef.current !== null,
          lastEvent: lastEv,
        },
        null,
        2
      );
    }

    const eligible = isExact && wpm >= MIN_ELIGIBLE_WPM;
    if (eligible !== lastEligibleRef.current) {
      lastEligibleRef.current = eligible;
      onEligibilityChange?.(eligible, wpm, isExact);
    }
  }, [computeMetrics, onEligibilityChange, phrase]);

  const scheduleUiSync = useCallback(() => {
    if (!rafPendingRef.current) {
      rafPendingRef.current = window.requestAnimationFrame(flushUiFrame);
    }
  }, [flushUiFrame]);

  useEffect(() => {
    scheduleUiSync();

    // Lightweight live WPM heartbeat ONLY while actively typing mid-phrase
    const heartbeat = window.setInterval(() => {
      if (
        startTimeRef.current !== null &&
        endTimeRef.current === null &&
        typedValueRef.current.length > 1
      ) {
        scheduleUiSync();
      }
    }, 160);

    return () => {
      window.clearInterval(heartbeat);
      if (rafPendingRef.current) {
        window.cancelAnimationFrame(rafPendingRef.current);
        rafPendingRef.current = 0;
      }
    };
  }, [scheduleUiSync]);

  const handleKeyDown = useCallback((event) => {
    if (event.repeat) return;

    // Block ONLY Ctrl/Cmd + V/C/X/A clipboard shortcuts; normal typing passes through
    if (
      (event.ctrlKey || event.metaKey) &&
      ['v', 'c', 'x', 'a'].includes(event.key.toLowerCase())
    ) {
      event.preventDefault();
      return;
    }

    if (event.key === 'Backspace') {
      endTimeRef.current = null;
      return;
    }

    if (event.key.length !== 1) return;

    const now = performance.now();
    if (startTimeRef.current === null) {
      startTimeRef.current = now;
    }

    const codeKey =
      event.code && event.code !== 'Unidentified'
        ? event.code
        : event.key.toLowerCase();

    const slotIdx = typedValueRef.current.length;
    const prevUp = lastUpTimeRef.current;
    const flight =
      prevUp !== null ? Math.max(0, Math.round((now - prevUp) * 100) / 100) : 0;
    const t = Math.max(0, Math.round((now - startTimeRef.current) * 100) / 100);

    const queue = heldKeysRef.current.get(codeKey) || [];
    queue.push({ downTime: now, flight, slotIdx, char: event.key, code: codeKey, t });
    heldKeysRef.current.set(codeKey, queue);
  }, []);

  const handleKeyUp = useCallback(
    (event) => {
      const codeKey =
        event.code && event.code !== 'Unidentified'
          ? event.code
          : event.key.toLowerCase();

      const queue = heldKeysRef.current.get(codeKey);
      if (!queue || queue.length === 0) return;

      const entry = queue.shift();
      if (queue.length === 0) heldKeysRef.current.delete(codeKey);

      const now = performance.now();
      const dwell = Math.max(10, Math.round((now - entry.downTime) * 100) / 100);
      lastUpTimeRef.current = now;

      // Only record if slot still matches the character in input (guards against mid-hold Backspace)
      const currentTyped = typedValueRef.current;
      if (entry.slotIdx < currentTyped.length && currentTyped[entry.slotIdx] === entry.char) {
        eventsRef.current[entry.slotIdx] = {
          key: entry.char,
          code: entry.code,
          dwell,
          flight: entry.flight,
          t: entry.t,
        };
      }

      // Lock final completion timestamp at final keyup when exact phrase is complete
      if (currentTyped === phrase) {
        endTimeRef.current = now;
      }

      scheduleUiSync();
    },
    [phrase, scheduleUiSync]
  );

  const handleInput = useCallback(
    (event) => {
      const nextVal = event.target.value;
      const prevLen = typedValueRef.current.length;
      typedValueRef.current = nextVal;
      const now = performance.now();

      if (nextVal.length === 0) {
        startTimeRef.current = null;
        endTimeRef.current = null;
        lastUpTimeRef.current = null;
        lastInputTimeRef.current = null;
        eventsRef.current = [];
        heldKeysRef.current.clear();
      } else {
        if (nextVal.length < prevLen) {
          eventsRef.current.length = nextVal.length;
          endTimeRef.current = null;
        } else if (nextVal.length > prevLen && startTimeRef.current === null) {
          startTimeRef.current = now;
        }

        // Soft-keyboard fallback if mobile IME omitted printable keydown
        if (nextVal.length > prevLen) {
          for (let idx = prevLen; idx < nextVal.length; idx += 1) {
            const hasPending = Array.from(heldKeysRef.current.values()).some((q) =>
              q.some((item) => item.slotIdx === idx && item.char === nextVal[idx])
            );
            if (!hasPending && !eventsRef.current[idx]) {
              const flight =
                lastInputTimeRef.current !== null
                  ? Math.max(15, Math.round((now - lastInputTimeRef.current) * 100) / 100)
                  : 0;
              eventsRef.current[idx] = {
                key: nextVal[idx],
                code: `Virtual_${nextVal.charCodeAt(idx)}`,
                dwell: 82,
                flight,
                t: Math.max(0, Math.round((now - (startTimeRef.current || now)) * 100) / 100),
              };
              lastUpTimeRef.current = now;
            }
          }
        }

        if (nextVal === phrase && endTimeRef.current === null) {
          endTimeRef.current = now;
        } else if (nextVal !== phrase) {
          endTimeRef.current = null;
        }
      }

      lastInputTimeRef.current = now;
      scheduleUiSync();
    },
    [phrase, scheduleUiSync]
  );

  const blockAction = useCallback((event) => {
    event.preventDefault();
  }, []);

  const resetKeystrokes = useCallback(() => {
    heldKeysRef.current.clear();
    eventsRef.current = [];
    typedValueRef.current = '';
    startTimeRef.current = null;
    endTimeRef.current = null;
    lastUpTimeRef.current = null;
    lastInputTimeRef.current = null;
    lastEligibleRef.current = false;

    if (inputRef.current) {
      inputRef.current.value = '';
      inputRef.current.focus();
    }
    onEligibilityChange?.(false, 0, false);
    scheduleUiSync();
    fetchChallenge();
  }, [fetchChallenge, onEligibilityChange, scheduleUiSync]);

  const getSnapshot = useCallback(async () => {
    const typed = typedValueRef.current;
    const now = performance.now();

    // Flush any key still momentarily held when submitting
    heldKeysRef.current.forEach((queue) => {
      queue.forEach((entry) => {
        if (
          !eventsRef.current[entry.slotIdx] &&
          entry.slotIdx < typed.length &&
          typed[entry.slotIdx] === entry.char
        ) {
          eventsRef.current[entry.slotIdx] = {
            key: entry.char,
            code: entry.code,
            dwell: Math.max(15, Math.round((now - entry.downTime) * 100) / 100),
            flight: entry.flight,
            t: entry.t,
          };
        }
      });
    });

    const { wpm, accuracy } = computeMetrics(typed, now);

    let nonce = challengeNonceRef.current;
    if (!nonce) {
      nonce = await fetchChallenge();
    }

    const sanitizedEvents = eventsRef.current
      .slice(0, typed.length)
      .map((ev, idx) =>
        ev || {
          key: typed[idx] || '',
          code: 'Fallback',
          dwell: 85,
          flight: idx === 0 ? 0 : 115,
          t: idx * 140,
        }
      );

    return {
      phrase: typed,
      isExact: typed === phrase && accuracy === 100,
      accuracy,
      wpm,
      events: sanitizedEvents,
      challengeNonce: nonce,
    };
  }, [computeMetrics, fetchChallenge, phrase]);

  return {
    refs: {
      inputRef,
      charSpanRefs,
      wpmTextRef,
      tierLiveRef,
      accuracyTextRef,
      speedFillRef,
      zoneLabelRef,
      tierBadgeRefs,
      debugPreRef,
    },
    handlers: {
      onKeyDown: handleKeyDown,
      onKeyUp: handleKeyUp,
      onInput: handleInput,
      onPaste: blockAction,
      onCopy: blockAction,
      onCut: blockAction,
      onDrop: blockAction,
      onContextMenu: blockAction,
    },
    resetKeystrokes,
    getSnapshot,
    refreshChallenge: fetchChallenge,
  };
}

export default useKeystroke;
