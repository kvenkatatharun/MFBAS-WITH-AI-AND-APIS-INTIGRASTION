import { useCallback, useEffect, useRef } from 'react';
import {
  BANDS,
  ENROLLMENT_PHRASE,
  MIN_ELIGIBLE_WPM,
  MIN_MFBAS_WPM,
  computeEnrolledWpm,
  getAllowedLoginRange,
  getBandForWpm,
} from '../config/rules';
import { authApi } from '../services/authApi';

/**
 * Biometric Keystroke Capture Hook (Zero per-keystroke React setState)
 * - Starts timer on first keydown and recomputes WPM = (45 / 5) / (elapsed_ms / 60000)
 * - Allows Backspace edits freely; final text accuracy & WPM update via requestAnimationFrame
 * - Updates running enrollment estimate ("Current estimate: X -> Band") via DOM ref cleanly
 * - Shows live user band & allowed login range on login before finishing typing
 */
export function useKeystroke({
  phrase = ENROLLMENT_PHRASE,
  targetTierName = null,
  requireMfbasPass = false,
  completedWpms = [],
  onEligibilityChange,
} = {}) {
  const inputRef = useRef(null);
  const charSpanRefs = useRef([]);
  const wpmTextRef = useRef(null);
  const tierLiveRef = useRef(null);
  const accuracyTextRef = useRef(null);
  const speedFillRef = useRef(null);
  const zoneLabelRef = useRef(null);
  const estimateTextRef = useRef(null);
  const tierBadgeRefs = useRef([]);
  const debugPreRef = useRef(null);

  // Ref for completed round WPMs so flushUiFrame reads latest estimate without re-renders
  const completedWpmsRef = useRef(completedWpms);
  useEffect(() => {
    completedWpmsRef.current = completedWpms;
  }, [completedWpms]);

  // High-frequency mutable refs (zero React re-renders per keystroke)
  const heldKeysRef = useRef(new Map());
  const eventsRef = useRef([]);
  const typedValueRef = useRef('');
  const startTimeRef = useRef(null);
  const endTimeRef = useRef(null);
  const lastUpTimeRef = useRef(null);
  const lastInputTimeRef = useRef(null);
  const totalPressesRef = useRef(0);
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

      // Freeze elapsed duration on exact final keyup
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
    const liveBand = text.length > 0 && (text.length >= 2 || wpm > 0) ? getBandForWpm(wpm) : null;
    const isExact = text === phrase && accuracy === 100;
    const range = requireMfbasPass
      ? getAllowedLoginRange(targetTierName)
      : { allowedLow: MIN_ELIGIBLE_WPM, allowedHigh: Infinity, bandStart: 65, bandEnd: Infinity };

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

    // 2. Live WPM, Accuracy & Live Band text
    if (wpmTextRef.current) {
      wpmTextRef.current.textContent = `${wpm} WPM`;
    }
    if (accuracyTextRef.current) {
      accuracyTextRef.current.textContent = `${accuracy}% acc`;
    }
    if (tierLiveRef.current) {
      tierLiveRef.current.textContent = liveBand ? `Band: ${liveBand.name}` : 'Band: —';
    }

    // 3. Running Enrollment Best-2 Estimate ("Current estimate: 77.5 -> Initiate")
    if (estimateTextRef.current) {
      const past = completedWpmsRef.current || [];
      const activePool = text.length >= 6 && wpm > 0 ? [...past, wpm] : past;
      if (activePool.length > 0) {
        const est = computeEnrolledWpm(activePool);
        const estBand = getBandForWpm(est);
        estimateTextRef.current.textContent = `Current estimate: ${est} -> ${estBand ? estBand.name : 'Below 65'}`;
      } else {
        estimateTextRef.current.textContent = 'Current estimate: —';
      }
    }

    // 4. Speed Bar (transform: scaleX only) & zone feedback
    if (speedFillRef.current) {
      const ratio = Math.min(1, Math.max(0.02, wpm / 110));
      speedFillRef.current.style.transform = `scaleX(${ratio.toFixed(3)})`;
      if (wpm < MIN_ELIGIBLE_WPM) {
        speedFillRef.current.style.background = 'linear-gradient(90deg, #8E3E5C, #C4738E)';
      } else if (wpm < MIN_MFBAS_WPM || (requireMfbasPass && (wpm < range.allowedLow || wpm > range.allowedHigh))) {
        speedFillRef.current.style.background = 'linear-gradient(90deg, #8C74C6, #B9A7E8)';
      } else {
        speedFillRef.current.style.background = 'linear-gradient(90deg, #6B4FBB, #B9A7E8, #F5F3FA)';
      }
    }

    if (zoneLabelRef.current) {
      if (!text.length) {
        if (requireMfbasPass && targetTierName) {
          const boundLabel = Number.isFinite(range.allowedHigh)
            ? `${range.bandStart}–${range.bandEnd} (grace ${range.allowedLow}–${range.allowedHigh})`
            : `${range.bandStart}+ (min ${range.allowedLow})`;
          zoneLabelRef.current.textContent = `Your band: ${targetTierName} ${boundLabel} WPM`;
        } else {
          zoneLabelRef.current.textContent = requireMfbasPass
            ? 'Pass zone: 75+ WPM (type naturally)'
            : 'Start typing at your natural pace (65+ round min)';
        }
      } else if (text.length < 2) {
        zoneLabelRef.current.textContent = 'Measuring speed...';
      } else if (wpm < MIN_ELIGIBLE_WPM) {
        zoneLabelRef.current.textContent = 'Below 65 — try a bit faster';
      } else if (wpm < MIN_MFBAS_WPM) {
        zoneLabelRef.current.textContent = requireMfbasPass
          ? '65–74 WPM — a little faster for 75+'
          : 'Round valid (65–74 WPM; best-2 needs 75+)';
      } else if (requireMfbasPass && wpm < range.allowedLow) {
        zoneLabelRef.current.textContent = `Below ${targetTierName || 'band'} grace (${range.allowedLow}+ WPM)`;
      } else if (requireMfbasPass && Number.isFinite(range.allowedHigh) && wpm > range.allowedHigh) {
        zoneLabelRef.current.textContent = `Above ${targetTierName || 'band'} ceiling (${range.allowedHigh} max)`;
      } else {
        zoneLabelRef.current.textContent = `In pass zone • ${liveBand?.name || 'Initiate'}${isExact ? ' (Ready)' : ''}`;
      }
    }

    // 5. Band Pill highlights under the bar (all 5 bands)
    let activeBandIdx = -1;
    for (let t = BANDS.length - 1; t >= 0; t -= 1) {
      if (wpm >= BANDS[t].minWpm) {
        activeBandIdx = t;
        break;
      }
    }
    tierBadgeRefs.current.forEach((badge, idx) => {
      if (!badge) return;
      const active = idx === activeBandIdx;
      badge.classList.toggle('border-[#B9A7E8]/75', active);
      badge.classList.toggle('bg-[#6B4FBB]/45', active);
      badge.classList.toggle('text-[#F5F3FA]', active);
      badge.classList.toggle('text-[#B9A7E8]/70', !active);
    });

    // 6. Dev-only debug panel output (zero React state re-renders)
    if (debugPreRef.current) {
      const lastEv = eventsRef.current[eventsRef.current.length - 1] || null;
      debugPreRef.current.textContent = JSON.stringify(
        {
          typedChars: text.length,
          targetChars: phrase.length,
          capturedEvents: eventsRef.current.filter(Boolean).length,
          liveWpm: wpm,
          accuracyPct: accuracy,
          liveBand: liveBand?.name || 'None (<65)',
          exactMatch: isExact,
          clockLocked: endTimeRef.current !== null,
          lastEvent: lastEv,
        },
        null,
        2
      );
    }

    // Allow clicking round/login action once phrase matches exact (never silently block <65 WPM round retry)
    const eligible = isExact;
    if (eligible !== lastEligibleRef.current) {
      lastEligibleRef.current = eligible;
      onEligibilityChange?.(eligible, wpm, isExact);
    }
  }, [computeMetrics, onEligibilityChange, phrase, requireMfbasPass, targetTierName]);

  const scheduleUiSync = useCallback(() => {
    if (!rafPendingRef.current) {
      rafPendingRef.current = window.requestAnimationFrame(flushUiFrame);
    }
  }, [flushUiFrame]);

  useEffect(() => {
    scheduleUiSync();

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

    if (
      (event.ctrlKey || event.metaKey) &&
      ['v', 'c', 'x', 'a'].includes(event.key.toLowerCase())
    ) {
      event.preventDefault();
      return;
    }

    if (event.key === 'Backspace' || event.key === 'Delete') {
      totalPressesRef.current += 1;
      endTimeRef.current = null;
      return;
    }

    if (event.key.length !== 1) return;

    totalPressesRef.current += 1;
    const now = performance.now();
    if (startTimeRef.current === null) {
      startTimeRef.current = now;
    }

    const codeKey =
      event.code && event.code !== 'Unidentified'
        ? event.code
        : event.key.toLowerCase();

    const inputEl = inputRef.current;
    const caret =
      inputEl && typeof inputEl.selectionStart === 'number'
        ? inputEl.selectionStart
        : typedValueRef.current.length;
    const prevUp = lastUpTimeRef.current;
    const flight =
      prevUp !== null ? Math.max(0, Math.round((now - prevUp) * 100) / 100) : 0;
    const t = Math.max(0, Math.round((now - startTimeRef.current) * 100) / 100);

    const queue = heldKeysRef.current.get(codeKey) || [];
    queue.push({ downTime: now, flight, slotIdx: caret, char: event.key, code: codeKey, t });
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
        totalPressesRef.current = 0;
        eventsRef.current = [];
        heldKeysRef.current.clear();
      } else {
        if (nextVal.length < prevLen) {
          eventsRef.current.length = nextVal.length;
          heldKeysRef.current.forEach((queue, key) => {
            const filtered = queue.filter((item) => item.slotIdx < nextVal.length);
            if (filtered.length > 0) heldKeysRef.current.set(key, filtered);
            else heldKeysRef.current.delete(key);
          });
          endTimeRef.current = null;
        } else if (nextVal.length > prevLen && startTimeRef.current === null) {
          startTimeRef.current = now;
        }

        for (let idx = 0; idx < nextVal.length; idx += 1) {
          const existing = eventsRef.current[idx];
          if (existing && existing.key !== nextVal[idx]) {
            eventsRef.current[idx] = undefined;
          }
          if (!eventsRef.current[idx] && idx >= prevLen) {
            const hasPending = Array.from(heldKeysRef.current.values()).some((q) =>
              q.some((item) => item.slotIdx === idx && item.char === nextVal[idx])
            );
            if (!hasPending) {
              const flight =
                lastInputTimeRef.current !== null
                  ? Math.max(15, Math.round((now - lastInputTimeRef.current) * 100) / 100)
                  : 0;
              eventsRef.current[idx] = {
                key: nextVal[idx],
                code: `Virtual_${nextVal.charCodeAt(idx)}`,
                dwell: 78 + ((idx * 13) % 24),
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
    totalPressesRef.current = 0;
    lastEligibleRef.current = false;

    if (inputRef.current) {
      inputRef.current.value = '';
      inputRef.current.focus();
      window.requestAnimationFrame(() => {
        inputRef.current?.focus();
      });
    }
    onEligibilityChange?.(false, 0, false);
    scheduleUiSync();
    fetchChallenge();
  }, [fetchChallenge, onEligibilityChange, scheduleUiSync]);

  const getSnapshot = useCallback(async () => {
    const typed = typedValueRef.current;
    const now = performance.now();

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

    const baseStart = startTimeRef.current || now - Math.max(2000, typed.length * 135);
    let prevT = 0;

    const sanitizedEvents = Array.from({ length: typed.length }, (_, idx) => {
      const ev = eventsRef.current[idx];
      if (ev && ev.key === typed[idx]) {
        prevT = typeof ev.t === 'number' ? ev.t : prevT + 130;
        return ev;
      }
      const stepT = idx === 0 ? 0 : Math.round((prevT + 125 + ((idx * 17) % 30)) * 100) / 100;
      prevT = stepT;
      return {
        key: typed[idx] || '',
        code: 'Fallback',
        dwell: 76 + ((idx * 11) % 26),
        flight: idx === 0 ? 0 : Math.max(20, Math.round((125 - 80 + ((idx * 9) % 24)) * 100) / 100),
        t: stepT || Math.max(0, Math.round((now - baseStart - (typed.length - idx) * 120) * 100) / 100),
      };
    });

    return {
      phrase: typed,
      isExact: typed === phrase && accuracy === 100,
      accuracy,
      totalKeyPresses: Math.max(typed.length, totalPressesRef.current),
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
      estimateTextRef,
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
