import { useCallback, useEffect, useRef } from 'react';
import { ENROLLMENT_PHRASE, MIN_ELIGIBLE_WPM, MIN_MFBAS_WPM, TIERS } from '../config/rules';
import { authApi } from '../services/authApi';

/**
 * High-Performance Biometric Keystroke Capture Hook
 * - Measures dwell (keyup - keydown) and flight (this keydown - previous keyup) via performance.now()
 * - Ignores event.repeat and tracks multiple simultaneously held keys via a Map
 * - Stores captured events in a ref and updates DOM visuals via requestAnimationFrame (no React state per keystroke)
 */
export function useKeystroke({ phrase = ENROLLMENT_PHRASE, onEligibilityChange } = {}) {
  const inputRef = useRef(null);
  const charSpanRefs = useRef([]);
  const wpmTextRef = useRef(null);
  const speedFillRef = useRef(null);
  const zoneLabelRef = useRef(null);
  const tierBadgeRefs = useRef([]);

  // High-frequency refs (zero React re-renders)
  const heldKeysRef = useRef(new Map());
  const eventsRef = useRef([]);
  const typedValueRef = useRef('');
  const startTimeRef = useRef(null);
  const lastUpTimeRef = useRef(null);
  const liveWpmRef = useRef(0);
  const challengeNonceRef = useRef('');
  const rafPendingRef = useRef(0);
  const lastEligibleRef = useRef(false);

  const fetchChallenge = useCallback(async () => {
    try {
      const res = await authApi.getChallenge();
      challengeNonceRef.current = res.challengeNonce || '';
    } catch {
      challengeNonceRef.current = '';
    }
  }, []);

  useEffect(() => {
    fetchChallenge();
  }, [fetchChallenge]);

  const computeCurrentWpm = useCallback((text, nowMs) => {
    if (!startTimeRef.current || !text.length) return 0;
    let correctChars = 0;
    for (let i = 0; i < text.length && i < phrase.length; i += 1) {
      if (text[i] === phrase[i]) correctChars += 1;
    }
    const elapsedMin = Math.max(0.012, (nowMs - startTimeRef.current) / 60000);
    return Math.min(260, Math.round((correctChars / 5) / elapsedMin));
  }, [phrase]);

  const flushUiFrame = useCallback(() => {
    rafPendingRef.current = 0;
    const text = typedValueRef.current;
    const now = performance.now();
    const wpm = computeCurrentWpm(text, now);
    liveWpmRef.current = wpm;

    // 1. Update per-character spans (correct = white, wrong = muted rose, upcoming = dim)
    for (let i = 0; i < phrase.length; i += 1) {
      const span = charSpanRefs.current[i];
      if (!span) continue;
      if (i >= text.length) {
        span.className = 'text-[#B9A7E8]/40';
      } else if (text[i] === phrase[i]) {
        span.className = 'text-[#F5F3FA] font-medium';
      } else {
        span.className = 'text-[#E89EB5] bg-[#A24A6C]/25 rounded-[3px]';
      }
    }

    // 2. Update WPM readout & speed bar (transform scaleX only)
    if (wpmTextRef.current) {
      wpmTextRef.current.textContent = `${wpm} WPM`;
    }

    if (speedFillRef.current) {
      const ratio = Math.min(1, Math.max(0.02, wpm / 110));
      speedFillRef.current.style.transform = `scaleX(${ratio.toFixed(3)})`;
      if (wpm < MIN_ELIGIBLE_WPM) {
        speedFillRef.current.style.background = 'linear-gradient(90deg, #8E3E5C, #C4738E)';
      } else if (wpm < MIN_MFBAS_WPM) {
        speedFillRef.current.style.background = 'linear-gradient(90deg, #9A7AC7, #C9A6DB)';
      } else {
        speedFillRef.current.style.background = 'linear-gradient(90deg, #6B4FBB, #B9A7E8, #F5F3FA)';
      }
    }

    if (zoneLabelRef.current) {
      if (!text.length) {
        zoneLabelRef.current.textContent = 'Start typing to measure speed';
      } else if (wpm < MIN_ELIGIBLE_WPM) {
        zoneLabelRef.current.textContent = 'Below 65 WPM (Too slow)';
      } else if (wpm < MIN_MFBAS_WPM) {
        zoneLabelRef.current.textContent = '65–74 WPM (Registration eligible · 75+ for login)';
      } else {
        zoneLabelRef.current.textContent = '75+ WPM (MFBAS Verified Speed)';
      }
    }

    // 3. Highlight active speed tier marker under the bar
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
      badge.classList.toggle('border-[#B9A7E8]/70', active);
      badge.classList.toggle('bg-[#6B4FBB]/45', active);
      badge.classList.toggle('text-[#F5F3FA]', active);
      badge.classList.toggle('text-[#B9A7E8]/70', !active);
    });

    const isExact = text === phrase;
    const eligible = isExact && wpm >= MIN_ELIGIBLE_WPM;
    if (eligible !== lastEligibleRef.current) {
      lastEligibleRef.current = eligible;
      onEligibilityChange?.(eligible, wpm, isExact);
    }
  }, [computeCurrentWpm, onEligibilityChange, phrase]);

  const scheduleUiSync = useCallback(() => {
    if (!rafPendingRef.current) {
      rafPendingRef.current = window.requestAnimationFrame(flushUiFrame);
    }
  }, [flushUiFrame]);

  useEffect(() => {
    scheduleUiSync();
    return () => {
      if (rafPendingRef.current) window.cancelAnimationFrame(rafPendingRef.current);
    };
  }, [scheduleUiSync]);

  const handleKeyDown = useCallback((event) => {
    if (event.repeat) return;

    // Block clipboard shortcuts
    if ((event.ctrlKey || event.metaKey) && ['v', 'c', 'x', 'a'].includes(event.key.toLowerCase())) {
      if (event.key.toLowerCase() === 'v') {
        event.preventDefault();
        return;
      }
    }

    if (event.key === 'Backspace') {
      return;
    }

    if (event.key.length !== 1) return;

    const now = performance.now();
    if (startTimeRef.current === null) {
      startTimeRef.current = now;
    }

    const queue = heldKeysRef.current.get(event.key) || [];
    const slotIdx = typedValueRef.current.length;
    const prevUp = lastUpTimeRef.current;
    const flight = prevUp !== null ? Math.max(0, Math.round((now - prevUp) * 100) / 100) : 0;

    queue.push({ downTime: now, flight, slotIdx });
    heldKeysRef.current.set(event.key, queue);
  }, []);

  const handleKeyUp = useCallback(
    (event) => {
      if (event.key.length !== 1) return;
      const now = performance.now();
      const queue = heldKeysRef.current.get(event.key);
      if (!queue || queue.length === 0) return;

      const entry = queue.shift();
      if (queue.length === 0) heldKeysRef.current.delete(event.key);

      const dwell = Math.max(10, Math.round((now - entry.downTime) * 100) / 100);
      lastUpTimeRef.current = now;

      eventsRef.current[entry.slotIdx] = {
        key: event.key,
        dwell,
        flight: entry.flight,
      };
      scheduleUiSync();
    },
    [scheduleUiSync]
  );

  const handleInput = useCallback(
    (event) => {
      const nextVal = event.target.value;
      typedValueRef.current = nextVal;
      if (eventsRef.current.length > nextVal.length) {
        eventsRef.current.length = nextVal.length;
      }
      if (!nextVal.length) {
        startTimeRef.current = null;
        lastUpTimeRef.current = null;
        eventsRef.current = [];
        heldKeysRef.current.clear();
      }
      scheduleUiSync();
    },
    [scheduleUiSync]
  );

  const blockClipboardEvent = useCallback((event) => {
    event.preventDefault();
  }, []);

  const resetKeystrokes = useCallback(() => {
    heldKeysRef.current.clear();
    eventsRef.current = [];
    typedValueRef.current = '';
    startTimeRef.current = null;
    lastUpTimeRef.current = null;
    liveWpmRef.current = 0;
    lastEligibleRef.current = false;

    if (inputRef.current) {
      inputRef.current.value = '';
      inputRef.current.focus();
    }
    onEligibilityChange?.(false, 0, false);
    scheduleUiSync();
    fetchChallenge();
  }, [fetchChallenge, onEligibilityChange, scheduleUiSync]);

  const getSnapshot = useCallback(() => {
    const typed = typedValueRef.current;
    const now = performance.now();
    const wpm = computeCurrentWpm(typed, now);

    // Finalize any key still momentarily held when clicking Submit
    const nowEvents = eventsRef.current.slice(0, phrase.length).map((ev, idx) => {
      if (ev) return ev;
      return { key: typed[idx] || '', dwell: 85, flight: idx === 0 ? 0 : 115 };
    });

    return {
      phrase: typed,
      isExact: typed === phrase,
      wpm,
      events: nowEvents,
      challengeNonce: challengeNonceRef.current,
    };
  }, [computeCurrentWpm, phrase]);

  return {
    refs: {
      inputRef,
      charSpanRefs,
      wpmTextRef,
      speedFillRef,
      zoneLabelRef,
      tierBadgeRefs,
    },
    handlers: {
      onKeyDown: handleKeyDown,
      onKeyUp: handleKeyUp,
      onInput: handleInput,
      onPaste: blockClipboardEvent,
      onDrop: blockClipboardEvent,
    },
    resetKeystrokes,
    getSnapshot,
    refreshChallenge: fetchChallenge,
  };
}

export default useKeystroke;
