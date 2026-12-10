import { useCallback, useRef } from 'react';
import { ENROLLMENT_PHRASE } from '../config/rules';

const MAX_SLOTS = ENROLLMENT_PHRASE.length; // 45 characters

/**
 * Practice-Only Live Keystroke Graph Capture Hook (Panel 2)
 * - Zero per-keystroke React state updates; stores captured arrays strictly in refs
 * - Captures Hold (keyup - keydown), Press (keydown - prev keyup), Release (keyup - prev keyup)
 * - Uses performance.now() and event.code pairing while ignoring event.repeat
 * - Computes live stacked quality distributions (<50, <100, <200, >=200 ms) for Hold/Press/Release
 */
export function useLiveKeystrokes({ onFrameDirty } = {}) {
  const inputRef = useRef(null);
  const heldKeysRef = useRef(new Map());
  const slotsRef = useRef(Array(MAX_SLOTS).fill(null));
  const typedTextRef = useRef('');
  const lastUpTimeRef = useRef(null);

  const notifyDirty = useCallback(() => {
    onFrameDirty?.();
  }, [onFrameDirty]);

  const handleKeyDown = useCallback((event) => {
    if (event.repeat) return;

    if (
      (event.ctrlKey || event.metaKey) &&
      ['v', 'c', 'x', 'a'].includes(event.key.toLowerCase())
    ) {
      event.preventDefault();
      return;
    }

    if (event.key.length !== 1) return;

    const now = performance.now();
    const codeKey =
      event.code && event.code !== 'Unidentified'
        ? event.code
        : event.key.toLowerCase();

    const el = inputRef.current;
    const caret =
      el && typeof el.selectionStart === 'number'
        ? el.selectionStart
        : typedTextRef.current.length;

    const prevUp = lastUpTimeRef.current;
    const queue = heldKeysRef.current.get(codeKey) || [];
    queue.push({
      downTime: now,
      prevUp,
      slotIdx: caret,
      char: event.key,
    });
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
      const hold = Math.max(5, Math.round((now - entry.downTime) * 10) / 10);
      const press =
        entry.prevUp !== null ? Math.max(0, Math.round((entry.downTime - entry.prevUp) * 10) / 10) : 0;
      const release =
        entry.prevUp !== null ? Math.max(0, Math.round((now - entry.prevUp) * 10) / 10) : 0;

      lastUpTimeRef.current = now;

      if (entry.slotIdx >= 0 && entry.slotIdx < MAX_SLOTS) {
        slotsRef.current[entry.slotIdx] = {
          index: entry.slotIdx,
          char: entry.char,
          hold,
          press,
          release,
          addedAt: now,
        };
        notifyDirty();
      }
    },
    [notifyDirty]
  );

  const handleInput = useCallback(
    (event) => {
      const nextVal = String(event.target.value || '').slice(0, MAX_SLOTS);
      const prevLen = typedTextRef.current.length;
      typedTextRef.current = nextVal;

      if (nextVal.length === 0) {
        slotsRef.current = Array(MAX_SLOTS).fill(null);
        heldKeysRef.current.clear();
        lastUpTimeRef.current = null;
      } else if (nextVal.length < prevLen) {
        for (let i = nextVal.length; i < MAX_SLOTS; i += 1) {
          slotsRef.current[i] = null;
        }
      }
      notifyDirty();
    },
    [notifyDirty]
  );

  const blockAction = useCallback((event) => {
    event.preventDefault();
  }, []);

  const reset = useCallback(() => {
    slotsRef.current = Array(MAX_SLOTS).fill(null);
    heldKeysRef.current.clear();
    typedTextRef.current = '';
    lastUpTimeRef.current = null;
    if (inputRef.current) {
      inputRef.current.value = '';
      inputRef.current.focus();
    }
    notifyDirty();
  }, [notifyDirty]);

  const computeQualityBands = useCallback((metricKey = 'hold') => {
    const active = slotsRef.current.filter(Boolean);
    const total = active.length;
    const counts = { excellent: 0, good: 0, average: 0, poor: 0 };

    for (let i = 0; i < total; i += 1) {
      const val = Number(active[i][metricKey] || 0);
      if (val < 50) counts.excellent += 1;
      else if (val < 100) counts.good += 1;
      else if (val < 200) counts.average += 1;
      else counts.poor += 1;
    }

    const pct = (c) => (total > 0 ? Math.round((c / total) * 1000) / 10 : 0);
    return {
      total,
      counts,
      percentages: {
        excellent: pct(counts.excellent),
        good: pct(counts.good),
        average: pct(counts.average),
        poor: pct(counts.poor),
      },
    };
  }, []);

  return {
    inputRef,
    slotsRef,
    typedTextRef,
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
    reset,
    computeQualityBands,
  };
}

export default useLiveKeystrokes;
