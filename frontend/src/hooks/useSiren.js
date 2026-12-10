import { useCallback, useEffect, useRef, useState } from 'react';
import { SIREN_PRESET, SIREN_VOLUME } from '../config/rules';

let sharedAudioCtx = null;

function ensureAudioContext() {
  if (typeof window === 'undefined') return null;
  const Ctor = window.AudioContext || window.webkitAudioContext;
  if (!Ctor) return null;
  if (!sharedAudioCtx || sharedAudioCtx.state === 'closed') {
    sharedAudioCtx = new Ctor();
  }
  return sharedAudioCtx;
}

/**
 * Unlocks AudioContext synchronously inside a user gesture so the security siren
 * starts playing immediately on a 423 ACCOUNT_LOCKDOWN or NO, NOT ME response.
 */
export function primeSirenAudioContext() {
  try {
    const ctx = ensureAudioContext();
    if (!ctx) return;
    if (ctx.state === 'suspended') {
      void ctx.resume().catch(() => {});
    }
  } catch {
    // Post-reload autoplay restrictions are unlocked on first touch/key anywhere in LockdownScreen
  }
}

/**
 * Continuous Emergency Security Siren Hook (Zero pause/mute controls while locked)
 * - Plays 'wail' (650-1250 Hz LFO sweep) or 'hilo' alarm continuously until lockdown ends
 * - Auto-resumes on tab visibility return and any user interaction after browser reload
 * - Clean 300ms ramp fade-out + teardown strictly when lockdown ends/clears
 */
export function useSiren({ active = false } = {}) {
  const nodesRef = useRef(null);
  const hiLoTimerRef = useRef(0);
  const [needsTap, setNeedsTap] = useState(false);

  const stopAudioNodes = useCallback((closeContext = false) => {
    if (hiLoTimerRef.current) {
      window.clearInterval(hiLoTimerRef.current);
      hiLoTimerRef.current = 0;
    }

    const pack = nodesRef.current;
    nodesRef.current = null;
    if (!pack) {
      if (closeContext && sharedAudioCtx && sharedAudioCtx.state !== 'closed') {
        void sharedAudioCtx.close().catch(() => {});
        sharedAudioCtx = null;
      }
      return;
    }

    const { ctx, masterGain, osc1, osc2, lfo } = pack;
    try {
      const now = ctx.currentTime;
      masterGain.gain.cancelScheduledValues(now);
      masterGain.gain.setValueAtTime(Math.max(0.0001, masterGain.gain.value || 0.01), now);
      masterGain.gain.linearRampToValueAtTime(0.0001, now + 0.3);

      window.setTimeout(() => {
        [osc1, osc2, lfo].forEach((node) => {
          if (node) {
            try {
              node.stop();
              node.disconnect();
            } catch {
              // Already stopped
            }
          }
        });
        if (closeContext && sharedAudioCtx && sharedAudioCtx.state !== 'closed') {
          void sharedAudioCtx.close().catch(() => {});
          sharedAudioCtx = null;
        }
      }, 320);
    } catch {
      // Ignore Web Audio teardown errors
    }
  }, []);

  const startSiren = useCallback(async () => {
    if (!active) return;
    const ctx = ensureAudioContext();
    if (!ctx) return;

    if (ctx.state === 'suspended') {
      try {
        await ctx.resume();
      } catch {
        setNeedsTap(true);
        return;
      }
    }

    if (ctx.state !== 'running') {
      setNeedsTap(true);
      return;
    }

    setNeedsTap(false);
    if (nodesRef.current) return;

    const now = ctx.currentTime;
    const masterGain = ctx.createGain();
    const safeVol = Math.min(0.4, Math.max(0.04, SIREN_VOLUME));
    masterGain.gain.setValueAtTime(0.0001, now);
    masterGain.gain.linearRampToValueAtTime(safeVol, now + 0.14);
    masterGain.connect(ctx.destination);

    const filter = ctx.createBiquadFilter();
    filter.type = 'lowpass';
    filter.frequency.setValueAtTime(1680, now);
    filter.Q.setValueAtTime(1.2, now);

    const delay = ctx.createDelay(0.4);
    delay.delayTime.setValueAtTime(0.14, now);
    const delayFeedback = ctx.createGain();
    delayFeedback.gain.setValueAtTime(0.2, now);
    const delayWet = ctx.createGain();
    delayWet.gain.setValueAtTime(0.24, now);

    filter.connect(masterGain);
    filter.connect(delay);
    delay.connect(delayFeedback);
    delayFeedback.connect(delay);
    delay.connect(delayWet);
    delayWet.connect(masterGain);

    const osc1 = ctx.createOscillator();
    const osc2 = ctx.createOscillator();
    osc1.type = 'sawtooth';
    osc2.type = 'triangle';

    const osc1Mix = ctx.createGain();
    const osc2Mix = ctx.createGain();
    osc1Mix.gain.setValueAtTime(0.58, now);
    osc2Mix.gain.setValueAtTime(0.42, now);
    osc1.connect(osc1Mix);
    osc2.connect(osc2Mix);
    osc1Mix.connect(filter);
    osc2Mix.connect(filter);

    let lfo = null;
    if (SIREN_PRESET === 'hilo') {
      let high = true;
      osc1.frequency.setValueAtTime(1040, now);
      osc2.frequency.setValueAtTime(520, now);
      hiLoTimerRef.current = window.setInterval(() => {
        if (!sharedAudioCtx || sharedAudioCtx.state !== 'running') return;
        high = !high;
        const t = sharedAudioCtx.currentTime;
        osc1.frequency.setTargetAtTime(high ? 1040 : 780, t, 0.02);
        osc2.frequency.setTargetAtTime(high ? 520 : 390, t, 0.02);
      }, 520);
    } else {
      osc1.frequency.setValueAtTime(950, now);
      osc2.frequency.setValueAtTime(950 * 0.5, now);

      lfo = ctx.createOscillator();
      lfo.type = 'sine';
      lfo.frequency.setValueAtTime(0.625, now);

      const lfoGain1 = ctx.createGain();
      lfoGain1.gain.setValueAtTime(300, now);
      const lfoGain2 = ctx.createGain();
      lfoGain2.gain.setValueAtTime(150, now);

      lfo.connect(lfoGain1);
      lfo.connect(lfoGain2);
      lfoGain1.connect(osc1.frequency);
      lfoGain2.connect(osc2.frequency);
      lfo.start(now);
    }

    osc1.start(now);
    osc2.start(now);

    nodesRef.current = { ctx, masterGain, osc1, osc2, lfo };
  }, [active]);

  const unlockAndStart = useCallback(() => {
    primeSirenAudioContext();
    void startSiren();
  }, [startSiren]);

  // Continuous playback loop while active; auto-resumes on visibility change & any first gesture
  useEffect(() => {
    if (!active) {
      stopAudioNodes(true);
      return undefined;
    }

    Promise.resolve().then(() => {
      void startSiren();
    });

    const onGestureFallback = () => {
      if (nodesRef.current && sharedAudioCtx?.state === 'running') return;
      unlockAndStart();
    };
    const onVisibility = () => {
      if (document.visibilityState === 'visible') {
        void startSiren();
      }
    };
    const onUnload = () => stopAudioNodes(true);

    window.addEventListener('pointerdown', onGestureFallback, { capture: true });
    window.addEventListener('mousedown', onGestureFallback, { capture: true });
    window.addEventListener('touchstart', onGestureFallback, { capture: true });
    window.addEventListener('keydown', onGestureFallback, { capture: true });
    document.addEventListener('visibilitychange', onVisibility);
    window.addEventListener('pagehide', onUnload);

    return () => {
      window.removeEventListener('pointerdown', onGestureFallback, { capture: true });
      window.removeEventListener('mousedown', onGestureFallback, { capture: true });
      window.removeEventListener('touchstart', onGestureFallback, { capture: true });
      window.removeEventListener('keydown', onGestureFallback, { capture: true });
      document.removeEventListener('visibilitychange', onVisibility);
      window.removeEventListener('pagehide', onUnload);
      stopAudioNodes(true);
    };
  }, [active, startSiren, stopAudioNodes, unlockAndStart]);

  return { needsTap, unlockAndStart };
}
