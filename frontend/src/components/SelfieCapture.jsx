import { useCallback, useEffect, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import {
  Camera,
  Check,
  Loader2,
  RefreshCw,
  RotateCcw,
  Timer,
  Upload,
  VideoOff,
  X,
} from 'lucide-react';
import AvatarRings from './AvatarRings';

const EXPORT_SIZE = 256;

function describeMediaError(err) {
  if (typeof window !== 'undefined' && !window.isSecureContext) {
    return 'Camera access requires HTTPS or localhost. On a phone, open MFBAS through an HTTPS tunnel URL.';
  }
  const name = err?.name || '';
  if (name === 'NotAllowedError' || name === 'PermissionDeniedError') {
    return 'Camera permission denied. Click the camera lock icon in your browser address bar, allow Camera, and try again.';
  }
  if (name === 'NotFoundError' || name === 'DevicesNotFoundError') {
    return 'No camera device was found on this system. Use Upload from device instead.';
  }
  if (name === 'NotReadableError' || name === 'TrackStartError') {
    return 'Your camera is currently busy in another application. Close the other app and tap Retry.';
  }
  if (name === 'SecurityError') {
    return 'Browser blocked camera access due to security policy or insecure origin (HTTPS required).';
  }
  return err?.message || 'Unable to access camera. Check permissions and try again.';
}

/**
 * Lazy-Loaded Live Selfie Capture Dialog (Portaled to document.body)
 * - Streams getUserMedia({ video: { facingMode, width: 720, height: 720 }, audio: false })
 * - Prominent Capture button right below live mirrored circular preview framed by 3-color <AvatarRings>
 * - Default single-click Capture & Save immediately un-mirrors onto 256x256 WebP and uploads to profile pic
 *   (optional Preview toggle allows inspecting with Retake / Use photo)
 * - Stops all MediaStream tracks cleanly on close, capture, page hide, or unmount (camera light turns off)
 * - Falls back gracefully to <input capture="user"> if getUserMedia is unavailable
 */
export default function SelfieCapture({ open, uploading = false, onClose, onCaptureWebp }) {
  const videoRef = useRef(null);
  const streamRef = useRef(null);
  const fallbackInputRef = useRef(null);
  const countdownTimerRef = useRef(0);

  const [facingMode, setFacingMode] = useState('user');
  const [hasMultipleCameras, setHasMultipleCameras] = useState(false);
  const [cameraError, setCameraError] = useState('');
  const [starting, setStarting] = useState(false);

  const [capturedUrl, setCapturedUrl] = useState('');
  const [capturedBlob, setCapturedBlob] = useState(null);
  const [countdownOn, setCountdownOn] = useState(false);
  const [previewFirst, setPreviewFirst] = useState(false);
  const [countdownVal, setCountdownVal] = useState(0);

  const supportsGetUserMedia =
    typeof navigator !== 'undefined' && Boolean(navigator.mediaDevices?.getUserMedia);

  const stopHardwareTracks = useCallback(() => {
    if (countdownTimerRef.current) {
      window.clearInterval(countdownTimerRef.current);
      countdownTimerRef.current = 0;
    }
    const stream = streamRef.current;
    if (stream) {
      stream.getTracks().forEach((track) => {
        try {
          track.stop();
        } catch {
          // Ignore track cleanup errors
        }
      });
      streamRef.current = null;
    }
    if (videoRef.current) {
      videoRef.current.srcObject = null;
    }
  }, []);

  const stopStream = useCallback(() => {
    setCountdownVal(0);
    stopHardwareTracks();
  }, [stopHardwareTracks]);

  const revokePreview = useCallback(() => {
    setCapturedUrl((prev) => {
      if (prev) URL.revokeObjectURL(prev);
      return '';
    });
    setCapturedBlob(null);
  }, []);

  const startCamera = useCallback(async () => {
    stopStream();
    if (!supportsGetUserMedia) {
      setCameraError(
        typeof window !== 'undefined' && !window.isSecureContext
          ? 'Camera stream unavailable on non-HTTPS origin. Use HTTPS/localhost or tap Device Camera below.'
          : 'Live camera API unavailable in this browser. Use Device Camera below.'
      );
      return;
    }
    if (typeof window !== 'undefined' && !window.isSecureContext) {
      setCameraError(
        'Camera requires HTTPS or localhost. On mobile devices, open the app via an HTTPS tunnel.'
      );
      return;
    }

    setStarting(true);
    setCameraError('');
    try {
      const stream = await navigator.mediaDevices.getUserMedia({
        video: {
          facingMode: { ideal: facingMode },
          width: { ideal: 720 },
          height: { ideal: 720 },
        },
        audio: false,
      });

      streamRef.current = stream;
      if (videoRef.current) {
        videoRef.current.srcObject = stream;
        await videoRef.current.play().catch(() => {});
      }

      if (navigator.mediaDevices.enumerateDevices) {
        const devs = await navigator.mediaDevices.enumerateDevices().catch(() => []);
        const videoInputs = devs.filter((d) => d.kind === 'videoinput');
        setHasMultipleCameras(videoInputs.length > 1);
      }
    } catch (err) {
      setCameraError(describeMediaError(err));
    } finally {
      setStarting(false);
    }
  }, [facingMode, stopStream, supportsGetUserMedia]);

  useEffect(() => {
    if (!open) {
      stopHardwareTracks();
      return undefined;
    }

    let cancelled = false;
    if (!capturedBlob) {
      Promise.resolve().then(() => {
        if (!cancelled) startCamera();
      });
    }

    const handleUnloadOrHide = () => {
      stopHardwareTracks();
    };
    window.addEventListener('pagehide', handleUnloadOrHide);
    return () => {
      cancelled = true;
      window.removeEventListener('pagehide', handleUnloadOrHide);
      stopHardwareTracks();
    };
  }, [capturedBlob, open, startCamera, stopHardwareTracks]);

  useEffect(() => {
    return () => {
      revokePreview();
    };
  }, [revokePreview]);

  useEffect(() => {
    if (!open) return undefined;
    const onKeyDown = (e) => {
      if (e.key === 'Escape' && !uploading) {
        stopStream();
        onClose?.();
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [onClose, open, stopStream, uploading]);

  const snapFrameNow = useCallback(async () => {
    const video = videoRef.current;
    if (!video || !video.videoWidth || !video.videoHeight) return;

    const vw = video.videoWidth;
    const vh = video.videoHeight;
    const side = Math.min(vw, vh);
    const sx = (vw - side) / 2;
    const sy = (vh - side) / 2;

    const canvas = document.createElement('canvas');
    canvas.width = EXPORT_SIZE;
    canvas.height = EXPORT_SIZE;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    ctx.imageSmoothingEnabled = true;
    ctx.imageSmoothingQuality = 'high';

    // Un-mirror horizontally when capturing from front user-facing camera
    if (facingMode === 'user') {
      ctx.translate(EXPORT_SIZE, 0);
      ctx.scale(-1, 1);
    }
    ctx.drawImage(video, sx, sy, side, side, 0, 0, EXPORT_SIZE, EXPORT_SIZE);

    const toWebp = (q) => new Promise((res) => canvas.toBlob(res, 'image/webp', q));
    let blob = await toWebp(0.86);
    if (blob && blob.size > 80 * 1024) {
      const smaller = await toWebp(0.74);
      if (smaller) blob = smaller;
    }
    if (!blob) return;

    // Immediately turn off camera light on snap
    stopStream();
    const preview = URL.createObjectURL(blob);
    setCapturedBlob(blob);
    setCapturedUrl(preview);

    // Directly upload captured selfie onto profile picture unless user opted into Preview step
    if (!previewFirst) {
      await onCaptureWebp?.(blob);
    }
  }, [facingMode, onCaptureWebp, previewFirst, stopStream]);

  const handleTriggerCapture = () => {
    if (starting || cameraError || countdownVal > 0 || uploading) return;
    if (!countdownOn) {
      snapFrameNow();
      return;
    }
    setCountdownVal(3);
    let next = 3;
    countdownTimerRef.current = window.setInterval(() => {
      next -= 1;
      if (next <= 0) {
        window.clearInterval(countdownTimerRef.current);
        countdownTimerRef.current = 0;
        setCountdownVal(0);
        snapFrameNow();
      } else {
        setCountdownVal(next);
      }
    }, 850);
  };

  const handleRetake = () => {
    revokePreview();
    startCamera();
  };

  const handleUsePhoto = async () => {
    if (!capturedBlob || uploading) return;
    await onCaptureWebp?.(capturedBlob);
  };

  const handleFallbackInput = async (e) => {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file) return;

    const img = new Image();
    const url = URL.createObjectURL(file);
    img.onload = async () => {
      try {
        const side = Math.min(img.width, img.height);
        const sx = (img.width - side) / 2;
        const sy = (img.height - side) / 2;
        const canvas = document.createElement('canvas');
        canvas.width = EXPORT_SIZE;
        canvas.height = EXPORT_SIZE;
        const ctx = canvas.getContext('2d');
        if (!ctx) return;
        ctx.imageSmoothingEnabled = true;
        ctx.imageSmoothingQuality = 'high';
        ctx.drawImage(img, sx, sy, side, side, 0, 0, EXPORT_SIZE, EXPORT_SIZE);
        const blob = await new Promise((res) => canvas.toBlob(res, 'image/webp', 0.84));
        if (blob) {
          await onCaptureWebp?.(blob);
        }
      } finally {
        URL.revokeObjectURL(url);
      }
    };
    img.onerror = () => URL.revokeObjectURL(url);
    img.src = url;
  };

  if (!open || typeof document === 'undefined') return null;

  const isPreviewReady = Boolean(capturedBlob && capturedUrl);
  const ringStatus = uploading ? 'uploading' : cameraError ? 'error' : 'idle';

  return createPortal(
    <div
      role="dialog"
      aria-modal="true"
      aria-label="Live Selfie Capture"
      onClick={(e) => {
        if (e.target === e.currentTarget && !uploading) {
          stopStream();
          onClose?.();
        }
      }}
      className="fixed inset-0 z-[100] flex items-center justify-center bg-[#07050D]/85 p-2 sm:p-4"
    >
      <div className="glass glass-strong flex max-h-[calc(100dvh-1rem)] w-full max-w-md flex-col justify-between overflow-y-auto rounded-[22px] p-5 sm:max-h-[92dvh] sm:p-6">
        {/* Header */}
        <div className="flex shrink-0 items-center justify-between gap-2 border-b border-white/10 pb-3">
          <div>
            <p className="text-[10px] font-semibold tracking-[0.16em] text-[#B9A7E8] uppercase">
              MFBAS Live Capture
            </p>
            <h2 className="font-heading text-lg font-bold text-[#F5F3FA]">Take a Selfie</h2>
          </div>
          <button
            type="button"
            disabled={uploading}
            aria-label="Close selfie dialog"
            onClick={() => {
              stopStream();
              onClose?.();
            }}
            className="glass-pill inline-flex h-8 w-8 items-center justify-center text-[#B9A7E8] hover:text-[#F5F3FA] disabled:opacity-50"
          >
            <X className="h-4 w-4" aria-hidden="true" />
          </button>
        </div>

        {/* Circular Live Camera Preview Inside 3-Color Animated Rings */}
        <div className="my-3 flex flex-col items-center justify-center">
          <AvatarRings mode="selfie" status={ringStatus}>
            <div className="relative h-full w-full overflow-hidden rounded-full border border-[#B9A7E8]/55 bg-[#07050D]">
              {isPreviewReady ? (
                <img
                  src={capturedUrl}
                  alt="Captured selfie preview"
                  className="h-full w-full object-cover"
                />
              ) : cameraError ? (
                <div className="flex h-full w-full flex-col items-center justify-center px-5 text-center">
                  <VideoOff className="mb-2 h-7 w-7 text-[#D58BA8]" aria-hidden="true" />
                  <p className="text-xs leading-relaxed text-[#E8B8C8]">{cameraError}</p>
                </div>
              ) : (
                <>
                  <video
                    ref={videoRef}
                    autoPlay
                    playsInline
                    muted
                    className={`h-full w-full object-cover ${
                      facingMode === 'user' ? '-scale-x-100' : ''
                    }`}
                  />
                  {starting && (
                    <div className="absolute inset-0 flex items-center justify-center bg-[#07050D]/70">
                      <Loader2 className="h-6 w-6 animate-spin text-[#B9A7E8]" aria-hidden="true" />
                    </div>
                  )}
                  {countdownVal > 0 && (
                    <div
                      aria-live="assertive"
                      className="absolute inset-0 flex items-center justify-center bg-[#07050D]/55 font-heading text-5xl font-bold text-[#F5F3FA]"
                    >
                      {countdownVal}
                    </div>
                  )}
                </>
              )}
            </div>
          </AvatarRings>

          {/* Primary Always-Visible Capture Button + Toggles */}
          {!isPreviewReady && !cameraError && (
            <div className="mt-2 flex w-full flex-col items-center gap-2.5">
              <button
                type="button"
                disabled={starting || countdownVal > 0 || uploading}
                onClick={handleTriggerCapture}
                className="glass-pill inline-flex w-full max-w-[240px] items-center justify-center gap-2 border-[#C4B0FF]/75 bg-gradient-to-r from-[#6B4FBB] to-[#8E6CE6] px-6 py-2.5 text-sm font-semibold text-[#F5F3FA] shadow-[0_8px_22px_rgba(107,79,187,0.45)] hover:brightness-110 disabled:opacity-50"
              >
                {uploading ? (
                  <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
                ) : (
                  <Camera className="h-4 w-4" aria-hidden="true" />
                )}
                <span>
                  {uploading
                    ? 'Saving to Profile...'
                    : countdownVal > 0
                      ? `Capturing in ${countdownVal}...`
                      : previewFirst
                        ? 'Capture Photo'
                        : 'Capture & Save'}
                </span>
              </button>

              <div className="flex flex-wrap items-center justify-center gap-2">
                <button
                  type="button"
                  onClick={() => setCountdownOn((v) => !v)}
                  className={`glass-pill inline-flex items-center gap-1.5 px-3 py-1 text-[11px] font-medium ${
                    countdownOn ? 'border-[#B9A7E8]/60 text-[#F5F3FA]' : 'text-[#B9A7E8]/75'
                  }`}
                >
                  <Timer className="h-3 w-3 text-[#B9A7E8]" aria-hidden="true" />
                  <span>3s Timer: {countdownOn ? 'On' : 'Off'}</span>
                </button>

                <button
                  type="button"
                  onClick={() => setPreviewFirst((v) => !v)}
                  className={`glass-pill inline-flex items-center gap-1.5 px-3 py-1 text-[11px] font-medium ${
                    previewFirst ? 'border-[#D58BA8]/65 text-[#F5F3FA]' : 'text-[#B9A7E8]/75'
                  }`}
                >
                  <span>Preview first: {previewFirst ? 'On' : 'Off'}</span>
                </button>

                {hasMultipleCameras && (
                  <button
                    type="button"
                    onClick={() =>
                      setFacingMode((m) => (m === 'user' ? 'environment' : 'user'))
                    }
                    className="glass-pill inline-flex items-center gap-1.5 px-3 py-1 text-[11px] font-medium text-[#DCD3FA]"
                  >
                    <RefreshCw className="h-3 w-3 text-[#B9A7E8]" aria-hidden="true" />
                    <span>Switch camera</span>
                  </button>
                )}
              </div>
            </div>
          )}

          {/* Browser Camera Fallback Input when getUserMedia unavailable */}
          {(!supportsGetUserMedia || cameraError) && (
            <div className="mt-3">
              <input
                ref={fallbackInputRef}
                type="file"
                accept="image/png,image/jpeg,image/webp"
                capture="user"
                onChange={handleFallbackInput}
                className="sr-only"
              />
              <button
                type="button"
                onClick={() => fallbackInputRef.current?.click()}
                className="glass-pill inline-flex items-center gap-1.5 px-4 py-2 text-xs font-semibold text-[#F5F3FA]"
              >
                <Upload className="h-3.5 w-3.5 text-[#B9A7E8]" aria-hidden="true" />
                <span>Use Device Camera Input</span>
              </button>
            </div>
          )}
        </div>

        {/* Footer Action Bar */}
        <div className="flex shrink-0 flex-wrap items-center justify-end gap-2.5 border-t border-white/10 pt-3">
          <button
            type="button"
            disabled={uploading}
            onClick={() => {
              stopStream();
              onClose?.();
            }}
            className="glass-pill px-4 py-2 text-xs font-semibold text-[#B9A7E8] hover:text-[#F5F3FA] disabled:opacity-50"
          >
            Cancel
          </button>

          {cameraError && (
            <button
              type="button"
              onClick={startCamera}
              className="glass-pill inline-flex items-center gap-1.5 border-[#B9A7E8]/55 bg-[#6B4FBB]/45 px-4 py-2 text-xs font-semibold text-[#F5F3FA]"
            >
              <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Retry Camera</span>
            </button>
          )}

          {isPreviewReady && (
            <>
              <button
                type="button"
                disabled={uploading}
                onClick={handleRetake}
                className="glass-pill inline-flex items-center gap-1.5 px-4 py-2 text-xs font-semibold text-[#DCD3FA] disabled:opacity-50"
              >
                <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
                <span>Retake</span>
              </button>
              <button
                type="button"
                disabled={uploading}
                onClick={handleUsePhoto}
                className="glass-pill inline-flex items-center gap-1.5 border-[#B9A7E8]/60 bg-[#6B4FBB]/55 px-5 py-2 text-xs font-semibold text-[#F5F3FA] disabled:opacity-50"
              >
                {uploading ? (
                  <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
                ) : (
                  <Check className="h-3.5 w-3.5" aria-hidden="true" />
                )}
                <span>{uploading ? 'Uploading...' : 'Use photo'}</span>
              </button>
            </>
          )}
        </div>
      </div>
    </div>,
    document.body
  );
}
