import { useCallback, useEffect, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import { Check, Loader2, Move, X, ZoomIn, ZoomOut } from 'lucide-react';
import GlassCard from './GlassCard';

const STAGE_SIZE = 256;
const EXPORT_SIZE = 256;

/**
 * Square Crop & Zoom Glass Dialog
 * - Creates/revokes preview object URL strictly inside useEffect (StrictMode-safe; no revoked blob URLs)
 * - Runs pointer panning smoothly via refs + DOM transforms (zero setState on pointermove)
 * - Renders centered square crop onto an offscreen 256x256 canvas and exports WebP (30-80 KB target)
 *   to strip all EXIF metadata before upload
 */
export default function CropDialog({ file, open, uploading = false, onClose, onConfirm }) {
  const [naturalSize, setNaturalSize] = useState({ width: 0, height: 0 });
  const [zoom, setZoom] = useState(1);
  const [previewState, setPreviewState] = useState({ file: null, url: '' });

  const imgRef = useRef(null);
  const offsetRef = useRef({ x: 0, y: 0 });
  const zoomRef = useRef(1);
  const naturalRef = useRef({ width: 0, height: 0 });
  const dragRef = useRef({ active: false, startX: 0, startY: 0, baseX: 0, baseY: 0 });
  const rafRef = useRef(0);

  useEffect(() => {
    if (!open || !file) return undefined;
    let cancelled = false;
    const freshUrl = URL.createObjectURL(file);
    Promise.resolve().then(() => {
      if (!cancelled) {
        setPreviewState({ file, url: freshUrl });
      }
    });
    return () => {
      cancelled = true;
      URL.revokeObjectURL(freshUrl);
    };
  }, [file, open]);

  const objectUrl = open && file && previewState.file === file ? previewState.url : '';

  // Compute minimum scale so the image always covers the entire 256x256 square frame
  const getBaseScale = useCallback((natWidth, natHeight) => {
    if (!natWidth || !natHeight) return 1;
    return Math.max(STAGE_SIZE / natWidth, STAGE_SIZE / natHeight);
  }, []);

  const clampOffsets = useCallback(
    (rawX, rawY, currentZoom) => {
      const { width, height } = naturalRef.current;
      if (!width || !height) return { x: 0, y: 0 };
      const totalScale = getBaseScale(width, height) * currentZoom;
      const renderedW = width * totalScale;
      const renderedH = height * totalScale;
      const maxX = Math.max(0, (renderedW - STAGE_SIZE) / 2);
      const maxY = Math.max(0, (renderedH - STAGE_SIZE) / 2);
      return {
        x: Math.max(-maxX, Math.min(maxX, rawX)),
        y: Math.max(-maxY, Math.min(maxY, rawY)),
      };
    },
    [getBaseScale]
  );

  const applyTransformDom = useCallback(() => {
    rafRef.current = 0;
    const el = imgRef.current;
    const { width, height } = naturalRef.current;
    if (!el || !width || !height) return;
    const scale = getBaseScale(width, height) * zoomRef.current;
    const { x, y } = clampOffsets(offsetRef.current.x, offsetRef.current.y, zoomRef.current);
    offsetRef.current = { x, y };
    el.style.transform = `translate3d(${x}px, ${y}px, 0) scale(${scale})`;
  }, [clampOffsets, getBaseScale]);

  const scheduleDomSync = useCallback(() => {
    if (rafRef.current) return;
    rafRef.current = window.requestAnimationFrame(applyTransformDom);
  }, [applyTransformDom]);

  useEffect(() => {
    return () => {
      if (rafRef.current) window.cancelAnimationFrame(rafRef.current);
    };
  }, []);

  useEffect(() => {
    if (!open) return undefined;
    const onKeyDown = (e) => {
      if (e.key === 'Escape' && !uploading) {
        onClose?.();
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [onClose, open, uploading]);

  const handleImageLoad = (e) => {
    const natW = e.currentTarget.naturalWidth || STAGE_SIZE;
    const natH = e.currentTarget.naturalHeight || STAGE_SIZE;
    naturalRef.current = { width: natW, height: natH };
    setNaturalSize({ width: natW, height: natH });
    offsetRef.current = { x: 0, y: 0 };
    scheduleDomSync();
  };

  const handlePointerDown = (e) => {
    if (uploading) return;
    e.preventDefault();
    e.currentTarget.setPointerCapture?.(e.pointerId);
    dragRef.current = {
      active: true,
      startX: e.clientX,
      startY: e.clientY,
      baseX: offsetRef.current.x,
      baseY: offsetRef.current.y,
    };
  };

  const handlePointerMove = (e) => {
    if (!dragRef.current.active) return;
    // Direct ref update + rAF DOM transform — zero React state updates during pointer dragging
    offsetRef.current = {
      x: dragRef.current.baseX + (e.clientX - dragRef.current.startX),
      y: dragRef.current.baseY + (e.clientY - dragRef.current.startY),
    };
    scheduleDomSync();
  };

  const handlePointerUp = (e) => {
    if (!dragRef.current.active) return;
    dragRef.current.active = false;
    e.currentTarget.releasePointerCapture?.(e.pointerId);
  };

  const handleZoomChange = (nextVal) => {
    const clampedZoom = Math.max(1, Math.min(3, Number(nextVal)));
    zoomRef.current = clampedZoom;
    setZoom(clampedZoom);
    scheduleDomSync();
  };

  const exportCroppedWebp = async () => {
    const imgEl = imgRef.current;
    const { width, height } = naturalRef.current;
    if (!imgEl || !width || !height) return;

    const canvas = document.createElement('canvas');
    canvas.width = EXPORT_SIZE;
    canvas.height = EXPORT_SIZE;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    ctx.imageSmoothingEnabled = true;
    ctx.imageSmoothingQuality = 'high';

    const scale = getBaseScale(width, height) * zoomRef.current;
    const { x, y } = clampOffsets(offsetRef.current.x, offsetRef.current.y, zoomRef.current);

    const drawW = width * scale;
    const drawH = height * scale;
    const dx = (EXPORT_SIZE - drawW) / 2 + x;
    const dy = (EXPORT_SIZE - drawH) / 2 + y;

    ctx.fillStyle = '#07050D';
    ctx.fillRect(0, 0, EXPORT_SIZE, EXPORT_SIZE);
    ctx.drawImage(imgEl, dx, dy, drawW, drawH);

    // Export WebP centered around 30-80 KB while stripping all EXIF metadata
    const toWebp = (quality) =>
      new Promise((resolve) => canvas.toBlob((blob) => resolve(blob), 'image/webp', quality));

    let blob = await toWebp(0.84);
    if (blob && blob.size > 80 * 1024) {
      const smaller = await toWebp(0.72);
      if (smaller) blob = smaller;
    }
    if (!blob) {
      blob = await new Promise((resolve) => canvas.toBlob((b) => resolve(b), 'image/png'));
    }
    if (blob) {
      await onConfirm?.(blob);
    }
  };

  if (!open || typeof document === 'undefined') return null;

  return createPortal(
    <div
      role="dialog"
      aria-modal="true"
      aria-label="Crop and zoom profile picture"
      onClick={(e) => {
        if (e.target === e.currentTarget && !uploading) {
          onClose?.();
        }
      }}
      className="fixed inset-0 z-[100] flex items-center justify-center overflow-y-auto bg-[#07050D]/82 p-4"
    >
      <GlassCard variant="strong" interactive={false} className="my-auto w-full max-w-sm p-6">
        <div className="mb-4 flex items-center justify-between gap-2">
          <div>
            <p className="text-[11px] font-semibold tracking-[0.14em] text-[#B9A7E8] uppercase">
              Profile Photo
            </p>
            <h2 className="font-heading text-lg font-bold text-[#F5F3FA]">Crop &amp; Position</h2>
          </div>
          <button
            type="button"
            disabled={uploading}
            aria-label="Close crop dialog"
            onClick={onClose}
            className="rounded-lg p-1.5 text-[#B9A7E8] hover:bg-white/10 hover:text-[#F5F3FA] disabled:opacity-50"
          >
            <X className="h-4 w-4" aria-hidden="true" />
          </button>
        </div>

        {/* Square drag-to-reposition viewport with circular overlay preview */}
        <div className="mx-auto flex flex-col items-center">
          <div
            onPointerDown={handlePointerDown}
            onPointerMove={handlePointerMove}
            onPointerUp={handlePointerUp}
            onPointerCancel={handlePointerUp}
            className="relative h-64 w-64 touch-none overflow-hidden rounded-2xl border border-[#B9A7E8]/40 bg-[#0A0713] shadow-[inset_0_0_24px_rgba(7,5,13,0.75)] select-none"
            style={{ cursor: uploading ? 'wait' : 'grab' }}
          >
            {objectUrl && (
              <img
                ref={imgRef}
                src={objectUrl}
                alt="Crop preview"
                onLoad={handleImageLoad}
                draggable={false}
                className="pointer-events-none absolute top-1/2 left-1/2 max-w-none -translate-x-1/2 -translate-y-1/2 will-change-transform"
                style={{
                  width: naturalSize.width || 'auto',
                  height: naturalSize.height || 'auto',
                }}
              />
            )}
            {/* Subtle circular frame outline showing final round badge crop */}
            <div
              aria-hidden="true"
              className="pointer-events-none absolute inset-0 rounded-full border-2 border-[#DCD3FA]/65 shadow-[0_0_0_999px_rgba(7,5,13,0.46)]"
            />
          </div>

          <p className="mt-2.5 flex items-center gap-1.5 text-[11px] text-[#B9A7E8]/80">
            <Move className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Drag to reposition · Saved as 256×256 WebP (EXIF removed)</span>
          </p>
        </div>

        {/* Zoom Slider */}
        <div className="mt-4 flex items-center gap-3 rounded-xl border border-white/10 bg-white/[0.04] px-3 py-2.5">
          <ZoomOut className="h-4 w-4 shrink-0 text-[#B9A7E8]" aria-hidden="true" />
          <input
            type="range"
            min="1"
            max="3"
            step="0.05"
            value={zoom}
            disabled={uploading}
            aria-label="Zoom avatar"
            onChange={(e) => handleZoomChange(e.target.value)}
            className="w-full accent-[#B9A7E8]"
          />
          <ZoomIn className="h-4 w-4 shrink-0 text-[#B9A7E8]" aria-hidden="true" />
          <span className="w-10 text-right font-mono text-xs text-[#F5F3FA]">
            {zoom.toFixed(1)}x
          </span>
        </div>

        <div className="mt-5 flex justify-end gap-2.5">
          <button
            type="button"
            disabled={uploading}
            onClick={onClose}
            className="glass-pill px-4 py-2 text-xs font-semibold text-[#B9A7E8] hover:text-[#F5F3FA] disabled:opacity-50"
          >
            Cancel
          </button>
          <button
            type="button"
            disabled={uploading || !naturalSize.width}
            onClick={exportCroppedWebp}
            className="glass-pill inline-flex items-center gap-1.5 border-[#B9A7E8]/55 bg-[#6B4FBB]/45 px-4 py-2 text-xs font-semibold text-[#F5F3FA] hover:bg-[#6B4FBB]/65 disabled:opacity-50"
          >
            {uploading ? (
              <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
            ) : (
              <Check className="h-3.5 w-3.5 text-[#DCD3FA]" aria-hidden="true" />
            )}
            <span>{uploading ? 'Uploading...' : 'Save Photo'}</span>
          </button>
        </div>
      </GlassCard>
    </div>,
    document.body
  );
}
