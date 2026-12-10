import { useCallback, useEffect, useRef, useState } from 'react';
import { Upload } from 'lucide-react';
import { useToast } from '../context/ToastContext';

const ALLOWED_MIME_TYPES = new Set([
  'image/png',
  'image/jpeg',
  'image/jpg',
  'image/webp',
  'image/x-png',
  'image/pjpeg',
]);
const ALLOWED_EXT_RE = /\.(png|jpe?g|webp)$/i;
const MAX_CLIENT_BYTES = 5 * 1024 * 1024; // 5 MB pre-processing cap

function extractDroppedFiles(dataTransfer) {
  if (!dataTransfer) return [];
  if (dataTransfer.files && dataTransfer.files.length > 0) {
    return Array.from(dataTransfer.files);
  }
  if (dataTransfer.items && dataTransfer.items.length > 0) {
    return Array.from(dataTransfer.items)
      .filter((item) => item.kind === 'file')
      .map((item) => item.getAsFile())
      .filter(Boolean);
  }
  return [];
}

/**
 * Reusable Accessible Avatar Dropzone
 * Fixes drag-and-drop reliably:
 * - Wraps full avatar + ring container so drop target is generous
 * - Calls preventDefault() + stopPropagation() on BOTH dragenter and dragover
 * - Uses dragCounter ref so nested child elements never flicker the highlight
 * - Reads both dataTransfer.files and dataTransfer.items, accepting MIME OR .png/.jpg/.webp extension
 * - Rejects multiple files, non-images, and >5 MB payloads with clear toasts
 * - Prevents accidental browser navigation on window-level dragover/drop while mounted
 */
export default function AvatarDropzone({
  disabled = false,
  onFileAccepted,
  onClickAvatar,
  className = '',
  children,
}) {
  const { showToast } = useToast();
  const dragCounterRef = useRef(0);
  const [isDragging, setIsDragging] = useState(false);

  useEffect(() => {
    const preventWindowDrop = (event) => {
      event.preventDefault();
    };
    window.addEventListener('dragover', preventWindowDrop);
    window.addEventListener('drop', preventWindowDrop);
    return () => {
      window.removeEventListener('dragover', preventWindowDrop);
      window.removeEventListener('drop', preventWindowDrop);
    };
  }, []);

  const validateFiles = useCallback(
    (files) => {
      if (!files || files.length === 0) {
        return null;
      }
      if (files.length > 1) {
        showToast('Please drop only one image at a time.', 'error');
        return null;
      }
      const file = files[0];
      const mime = (file.type || '').toLowerCase();
      const hasValidMime = mime ? ALLOWED_MIME_TYPES.has(mime) : false;
      const hasValidExt = ALLOWED_EXT_RE.test(file.name || '');

      if (!hasValidMime && !(mime === '' && hasValidExt) && !hasValidExt) {
        showToast('Unsupported file. Drop a PNG, JPEG, or WebP photo.', 'error');
        return null;
      }
      if (file.size > MAX_CLIENT_BYTES) {
        showToast('Photo exceeds 5 MB limit. Choose a smaller image.', 'error');
        return null;
      }
      return file;
    },
    [showToast]
  );

  const handleDragEnter = (event) => {
    event.preventDefault();
    event.stopPropagation();
    if (disabled) return;
    dragCounterRef.current += 1;
    if (dragCounterRef.current === 1) {
      setIsDragging(true);
    }
  };

  const handleDragOver = (event) => {
    event.preventDefault();
    event.stopPropagation();
    if (event.dataTransfer) {
      event.dataTransfer.dropEffect = disabled ? 'none' : 'copy';
    }
    if (!disabled && !isDragging) {
      setIsDragging(true);
    }
  };

  const handleDragLeave = (event) => {
    event.preventDefault();
    event.stopPropagation();
    dragCounterRef.current = Math.max(0, dragCounterRef.current - 1);
    if (dragCounterRef.current === 0) {
      setIsDragging(false);
    }
  };

  const handleDrop = (event) => {
    event.preventDefault();
    event.stopPropagation();
    dragCounterRef.current = 0;
    setIsDragging(false);
    if (disabled) return;

    const files = extractDroppedFiles(event.dataTransfer);
    if (!files.length) {
      showToast('No image file detected. Drop a PNG, JPEG, or WebP file from your device.', 'info');
      return;
    }
    const accepted = validateFiles(files);
    if (accepted) {
      onFileAccepted?.(accepted);
    }
  };

  return (
    <div
      role="button"
      tabIndex={disabled ? -1 : 0}
      aria-label="Upload or drop profile picture"
      onClick={() => {
        if (!disabled) onClickAvatar?.();
      }}
      onKeyDown={(e) => {
        if (!disabled && (e.key === 'Enter' || e.key === ' ')) {
          e.preventDefault();
          onClickAvatar?.();
        }
      }}
      onDragEnter={handleDragEnter}
      onDragOver={handleDragOver}
      onDragLeave={handleDragLeave}
      onDrop={handleDrop}
      className={`group relative flex cursor-pointer items-center justify-center rounded-2xl border border-dashed transition-colors duration-200 focus-visible:outline-2 focus-visible:outline-offset-4 focus-visible:outline-[#B9A7E8] ${
        isDragging
          ? 'border-[#DCD3FA] bg-[#2A1B4E]/65'
          : 'border-white/12 bg-white/[0.02] hover:border-[#B9A7E8]/45 hover:bg-[#2A1B4E]/25'
      } ${className}`.trim()}
    >
      {children}

      {/* Glass Drop Feedback Overlay (strictly pointer-events: none) */}
      <div
        aria-hidden="true"
        className={`pointer-events-none absolute inset-0 z-20 flex flex-col items-center justify-center rounded-2xl transition-opacity duration-200 ${
          isDragging ? 'bg-[#1A1230]/85 opacity-100' : 'opacity-0'
        }`}
      >
        <Upload className="mb-1.5 h-5 w-5 text-[#DCD3FA]" aria-hidden="true" />
        <span className="px-3 text-center text-xs font-semibold tracking-wide text-[#F5F3FA]">
          Drop photo here
        </span>
      </div>
    </div>
  );
}
