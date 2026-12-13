import { Suspense, lazy, useEffect, useRef, useState } from 'react';
import { Camera, ChevronDown, ImagePlus, Loader2, Trash2, Upload } from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import { deleteAvatarFile, uploadAvatarFile } from '../services/avatarApi';
import AvatarDropzone from './AvatarDropzone';
import AvatarRings from './AvatarRings';
import CropDialog from './CropDialog';
import UserAvatar from './UserAvatar';

const SelfieCapture = lazy(() => import('./SelfieCapture'));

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

function blobToDataUrl(blob) {
  return new Promise((resolve) => {
    const reader = new FileReader();
    reader.onloadend = () => resolve(typeof reader.result === 'string' ? reader.result : '');
    reader.onerror = () => resolve('');
    reader.readAsDataURL(blob);
  });
}

/**
 * Dashboard & Edit-Profile Avatar Uploader
 * - Concentric animated <AvatarRings> + <AvatarDropzone> supporting PNG/JPEG/WebP drag-drop & click
 * - Uses visually hidden (sr-only, not display:none) file input and resets input.value after every pick
 * - Change photo glass menu: Upload from device, Take a selfie (lazy SelfieCapture), Remove photo
 * - Optimistic cropped preview while FormData uploads + ring upload/success/error states
 */
export default function AvatarUploader({ username, onAvatarChanged, compact = false }) {
  const { avatarUrl, setUser, setAvatarPreviewUrl, clearAvatarUrl } = useAuth();
  const { showToast } = useToast();

  const fileInputRef = useRef(null);
  const menuWrapRef = useRef(null);
  const statusTimerRef = useRef(0);
  const optimisticUrlRef = useRef('');

  const [pendingFile, setPendingFile] = useState(null);
  const [cropOpen, setCropOpen] = useState(false);
  const [selfieOpen, setSelfieOpen] = useState(false);
  const [menuOpen, setMenuOpen] = useState(false);

  const [uploading, setUploading] = useState(false);
  const [removing, setRemoving] = useState(false);
  const [ringStatus, setRingStatus] = useState('idle'); // 'idle' | 'uploading' | 'success' | 'error'
  const [optimisticPreview, setOptimisticPreview] = useState('');

  const scheduleRingReset = (delayMs) => {
    if (statusTimerRef.current) window.clearTimeout(statusTimerRef.current);
    statusTimerRef.current = window.setTimeout(() => {
      setRingStatus('idle');
    }, delayMs);
  };

  useEffect(() => {
    return () => {
      if (statusTimerRef.current) window.clearTimeout(statusTimerRef.current);
      if (optimisticUrlRef.current) URL.revokeObjectURL(optimisticUrlRef.current);
    };
  }, []);

  // Dismiss Change photo popover cleanly on outside click or Escape
  useEffect(() => {
    if (!menuOpen) return undefined;
    const onPointerDown = (e) => {
      if (menuWrapRef.current && !menuWrapRef.current.contains(e.target)) {
        setMenuOpen(false);
      }
    };
    const onKeyDown = (e) => {
      if (e.key === 'Escape') setMenuOpen(false);
    };
    window.addEventListener('pointerdown', onPointerDown);
    window.addEventListener('keydown', onKeyDown);
    return () => {
      window.removeEventListener('pointerdown', onPointerDown);
      window.removeEventListener('keydown', onKeyDown);
    };
  }, [menuOpen]);

  const validateAndOpenCrop = (file) => {
    if (!file) return;
    const mime = (file.type || '').toLowerCase();
    const validMime = mime ? ALLOWED_MIME_TYPES.has(mime) : false;
    const validExt = ALLOWED_EXT_RE.test(file.name || '');
    if (!validMime && !validExt) {
      showToast('Please select a valid PNG, JPEG, or WebP image.', 'error');
      return;
    }
    if (file.size > MAX_CLIENT_BYTES) {
      showToast('Image is larger than 5 MB. Choose a smaller photo.', 'error');
      return;
    }
    setPendingFile(file);
    setCropOpen(true);
  };

  const handleFileChange = (e) => {
    const file = e.target.files?.[0] || null;
    // Always reset value so picking the exact same file again triggers onChange
    e.target.value = '';
    validateAndOpenCrop(file);
  };

  const uploadProcessedWebp = async (webpBlob) => {
    if (!webpBlob) return;
    if (optimisticUrlRef.current) {
      URL.revokeObjectURL(optimisticUrlRef.current);
    }
    const localUrl = URL.createObjectURL(webpBlob);
    optimisticUrlRef.current = localUrl;
    setOptimisticPreview(localUrl);
    setRingStatus('uploading');
    setUploading(true);

    try {
      const res = await uploadAvatarFile(webpBlob, 'avatar.webp');
      // Only fall back to non-revocable Data URL if server omitted signedUrl (never pass a blob URL that gets revoked)
      const finalPreviewUrl = res.signedUrl || (await blobToDataUrl(webpBlob));
      setAvatarPreviewUrl(finalPreviewUrl);
      setUser((prev) =>
        prev
          ? {
              ...prev,
              avatarPath: res.avatarPath || null,
              avatarUpdatedAt: res.avatarUpdatedAt || null,
            }
          : prev
      );
      onAvatarChanged?.({
        avatarPath: res.avatarPath || null,
        avatarUpdatedAt: res.avatarUpdatedAt || null,
      });

      setOptimisticPreview('');
      if (optimisticUrlRef.current) {
        URL.revokeObjectURL(optimisticUrlRef.current);
        optimisticUrlRef.current = '';
      }
      setCropOpen(false);
      setSelfieOpen(false);
      setPendingFile(null);

      setRingStatus('success');
      scheduleRingReset(700);
      showToast(res.message || 'Profile photo updated.', 'success');
    } catch (err) {
      // Roll back optimistic preview cleanly on upload error
      setOptimisticPreview('');
      if (optimisticUrlRef.current) {
        URL.revokeObjectURL(optimisticUrlRef.current);
        optimisticUrlRef.current = '';
      }
      setRingStatus('error');
      scheduleRingReset(950);
      showToast(err?.message || 'Could not upload profile photo.', 'error');
    } finally {
      setUploading(false);
    }
  };

  const handleRemove = async () => {
    if (removing || (!avatarUrl && !optimisticPreview)) return;
    setMenuOpen(false);
    setRemoving(true);
    setRingStatus('uploading');
    try {
      const res = await deleteAvatarFile();
      clearAvatarUrl();
      setUser((prev) =>
        prev ? { ...prev, avatarPath: null, avatarUpdatedAt: null } : prev
      );
      onAvatarChanged?.({ avatarPath: null, avatarUpdatedAt: null });
      setRingStatus('idle');
      showToast(res.message || 'Profile photo removed.', 'info');
    } catch (err) {
      setRingStatus('error');
      scheduleRingReset(900);
      showToast(err?.message || 'Unable to remove profile photo.', 'error');
    } finally {
      setRemoving(false);
    }
  };

  const triggerDevicePicker = () => {
    setMenuOpen(false);
    fileInputRef.current?.click();
  };

  const activePhotoSrc = optimisticPreview || avatarUrl;

  return (
    <div
      className={
        compact
          ? 'flex flex-wrap items-center gap-3 sm:gap-4'
          : 'flex flex-col items-center gap-2.5'
      }
    >
      {/* Bulletproof visually hidden file input (never prints browser "No file chosen" text) */}
      <input
        ref={fileInputRef}
        type="file"
        tabIndex={-1}
        accept="image/png,image/jpeg,image/webp"
        onChange={handleFileChange}
        className="mfbas-file-hidden"
        aria-label="Upload profile photo from device"
      />

      {compact ? (
        <AvatarDropzone
          disabled={uploading}
          onClickAvatar={triggerDevicePicker}
          onFileAccepted={validateAndOpenCrop}
          className="h-20 w-20 shrink-0 p-1.5"
        >
          <UserAvatar src={activePhotoSrc} username={username} size="fill" />
        </AvatarDropzone>
      ) : (
        <AvatarDropzone
          disabled={uploading}
          onClickAvatar={triggerDevicePicker}
          onFileAccepted={validateAndOpenCrop}
          className="flex-col px-2.5 py-2"
        >
          <AvatarRings status={ringStatus} mode="profile" className="p-5 sm:p-6">
            <UserAvatar src={activePhotoSrc} username={username} size="fill" />
          </AvatarRings>
          <span className="mt-0.5 text-[11px] font-medium tracking-wide text-[#B9A7E8]/80">
            Drag &amp; drop or click photo
          </span>
        </AvatarDropzone>
      )}

      {/* Change Photo Glass Popover Trigger */}
      <div ref={menuWrapRef} className="relative self-center">
        <button
          type="button"
          data-cursor="Upload"
          disabled={uploading || removing}
          aria-haspopup="menu"
          aria-expanded={menuOpen}
          onClick={() => setMenuOpen((o) => !o)}
          className="glass-pill inline-flex min-h-[44px] items-center gap-1.5 px-4 py-2 text-xs font-semibold text-[#F5F3FA] hover:border-[#B9A7E8]/60 disabled:opacity-50"
        >
          {uploading || removing ? (
            <Loader2 className="h-3.5 w-3.5 animate-spin text-[#B9A7E8]" aria-hidden="true" />
          ) : (
            <ImagePlus className="h-3.5 w-3.5 text-[#B9A7E8]" aria-hidden="true" />
          )}
          <span>{uploading ? 'Uploading...' : 'Change photo'}</span>
          <ChevronDown
            className={`h-3.5 w-3.5 text-[#B9A7E8] transition-transform duration-150 ${
              menuOpen ? 'rotate-180' : ''
            }`}
            aria-hidden="true"
          />
        </button>

        {menuOpen && (
          <div
            role="menu"
            className="glass glass-strong absolute top-full left-0 z-40 mt-2 w-52 overflow-hidden rounded-2xl border border-[#B9A7E8]/35 p-1.5 shadow-[0_16px_40px_rgba(7,5,13,0.75)]"
          >
            <button
              type="button"
              role="menuitem"
              onClick={triggerDevicePicker}
              className="flex w-full items-center gap-2.5 rounded-xl px-3 py-2 text-left text-xs font-medium text-[#F5F3FA] transition-colors hover:bg-[#6B4FBB]/35"
            >
              <Upload className="h-3.5 w-3.5 text-[#B9A7E8]" aria-hidden="true" />
              <span>Upload from device</span>
            </button>

            <button
              type="button"
              role="menuitem"
              onClick={() => {
                setMenuOpen(false);
                setSelfieOpen(true);
              }}
              className="flex w-full items-center gap-2.5 rounded-xl px-3 py-2 text-left text-xs font-medium text-[#F5F3FA] transition-colors hover:bg-[#6B4FBB]/35"
            >
              <Camera className="h-3.5 w-3.5 text-[#B9A7E8]" aria-hidden="true" />
              <span>Take a selfie</span>
            </button>

            {activePhotoSrc && (
              <button
                type="button"
                role="menuitem"
                onClick={handleRemove}
                className="flex w-full items-center gap-2.5 rounded-xl px-3 py-2 text-left text-xs font-medium text-[#E8B8C8] transition-colors hover:bg-[#C4738E]/20"
              >
                <Trash2 className="h-3.5 w-3.5 text-[#D58BA8]" aria-hidden="true" />
                <span>Remove photo</span>
              </button>
            )}
          </div>
        )}
      </div>

      <CropDialog
        key={pendingFile ? `${pendingFile.name}-${pendingFile.lastModified}` : 'empty'}
        file={pendingFile}
        open={cropOpen}
        uploading={uploading}
        onClose={() => {
          if (!uploading) {
            setCropOpen(false);
            setPendingFile(null);
          }
        }}
        onConfirm={uploadProcessedWebp}
      />

      {selfieOpen && (
        <Suspense fallback={null}>
          <SelfieCapture
            open={selfieOpen}
            uploading={uploading}
            onClose={() => {
              if (!uploading) setSelfieOpen(false);
            }}
            onCaptureWebp={uploadProcessedWebp}
          />
        </Suspense>
      )}
    </div>
  );
}
