import { memo, useState } from 'react';

const SIZE_CLASSES = {
  xs: 'h-7 w-7 text-[10px]',
  sm: 'h-9 w-9 text-xs',
  md: 'h-12 w-12 text-sm',
  lg: 'h-16 w-16 text-lg',
  fill: 'h-full w-full text-2xl sm:text-3xl',
};

function getInitials(username) {
  const clean = String(username || '').trim();
  if (!clean) return 'MB';
  const parts = clean.split(/[\s._-]+/).filter(Boolean);
  if (parts.length >= 2) {
    return `${parts[0][0]}${parts[1][0]}`.toUpperCase();
  }
  return clean.slice(0, 2).toUpperCase();
}

/**
 * Circular Glass Avatar with Automatic Initials Fallback
 * Lightweight surface (gradient + 1px border, NO backdrop-filter).
 */
const UserAvatar = memo(function UserAvatar({
  src,
  username,
  size = 'md',
  className = '',
  alt,
}) {
  const [failedSrc, setFailedSrc] = useState(null);

  const sizeCls = SIZE_CLASSES[size] || SIZE_CLASSES.md;
  const initials = getInitials(username);
  const showImage = Boolean(src) && failedSrc !== src;

  return (
    <span
      className={`relative inline-flex shrink-0 items-center justify-center overflow-hidden rounded-full border border-[#B9A7E8]/45 bg-gradient-to-br from-[#2A1B4E] via-[#473188] to-[#6B4FBB] font-heading font-semibold tracking-wider text-[#F5F3FA] shadow-[0_6px_18px_rgba(7,5,13,0.55),inset_1px_1px_0_rgba(255,255,255,0.22)] select-none ${sizeCls} ${className}`.trim()}
    >
      {showImage ? (
        <img
          src={src}
          alt={alt || `${username || 'User'} avatar`}
          onError={() => setFailedSrc(src)}
          draggable={false}
          className="h-full w-full object-cover"
        />
      ) : (
        <span aria-hidden="true">{initials}</span>
      )}
    </span>
  );
});

export default UserAvatar;
