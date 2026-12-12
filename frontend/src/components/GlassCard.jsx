import { memo } from 'react';

/**
 * Pure, Memoized Glass Window Container
 * Hover zoom, Z-lift, spotlight (--mx, --my), and tilt are handled globally via
 * event delegation in useMouse.js with zero per-card listeners.
 */
const GlassCard = memo(function GlassCard({
  children,
  className = '',
  variant = 'default', // 'default' | 'strong' | 'tile'
  as = 'div',
  interactive = true,
  hoverScale = 1.04,
  maxTilt = 6,
  cursorLabel = 'View',
  ...rest
}) {
  const variantClass =
    variant === 'strong'
      ? 'glass glass-strong'
      : variant === 'tile'
        ? 'glass-tile'
        : 'glass';
  const Component = as;

  return (
    <Component
      data-glass={interactive ? 'window' : undefined}
      data-cursor={interactive ? cursorLabel : undefined}
      data-hover-scale={interactive ? hoverScale : undefined}
      data-max-tilt={interactive ? maxTilt : undefined}
      className={`${variantClass} ${className}`.trim()}
      {...rest}
    >
      {children}
    </Component>
  );
});

export default GlassCard;
