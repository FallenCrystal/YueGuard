import React from 'react';

export interface M3BadgeProps {
  count?: number;
  max?: number;
  dot?: boolean;
  label?: string;
  tone?: 'error' | 'primary' | 'secondary' | 'status-active' | 'status-warning';
  ariaLabel?: string;
  className?: string;
}

export function M3Badge({
  count,
  max = 99,
  dot = false,
  label,
  tone = 'error',
  ariaLabel,
  className,
}: M3BadgeProps): React.JSX.Element | null {
  if (!dot && count === undefined && !label) {
    return null;
  }

  const displayText =
    label ??
    (count !== undefined ? (count > max ? `${max}+` : String(count)) : '');

  return (
    <span
      aria-label={ariaLabel}
      className={[
        'm3-badge',
        dot ? 'm3-badge--dot' : 'm3-badge--pill',
        `m3-badge--${tone}`,
        className ?? '',
      ]
        .filter(Boolean)
        .join(' ')}
    >
      {!dot && displayText}
    </span>
  );
}
