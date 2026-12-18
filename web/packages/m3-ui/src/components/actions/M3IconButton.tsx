import React from 'react';
import { M3Icon, type M3IconName } from '../../icons/M3Icon.tsx';

export type M3IconButtonVariant = 'standard' | 'filled' | 'tonal' | 'outlined';

export interface M3IconButtonProps extends React.ButtonHTMLAttributes<HTMLButtonElement> {
  icon: M3IconName;
  ariaLabel: string;
  variant?: M3IconButtonVariant;
  selected?: boolean;
  size?: 'sm' | 'md';
}

export function M3IconButton({
  icon,
  ariaLabel,
  variant = 'standard',
  selected,
  size = 'md',
  className,
  type = 'button',
  ...rest
}: M3IconButtonProps): React.JSX.Element {
  const classes = [
    'm3-icon-btn',
    'm3-state-layer',
    `m3-icon-btn--${variant}`,
    `m3-icon-btn--${size}`,
    selected ? 'm3-icon-btn--selected' : '',
    className ?? '',
  ]
    .filter(Boolean)
    .join(' ');

  return (
    <button
      {...rest}
      type={type}
      aria-label={ariaLabel}
      aria-pressed={selected}
      className={classes}
    >
      <M3Icon name={icon} size={size === 'sm' ? 18 : 22} filled={Boolean(selected)} />
    </button>
  );
}
