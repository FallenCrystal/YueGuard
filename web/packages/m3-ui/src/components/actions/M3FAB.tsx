import React from 'react';
import { M3Icon, type M3IconName } from '../../icons/M3Icon.tsx';

export interface M3FABProps extends React.ButtonHTMLAttributes<HTMLButtonElement> {
  icon: M3IconName;
  label?: string;
  size?: 'small' | 'standard' | 'large';
  color?: 'primary' | 'surface' | 'secondary' | 'tertiary';
  ariaLabel?: string;
}

export function M3FAB({
  icon,
  label,
  size = 'standard',
  color = 'primary',
  ariaLabel,
  className,
  type = 'button',
  ...rest
}: M3FABProps): React.JSX.Element {
  const isExtended = Boolean(label);
  const classes = [
    'm3-fab',
    'm3-state-layer',
    `m3-fab--${isExtended ? 'extended' : size}`,
    `m3-fab--color-${color}`,
    className ?? '',
  ]
    .filter(Boolean)
    .join(' ');

  const iconSize = isExtended ? 24 : size === 'large' ? 36 : 24;

  return (
    <button
      {...rest}
      type={type}
      aria-label={ariaLabel ?? label ?? icon}
      className={classes}
    >
      <M3Icon name={icon} size={iconSize} />
      {label && <span className="m3-fab__label">{label}</span>}
    </button>
  );
}
