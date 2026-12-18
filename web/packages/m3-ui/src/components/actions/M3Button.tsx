import React from 'react';
import { M3Icon, type M3IconName } from '../../icons/M3Icon.tsx';

export type M3ButtonVariant = 'filled' | 'tonal' | 'outlined' | 'text' | 'elevated';
export type M3ButtonSize = 'sm' | 'md' | 'lg';
export type M3ButtonTone = 'primary' | 'error';

export interface M3ButtonProps extends React.ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: M3ButtonVariant;
  size?: M3ButtonSize;
  leadingIcon?: M3IconName;
  trailingIcon?: M3IconName;
  loading?: boolean;
  fullWidth?: boolean;
  tone?: M3ButtonTone;
}

export function M3Button({
  variant = 'filled',
  size = 'md',
  leadingIcon,
  trailingIcon,
  loading = false,
  fullWidth = false,
  tone = 'primary',
  disabled,
  className,
  type = 'button',
  children,
  ...rest
}: M3ButtonProps): React.JSX.Element {
  const isDisabled = Boolean(disabled || loading);
  const classes = [
    'm3-btn',
    'm3-state-layer',
    `m3-btn--${variant}`,
    `m3-btn--${size}`,
    tone === 'error' ? 'm3-btn--error' : '',
    fullWidth ? 'm3-btn--full-width' : '',
    loading ? 'm3-btn--loading' : '',
    className ?? '',
  ]
    .filter(Boolean)
    .join(' ');

  const iconSize = size === 'sm' ? 16 : size === 'lg' ? 20 : 18;

  return (
    <button
      {...rest}
      type={type}
      disabled={isDisabled}
      aria-busy={loading || undefined}
      className={classes}
    >
      {loading ? (
        <span className="m3-btn__spinner" aria-hidden="true" />
      ) : (
        leadingIcon && <M3Icon name={leadingIcon} size={iconSize} className="m3-btn__icon" />
      )}
      <span className="m3-btn__label">{children}</span>
      {!loading && trailingIcon && (
        <M3Icon name={trailingIcon} size={iconSize} className="m3-btn__icon" />
      )}
    </button>
  );
}
