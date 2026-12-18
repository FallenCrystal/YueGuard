import React from 'react';
import { M3Icon, type M3IconName } from '../../icons/M3Icon.tsx';

export interface M3ChipProps {
  label: string;
  variant?: 'assist' | 'filter' | 'input' | 'suggestion';
  selected?: boolean;
  leadingIcon?: M3IconName;
  onClick?: () => void;
  onRemove?: () => void;
  disabled?: boolean;
  title?: string;
  className?: string;
}

export function M3Chip({
  label,
  variant = 'assist',
  selected = false,
  leadingIcon,
  onClick,
  onRemove,
  disabled = false,
  title,
  className,
}: M3ChipProps): React.JSX.Element {
  const showCheck = variant === 'filter' && selected;
  const classes = [
    'm3-chip',
    `m3-chip--${variant}`,
    selected ? 'm3-chip--selected' : '',
    onClick ? 'm3-chip--clickable m3-state-layer' : '',
    disabled ? 'm3-chip--disabled' : '',
    className ?? '',
  ]
    .filter(Boolean)
    .join(' ');

  if (variant === 'input' && onRemove) {
    return (
      <span className={classes} title={title}>
        {leadingIcon && <M3Icon name={leadingIcon} size={18} className="m3-chip__icon" />}
        <span className="m3-chip__label">{label}</span>
        <button
          type="button"
          disabled={disabled}
          aria-label={`Remove ${label}`}
          className="m3-chip__remove"
          onClick={onRemove}
        >
          <M3Icon name="close" size={16} />
        </button>
      </span>
    );
  }

  if (onClick) {
    return (
      <button
        type="button"
        disabled={disabled}
        aria-pressed={variant === 'filter' ? selected : undefined}
        title={title}
        className={classes}
        onClick={onClick}
      >
        {showCheck ? (
          <M3Icon name="check" size={18} className="m3-chip__icon" />
        ) : (
          leadingIcon && <M3Icon name={leadingIcon} size={18} className="m3-chip__icon" />
        )}
        <span className="m3-chip__label">{label}</span>
      </button>
    );
  }

  return (
    <span className={classes} title={title}>
      {showCheck ? (
        <M3Icon name="check" size={18} className="m3-chip__icon" />
      ) : (
        leadingIcon && <M3Icon name={leadingIcon} size={18} className="m3-chip__icon" />
      )}
      <span className="m3-chip__label">{label}</span>
    </span>
  );
}
