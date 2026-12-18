import React, { useId } from 'react';
import { M3Icon } from '../../icons/M3Icon.tsx';

export interface M3SwitchProps {
  id?: string;
  checked: boolean;
  onChange: (checked: boolean) => void;
  label?: React.ReactNode;
  supportingText?: React.ReactNode;
  disabled?: boolean;
  showIcons?: boolean;
  ariaLabel?: string;
  className?: string;
}

export function M3Switch({
  id,
  checked,
  onChange,
  label,
  supportingText,
  disabled = false,
  showIcons = true,
  ariaLabel,
  className,
}: M3SwitchProps): React.JSX.Element {
  const autoId = useId();
  const switchId = id ?? autoId;
  const labelId = `${switchId}-label`;

  const hasText = Boolean(label || supportingText);

  return (
    <div
      className={[
        'm3-switch-row',
        !hasText ? 'm3-switch-row--compact' : '',
        disabled ? 'm3-switch-row--disabled' : '',
        className ?? '',
      ]
        .filter(Boolean)
        .join(' ')}
    >
      {(label || supportingText) && (
        <div className="m3-switch-row__text">
          {label && (
            <label
              id={labelId}
              htmlFor={switchId}
              className="m3-switch-row__label"
            >
              {label}
            </label>
          )}
          {supportingText && (
            <div className="m3-switch-row__supporting">{supportingText}</div>
          )}
        </div>
      )}
      <button
        id={switchId}
        type="button"
        role="switch"
        aria-checked={checked}
        aria-label={ariaLabel}
        aria-labelledby={!ariaLabel && label ? labelId : undefined}
        disabled={disabled}
        className={[
          'm3-switch',
          checked ? 'm3-switch--checked' : '',
        ]
          .filter(Boolean)
          .join(' ')}
        onClick={() => {
          if (!disabled) {
            onChange(!checked);
          }
        }}
      >
        <span className="m3-switch__thumb">
          {showIcons && checked && <M3Icon name="check" size={14} />}
        </span>
      </button>
    </div>
  );
}
