import React, { useEffect, useId, useRef } from 'react';
import { M3Icon } from '../../icons/M3Icon.tsx';

export interface M3CheckboxProps {
  id?: string;
  checked: boolean;
  indeterminate?: boolean;
  onChange: (checked: boolean) => void;
  label?: React.ReactNode;
  disabled?: boolean;
  className?: string;
}

export function M3Checkbox({
  id,
  checked,
  indeterminate = false,
  onChange,
  label,
  disabled = false,
  className,
}: M3CheckboxProps): React.JSX.Element {
  const autoId = useId();
  const inputId = id ?? autoId;
  const inputRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    if (inputRef.current) {
      inputRef.current.indeterminate = indeterminate;
    }
  }, [indeterminate]);

  return (
    <label
      htmlFor={inputId}
      className={[
        'm3-checkbox',
        disabled ? 'm3-checkbox--disabled' : '',
        className ?? '',
      ]
        .filter(Boolean)
        .join(' ')}
    >
      <span className="m3-checkbox__control">
        <input
          ref={inputRef}
          id={inputId}
          type="checkbox"
          checked={checked}
          disabled={disabled}
          onChange={(ev) => onChange(ev.target.checked)}
          className="m3-checkbox__input"
        />
        <span
          className={[
            'm3-checkbox__box',
            checked || indeterminate ? 'm3-checkbox__box--active' : '',
          ]
            .filter(Boolean)
            .join(' ')}
          aria-hidden="true"
        >
          {indeterminate ? (
            <span className="m3-checkbox__dash" />
          ) : (
            checked && <M3Icon name="check" size={14} />
          )}
        </span>
      </span>
      {label && <span className="m3-checkbox__label">{label}</span>}
    </label>
  );
}
