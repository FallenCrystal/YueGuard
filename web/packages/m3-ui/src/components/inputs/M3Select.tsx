import React, { useId } from 'react';
import { M3Icon } from '../../icons/M3Icon.tsx';

export interface M3SelectOption {
  value: string;
  label: string;
  disabled?: boolean;
}

export interface M3SelectProps {
  id?: string;
  name?: string;
  label: string;
  value: string;
  onChange: (value: string) => void;
  options: readonly M3SelectOption[];
  variant?: 'outlined' | 'filled';
  placeholder?: string;
  supportingText?: string;
  errorText?: string;
  required?: boolean;
  disabled?: boolean;
  className?: string;
}

export function M3Select({
  id,
  name,
  label,
  value,
  onChange,
  options,
  variant = 'outlined',
  placeholder,
  supportingText,
  errorText,
  required = false,
  disabled = false,
  className,
}: M3SelectProps): React.JSX.Element {
  const autoId = useId();
  const selectId = id ?? autoId;
  const helperId = `${selectId}-helper`;
  const hasError = Boolean(errorText);
  const helperText = errorText || supportingText;

  return (
    <div
      className={[
        'm3-select',
        `m3-select--${variant}`,
        hasError ? 'm3-select--error' : '',
        disabled ? 'm3-select--disabled' : '',
        className ?? '',
      ]
        .filter(Boolean)
        .join(' ')}
    >
      <div className="m3-select__box">
        <label htmlFor={selectId} className="m3-select__label">
          {label}
          {required ? ' *' : ''}
        </label>
        <select
          id={selectId}
          name={name}
          value={value}
          required={required}
          disabled={disabled}
          aria-invalid={hasError || undefined}
          aria-describedby={helperText ? helperId : undefined}
          onChange={(ev) => onChange(ev.target.value)}
          className="m3-select__control"
        >
          {placeholder && (
            <option value="" disabled={required}>
              {placeholder}
            </option>
          )}
          {options.map((opt) => (
            <option key={opt.value} value={opt.value} disabled={opt.disabled}>
              {opt.label}
            </option>
          ))}
        </select>
        <span className="m3-select__chevron" aria-hidden="true">
          <M3Icon name="expand_more" size={20} />
        </span>
      </div>
      {helperText && (
        <div
          id={helperId}
          role={hasError ? 'alert' : undefined}
          className={[
            'm3-text-field__supporting',
            hasError ? 'm3-text-field__supporting--error' : '',
          ]
            .filter(Boolean)
            .join(' ')}
        >
          {helperText}
        </div>
      )}
    </div>
  );
}
