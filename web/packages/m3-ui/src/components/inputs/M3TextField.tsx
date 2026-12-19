import React, { useId, useState } from 'react';
import { M3Icon, type M3IconName } from '../../icons/M3Icon.tsx';

export interface M3TextFieldProps {
  id?: string;
  name?: string;
  label: string;
  value: string;
  onChange: (value: string) => void;
  onBlur?: () => void;
  onKeyDown?: React.KeyboardEventHandler<HTMLInputElement | HTMLTextAreaElement>;
  variant?: 'outlined' | 'filled';
  type?: 'text' | 'email' | 'password' | 'number' | 'search' | 'url' | 'time' | 'date';
  placeholder?: string;
  supportingText?: string;
  errorText?: string;
  leadingIcon?: M3IconName;
  trailing?: React.ReactNode;
  required?: boolean;
  disabled?: boolean;
  readOnly?: boolean;
  multiline?: boolean;
  rows?: number;
  min?: number;
  max?: number;
  step?: number | 'any';
  autoComplete?: string;
  ariaLabel?: string;
  className?: string;
}

export function M3TextField({
  id,
  name,
  label,
  value,
  onChange,
  onBlur,
  onKeyDown,
  variant = 'outlined',
  type = 'text',
  placeholder,
  supportingText,
  errorText,
  leadingIcon,
  trailing,
  required = false,
  disabled = false,
  readOnly = false,
  multiline = false,
  rows = 4,
  min,
  max,
  step,
  autoComplete,
  ariaLabel,
  className,
}: M3TextFieldProps): React.JSX.Element {
  const autoId = useId();
  const inputId = id ?? autoId;
  const helperId = `${inputId}-helper`;
  const [focused, setFocused] = useState(false);

  const hasError = Boolean(errorText);
  const hasValue = value.length > 0 || Boolean(placeholder) || type === 'time' || type === 'date';
  const floated = focused || hasValue;
  const helperText = errorText || supportingText;

  const wrapperClasses = [
    'm3-text-field',
    `m3-text-field--${variant}`,
    focused ? 'm3-text-field--focused' : '',
    floated ? 'm3-text-field--floated' : '',
    hasError ? 'm3-text-field--error' : '',
    disabled ? 'm3-text-field--disabled' : '',
    leadingIcon ? 'm3-text-field--has-leading' : '',
    trailing ? 'm3-text-field--has-trailing' : '',
    multiline ? 'm3-text-field--multiline' : '',
    className ?? '',
  ]
    .filter(Boolean)
    .join(' ');

  const sharedProps = {
    id: inputId,
    name,
    value,
    placeholder,
    required,
    disabled,
    readOnly,
    'aria-label': ariaLabel,
    'aria-invalid': hasError || undefined,
    'aria-describedby': helperText ? helperId : undefined,
    onFocus: () => setFocused(true),
    onBlur: () => {
      setFocused(false);
      onBlur?.();
    },
    onKeyDown,
    className: 'm3-text-field__input',
  };

  return (
    <div className={wrapperClasses}>
      <div className="m3-text-field__box">
        {leadingIcon && (
          <span className="m3-text-field__leading">
            <M3Icon name={leadingIcon} size={20} />
          </span>
        )}
        <div className="m3-text-field__control">
          <label htmlFor={inputId} className="m3-text-field__label">
            {label}
            {required ? ' *' : ''}
          </label>
          {multiline ? (
            <textarea
              {...sharedProps}
              rows={rows}
              onChange={(ev) => onChange(ev.target.value)}
            />
          ) : (
            <input
              {...sharedProps}
              type={type}
              min={min}
              max={max}
              step={step}
              autoComplete={autoComplete}
              onChange={(ev) => onChange(ev.target.value)}
            />
          )}
        </div>
        {trailing && <div className="m3-text-field__trailing">{trailing}</div>}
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
