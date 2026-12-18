import React from 'react';
import { M3Icon, type M3IconName } from '../../icons/M3Icon.tsx';

export interface M3SegmentedOption<T extends string = string> {
  value: T;
  label: string;
  icon?: M3IconName;
  disabled?: boolean;
}

export interface M3SegmentedButtonSingleProps<T extends string = string> {
  options: readonly M3SegmentedOption<T>[];
  value: T;
  onChange: (value: T) => void;
  multiple?: false;
  density?: 'standard' | 'compact';
  ariaLabel?: string;
  className?: string;
}

export interface M3SegmentedButtonMultiProps<T extends string = string> {
  options: readonly M3SegmentedOption<T>[];
  value: T[];
  onChange: (value: T[]) => void;
  multiple: true;
  density?: 'standard' | 'compact';
  ariaLabel?: string;
  className?: string;
}

export type M3SegmentedButtonProps<T extends string = string> =
  | M3SegmentedButtonSingleProps<T>
  | M3SegmentedButtonMultiProps<T>;

export function M3SegmentedButton<T extends string = string>(
  props: M3SegmentedButtonProps<T>,
): React.JSX.Element {
  const { options, density = 'standard', ariaLabel, className } = props;

  const isSelected = (optVal: T): boolean => {
    if (props.multiple) {
      return props.value.includes(optVal);
    }
    return props.value === optVal;
  };

  const handleSelect = (optVal: T): void => {
    if (props.multiple) {
      const exists = props.value.includes(optVal);
      const next = exists
        ? props.value.filter((v) => v !== optVal)
        : [...props.value, optVal];
      props.onChange(next);
    } else {
      props.onChange(optVal);
    }
  };

  return (
    <div
      role="group"
      aria-label={ariaLabel}
      className={[
        'm3-segmented',
        density === 'compact' ? 'm3-segmented--compact' : '',
        className ?? '',
      ]
        .filter(Boolean)
        .join(' ')}
    >
      {options.map((opt) => {
        const selected = isSelected(opt.value);
        return (
          <button
            key={opt.value}
            type="button"
            disabled={opt.disabled}
            aria-pressed={selected}
            className={[
              'm3-segmented__btn',
              'm3-state-layer',
              selected ? 'm3-segmented__btn--selected' : '',
            ]
              .filter(Boolean)
              .join(' ')}
            onClick={() => handleSelect(opt.value)}
          >
            {selected ? (
              <M3Icon name="check" size={18} className="m3-segmented__icon" />
            ) : (
              opt.icon && <M3Icon name={opt.icon} size={18} className="m3-segmented__icon" />
            )}
            <span>{opt.label}</span>
          </button>
        );
      })}
    </div>
  );
}
