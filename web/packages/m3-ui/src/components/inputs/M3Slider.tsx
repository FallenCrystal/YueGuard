import React, { useId } from 'react';

export interface M3SliderProps {
  id?: string;
  label?: string;
  value: number;
  min: number;
  max: number;
  step?: number;
  onChange: (value: number) => void;
  disabled?: boolean;
  showValue?: boolean;
  formatValue?: (v: number) => string;
  className?: string;
}

export function M3Slider({
  id,
  label,
  value,
  min,
  max,
  step = 1,
  onChange,
  disabled = false,
  showValue = true,
  formatValue,
  className,
}: M3SliderProps): React.JSX.Element {
  const autoId = useId();
  const inputId = id ?? autoId;
  const span = max - min;
  const pct = span > 0 ? Math.max(0, Math.min(100, ((value - min) / span) * 100)) : 0;
  const display = formatValue ? formatValue(value) : String(value);

  return (
    <div
      className={[
        'm3-slider',
        disabled ? 'm3-slider--disabled' : '',
        className ?? '',
      ]
        .filter(Boolean)
        .join(' ')}
    >
      {(label || showValue) && (
        <div className="m3-slider__header">
          {label && (
            <label htmlFor={inputId} className="m3-slider__label">
              {label}
            </label>
          )}
          {showValue && <span className="m3-slider__value">{display}</span>}
        </div>
      )}
      <div className="m3-slider__track-wrap">
        <div className="m3-slider__track" aria-hidden="true">
          <div className="m3-slider__active-track" style={{ width: `${pct}%` }} />
        </div>
        <input
          id={inputId}
          type="range"
          min={min}
          max={max}
          step={step}
          value={value}
          disabled={disabled}
          onChange={(ev) => onChange(Number(ev.target.value))}
          className="m3-slider__input"
        />
      </div>
    </div>
  );
}
