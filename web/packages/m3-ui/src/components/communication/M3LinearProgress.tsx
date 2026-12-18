import React from 'react';

export interface M3LinearProgressProps {
  value?: number;
  max?: number;
  indeterminate?: boolean;
  tone?: 'primary' | 'active' | 'warning' | 'error';
  ariaLabel?: string;
  showLabel?: boolean;
  className?: string;
}

export function M3LinearProgress({
  value = 0,
  max = 100,
  indeterminate = false,
  tone = 'primary',
  ariaLabel = 'Progress',
  showLabel = false,
  className,
}: M3LinearProgressProps): React.JSX.Element {
  const clamped = max > 0 ? Math.max(0, Math.min(100, (value / max) * 100)) : 0;

  return (
    <div className={['m3-linear-progress', className ?? ''].filter(Boolean).join(' ')}>
      <div
        role="progressbar"
        aria-label={ariaLabel}
        aria-valuemin={0}
        aria-valuemax={max}
        aria-valuenow={indeterminate ? undefined : Math.round(value)}
        className={[
          'm3-linear-progress__track',
          `m3-linear-progress--${tone}`,
          indeterminate ? 'm3-linear-progress--indeterminate' : '',
        ]
          .filter(Boolean)
          .join(' ')}
      >
        <div
          className="m3-linear-progress__bar"
          style={indeterminate ? undefined : { width: `${clamped}%` }}
        />
      </div>
      {showLabel && !indeterminate && (
        <span className="m3-linear-progress__label">{Math.round(clamped)}%</span>
      )}
    </div>
  );
}
