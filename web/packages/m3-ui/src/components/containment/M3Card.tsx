import React from 'react';

export interface M3CardProps extends React.HTMLAttributes<HTMLDivElement> {
  variant?: 'elevated' | 'filled' | 'outlined';
  padding?: 'none' | 'sm' | 'md' | 'lg';
  interactive?: boolean;
  onClick?: () => void;
  children: React.ReactNode;
}

export function M3Card({
  variant = 'elevated',
  padding = 'md',
  interactive = false,
  onClick,
  className,
  children,
  ...rest
}: M3CardProps): React.JSX.Element {
  const isClickable = Boolean(interactive || onClick);
  const classes = [
    'm3-card',
    `m3-card--${variant}`,
    `m3-card--pad-${padding}`,
    isClickable ? 'm3-card--interactive m3-state-layer' : '',
    className ?? '',
  ]
    .filter(Boolean)
    .join(' ');

  if (onClick) {
    return (
      <div
        {...rest}
        role={rest.role ?? 'button'}
        tabIndex={rest.tabIndex ?? 0}
        className={classes}
        onClick={onClick}
        onKeyDown={(ev) => {
          rest.onKeyDown?.(ev);
          if (!ev.defaultPrevented && (ev.key === 'Enter' || ev.key === ' ')) {
            ev.preventDefault();
            onClick();
          }
        }}
      >
        {children}
      </div>
    );
  }

  return (
    <div {...rest} className={classes}>
      {children}
    </div>
  );
}
