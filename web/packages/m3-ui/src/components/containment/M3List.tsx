import React from 'react';

export interface M3ListProps {
  dense?: boolean;
  divided?: boolean;
  ariaLabel?: string;
  className?: string;
  children: React.ReactNode;
}

export function M3List({
  dense = false,
  divided = false,
  ariaLabel,
  className,
  children,
}: M3ListProps): React.JSX.Element {
  return (
    <div
      role="list"
      aria-label={ariaLabel}
      className={[
        'm3-list',
        dense ? 'm3-list--dense' : '',
        divided ? 'm3-list--divided' : '',
        className ?? '',
      ]
        .filter(Boolean)
        .join(' ')}
    >
      {children}
    </div>
  );
}

export interface M3ListItemProps {
  headline: React.ReactNode;
  supportingText?: React.ReactNode;
  overline?: React.ReactNode;
  leading?: React.ReactNode;
  trailing?: React.ReactNode;
  onClick?: () => void;
  selected?: boolean;
  disabled?: boolean;
  className?: string;
}

export function M3ListItem({
  headline,
  supportingText,
  overline,
  leading,
  trailing,
  onClick,
  selected = false,
  disabled = false,
  className,
}: M3ListItemProps): React.JSX.Element {
  const classes = [
    'm3-list-item',
    onClick ? 'm3-list-item--interactive m3-state-layer' : '',
    selected ? 'm3-list-item--selected' : '',
    disabled ? 'm3-list-item--disabled' : '',
    className ?? '',
  ]
    .filter(Boolean)
    .join(' ');

  const content = (
    <>
      {leading && <div className="m3-list-item__leading">{leading}</div>}
      <div className="m3-list-item__content">
        {overline && <div className="m3-list-item__overline">{overline}</div>}
        <div className="m3-list-item__headline">{headline}</div>
        {supportingText && <div className="m3-list-item__supporting">{supportingText}</div>}
      </div>
      {trailing && <div className="m3-list-item__trailing">{trailing}</div>}
    </>
  );

  if (onClick) {
    return (
      <div role="listitem">
        <button
          type="button"
          disabled={disabled}
          className={classes}
          onClick={onClick}
        >
          {content}
        </button>
      </div>
    );
  }

  return (
    <div role="listitem" className={classes}>
      {content}
    </div>
  );
}
