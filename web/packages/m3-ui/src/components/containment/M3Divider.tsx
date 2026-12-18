import React from 'react';

export interface M3DividerProps {
  orientation?: 'horizontal' | 'vertical';
  inset?: 'none' | 'start' | 'middle';
  className?: string;
}

export function M3Divider({
  orientation = 'horizontal',
  inset = 'none',
  className,
}: M3DividerProps): React.JSX.Element {
  return (
    <hr
      aria-orientation={orientation}
      className={[
        'm3-divider',
        `m3-divider--${orientation}`,
        inset !== 'none' ? `m3-divider--inset-${inset}` : '',
        className ?? '',
      ]
        .filter(Boolean)
        .join(' ')}
    />
  );
}
