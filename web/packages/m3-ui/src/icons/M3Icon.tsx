import React from 'react';
import { M3_ICON_PATHS, type M3IconName } from './paths.ts';

export type { M3IconName };

export interface M3IconProps {
  name: M3IconName;
  size?: number;
  filled?: boolean;
  className?: string;
  label?: string;
}

export function M3Icon({
  name,
  size = 24,
  filled = false,
  className,
  label,
}: M3IconProps): React.JSX.Element {
  const path = M3_ICON_PATHS[name];
  return (
    <svg
      xmlns="http://www.w3.org/2000/svg"
      viewBox="0 0 24 24"
      width={size}
      height={size}
      fill="currentColor"
      className={['m3-icon', filled ? 'm3-icon--filled' : '', className ?? '']
        .filter(Boolean)
        .join(' ')}
      role={label ? 'img' : undefined}
      aria-label={label}
      aria-hidden={label ? undefined : true}
      focusable="false"
    >
      <path d={path} />
    </svg>
  );
}
