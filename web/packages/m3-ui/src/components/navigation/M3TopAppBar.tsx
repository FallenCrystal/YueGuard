import React from 'react';
import type { M3IconName } from '../../icons/M3Icon.tsx';

export interface M3NavItem {
  key: string;
  label: string;
  icon: M3IconName;
  badge?: number | boolean;
  href?: string;
  disabled?: boolean;
}

export interface M3NavSection {
  title?: string;
  items: readonly M3NavItem[];
}

export interface M3TopAppBarProps {
  title: React.ReactNode;
  subtitle?: string;
  variant?: 'small' | 'center-aligned' | 'medium';
  navigationIcon?: React.ReactNode;
  actions?: React.ReactNode;
  elevated?: boolean;
  sticky?: boolean;
  className?: string;
}

export function M3TopAppBar({
  title,
  subtitle,
  variant = 'small',
  navigationIcon,
  actions,
  elevated = false,
  sticky = true,
  className,
}: M3TopAppBarProps): React.JSX.Element {
  return (
    <header
      className={[
        'm3-top-app-bar',
        `m3-top-app-bar--${variant}`,
        elevated ? 'm3-top-app-bar--elevated' : '',
        sticky ? 'm3-top-app-bar--sticky' : '',
        className ?? '',
      ]
        .filter(Boolean)
        .join(' ')}
    >
      <div className="m3-top-app-bar__leading">{navigationIcon}</div>
      <div className="m3-top-app-bar__title-group">
        <div className="m3-top-app-bar__title">{title}</div>
        {subtitle && <div className="m3-top-app-bar__subtitle">{subtitle}</div>}
      </div>
      <div className="m3-top-app-bar__actions">{actions}</div>
    </header>
  );
}
