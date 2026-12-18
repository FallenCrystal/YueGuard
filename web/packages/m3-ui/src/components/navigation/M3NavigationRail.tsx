import React from 'react';
import { M3Icon } from '../../icons/M3Icon.tsx';
import { M3Badge } from '../communication/M3Badge.tsx';
import type { M3NavItem } from './M3TopAppBar.tsx';

export interface M3NavigationRailProps {
  items: readonly M3NavItem[];
  activeKey: string;
  onSelect: (key: string) => void;
  fab?: React.ReactNode;
  header?: React.ReactNode;
  footer?: React.ReactNode;
  ariaLabel?: string;
  className?: string;
}

export function M3NavigationRail({
  items,
  activeKey,
  onSelect,
  fab,
  header,
  footer,
  ariaLabel = 'Navigation rail',
  className,
}: M3NavigationRailProps): React.JSX.Element {
  return (
    <nav
      aria-label={ariaLabel}
      className={['m3-nav-rail', className ?? ''].filter(Boolean).join(' ')}
    >
      {header && <div className="m3-nav-rail__header">{header}</div>}
      {fab && <div className="m3-nav-rail__fab">{fab}</div>}
      <div className="m3-nav-rail__items">
        {items.map((item) => {
          const active = item.key === activeKey;
          const showBadge =
            typeof item.badge === 'number' ? item.badge > 0 : Boolean(item.badge);
          return (
            <button
              key={item.key}
              type="button"
              disabled={item.disabled}
              aria-current={active ? 'page' : undefined}
              className={[
                'm3-nav-rail__item',
                active ? 'm3-nav-rail__item--active' : '',
              ]
                .filter(Boolean)
                .join(' ')}
              onClick={() => onSelect(item.key)}
            >
              <span className="m3-nav-rail__indicator m3-state-layer">
                <M3Icon name={item.icon} size={24} filled={active} />
                {showBadge && (
                  <span className="m3-nav-rail__badge">
                    {typeof item.badge === 'number' ? (
                      <M3Badge count={item.badge} />
                    ) : (
                      <M3Badge dot />
                    )}
                  </span>
                )}
              </span>
              <span className="m3-nav-rail__label">{item.label}</span>
            </button>
          );
        })}
      </div>
      {footer && <div className="m3-nav-rail__footer">{footer}</div>}
    </nav>
  );
}
