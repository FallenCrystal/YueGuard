import React from 'react';
import { M3Icon } from '../../icons/M3Icon.tsx';
import { M3Badge } from '../communication/M3Badge.tsx';
import { useOverlayEscape } from '../../utils/overlayStack.ts';
import type { M3NavItem, M3NavSection } from './M3TopAppBar.tsx';

export interface M3NavigationDrawerProps {
  items?: readonly M3NavItem[];
  sections?: readonly M3NavSection[];
  activeKey: string;
  onSelect: (key: string) => void;
  variant?: 'standard' | 'modal';
  open?: boolean;
  onClose?: () => void;
  closeOnEscape?: boolean;
  header?: React.ReactNode;
  footer?: React.ReactNode;
  ariaLabel?: string;
  className?: string;
}

export function M3NavigationDrawer({
  items,
  sections,
  activeKey,
  onSelect,
  variant = 'standard',
  open = true,
  onClose,
  closeOnEscape = true,
  header,
  footer,
  ariaLabel = 'Navigation drawer',
  className,
}: M3NavigationDrawerProps): React.JSX.Element | null {
  useOverlayEscape(variant === 'modal' && open, closeOnEscape, onClose);

  if (variant === 'modal' && !open) {
    return null;
  }

  const normalizedSections: readonly M3NavSection[] =
    sections && sections.length > 0 ? sections : [{ items: items ?? [] }];

  const drawerContent = (
    <aside
      aria-label={ariaLabel}
      role={variant === 'modal' ? 'dialog' : undefined}
      aria-modal={variant === 'modal' ? true : undefined}
      className={[
        'm3-nav-drawer',
        `m3-nav-drawer--${variant}`,
        className ?? '',
      ]
        .filter(Boolean)
        .join(' ')}
    >
      {header && <div className="m3-nav-drawer__header">{header}</div>}
      <nav className="m3-nav-drawer__nav" aria-label={ariaLabel}>
        {normalizedSections.map((section, idx) => (
          <div key={section.title ?? idx} className="m3-nav-drawer__section">
            {section.title && (
              <div className="m3-nav-drawer__section-title">{section.title}</div>
            )}
            {section.items.map((item) => {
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
                    'm3-nav-drawer__item',
                    'm3-state-layer',
                    active ? 'm3-nav-drawer__item--active' : '',
                  ]
                    .filter(Boolean)
                    .join(' ')}
                  onClick={() => {
                    onSelect(item.key);
                    if (variant === 'modal') {
                      onClose?.();
                    }
                  }}
                >
                  <M3Icon name={item.icon} size={22} filled={active} />
                  <span className="m3-nav-drawer__label">{item.label}</span>
                  {showBadge && (
                    <span className="m3-nav-drawer__badge">
                      {typeof item.badge === 'number' ? (
                        <M3Badge count={item.badge} />
                      ) : (
                        <M3Badge dot />
                      )}
                    </span>
                  )}
                </button>
              );
            })}
          </div>
        ))}
      </nav>
      {footer && <div className="m3-nav-drawer__footer">{footer}</div>}
    </aside>
  );

  if (variant === 'modal') {
    return (
      <div className="m3-nav-drawer-modal-root">
        <div
          className="m3-scrim"
          aria-hidden="true"
          onClick={() => onClose?.()}
        />
        {drawerContent}
      </div>
    );
  }

  return drawerContent;
}
