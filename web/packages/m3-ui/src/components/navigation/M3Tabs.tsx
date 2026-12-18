import React, { useRef } from 'react';
import { M3Icon, type M3IconName } from '../../icons/M3Icon.tsx';
import { M3Badge } from '../communication/M3Badge.tsx';

export interface M3TabItem {
  key: string;
  label: string;
  icon?: M3IconName;
  badge?: number;
  disabled?: boolean;
}

export interface M3TabsProps {
  tabs: readonly M3TabItem[];
  activeKey: string;
  onChange: (key: string) => void;
  variant?: 'primary' | 'secondary';
  ariaLabel?: string;
  className?: string;
}

export function M3Tabs({
  tabs,
  activeKey,
  onChange,
  variant = 'primary',
  ariaLabel = 'Tabs',
  className,
}: M3TabsProps): React.JSX.Element {
  const buttonRefs = useRef<Array<HTMLButtonElement | null>>([]);

  const handleKeyDown = (ev: React.KeyboardEvent<HTMLButtonElement>, idx: number): void => {
    const enabledIndices = tabs
      .map((t, i) => (t.disabled ? -1 : i))
      .filter((i) => i !== -1);
    if (enabledIndices.length === 0) return;

    const currentPos = enabledIndices.indexOf(idx);
    let nextIdx: number | undefined;

    if (ev.key === 'ArrowRight') {
      nextIdx = enabledIndices[(currentPos + 1) % enabledIndices.length];
    } else if (ev.key === 'ArrowLeft') {
      nextIdx = enabledIndices[(currentPos - 1 + enabledIndices.length) % enabledIndices.length];
    } else if (ev.key === 'Home') {
      nextIdx = enabledIndices[0];
    } else if (ev.key === 'End') {
      nextIdx = enabledIndices[enabledIndices.length - 1];
    }

    if (nextIdx !== undefined) {
      ev.preventDefault();
      const targetTab = tabs[nextIdx];
      if (targetTab) {
        onChange(targetTab.key);
        buttonRefs.current[nextIdx]?.focus();
      }
    }
  };

  return (
    <div
      role="tablist"
      aria-label={ariaLabel}
      className={['m3-tabs', `m3-tabs--${variant}`, className ?? '']
        .filter(Boolean)
        .join(' ')}
    >
      {tabs.map((tab, idx) => {
        const selected = tab.key === activeKey;
        return (
          <button
            key={tab.key}
            ref={(el) => {
              buttonRefs.current[idx] = el;
            }}
            type="button"
            role="tab"
            disabled={tab.disabled}
            aria-selected={selected}
            tabIndex={selected ? 0 : -1}
            className={[
              'm3-tab',
              'm3-state-layer',
              selected ? 'm3-tab--active' : '',
            ]
              .filter(Boolean)
              .join(' ')}
            onClick={() => onChange(tab.key)}
            onKeyDown={(ev) => handleKeyDown(ev, idx)}
          >
            <span className="m3-tab__content">
              {tab.icon && <M3Icon name={tab.icon} size={20} filled={selected} />}
              <span>{tab.label}</span>
              {typeof tab.badge === 'number' && tab.badge > 0 && (
                <M3Badge count={tab.badge} />
              )}
            </span>
            <span className="m3-tab__indicator" aria-hidden="true" />
          </button>
        );
      })}
    </div>
  );
}
