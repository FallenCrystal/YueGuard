import React from 'react';
import { M3Icon, type M3IconName } from '../../icons/M3Icon.tsx';
import { M3IconButton } from '../actions/M3IconButton.tsx';

export type M3BannerTone = 'info' | 'warning' | 'error' | 'success';

export interface M3BannerProps {
  tone?: M3BannerTone;
  icon?: M3IconName;
  title?: string;
  message: React.ReactNode;
  actions?: React.ReactNode;
  onDismiss?: () => void;
  className?: string;
}

const DEFAULT_BANNER_ICON: Record<M3BannerTone, M3IconName> = {
  info: 'info',
  warning: 'warning',
  error: 'error',
  success: 'check_circle',
};

export function M3Banner({
  tone = 'info',
  icon,
  title,
  message,
  actions,
  onDismiss,
  className,
}: M3BannerProps): React.JSX.Element {
  const role = tone === 'error' || tone === 'warning' ? 'alert' : 'status';
  return (
    <div
      role={role}
      className={['m3-banner', `m3-banner--${tone}`, className ?? '']
        .filter(Boolean)
        .join(' ')}
    >
      <div className="m3-banner__icon">
        <M3Icon name={icon ?? DEFAULT_BANNER_ICON[tone]} size={22} />
      </div>
      <div className="m3-banner__content">
        {title && <div className="m3-banner__title">{title}</div>}
        <div className="m3-banner__message">{message}</div>
        {actions && <div className="m3-banner__actions">{actions}</div>}
      </div>
      {onDismiss && (
        <M3IconButton
          icon="close"
          size="sm"
          ariaLabel="Dismiss banner"
          onClick={onDismiss}
        />
      )}
    </div>
  );
}
