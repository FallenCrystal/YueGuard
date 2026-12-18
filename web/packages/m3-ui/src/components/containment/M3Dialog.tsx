import React, { useId } from 'react';
import { M3Icon, type M3IconName } from '../../icons/M3Icon.tsx';
import { useOverlayEscape } from '../../utils/overlayStack.ts';

export interface M3DialogProps {
  open: boolean;
  onClose: () => void;
  title: string;
  icon?: M3IconName;
  description?: string;
  children?: React.ReactNode;
  actions?: React.ReactNode;
  size?: 'sm' | 'md' | 'lg' | 'fullscreen';
  closeOnBackdrop?: boolean;
  closeOnEscape?: boolean;
  className?: string;
}

export function M3Dialog({
  open,
  onClose,
  title,
  icon,
  description,
  children,
  actions,
  size = 'md',
  closeOnBackdrop = true,
  closeOnEscape = true,
  className,
}: M3DialogProps): React.JSX.Element | null {
  const titleId = useId();
  const descId = useId();

  useOverlayEscape(open, closeOnEscape, onClose);

  if (!open) return null;

  return (
    <div className="m3-dialog-root">
      <div
        className="m3-scrim"
        aria-hidden="true"
        onClick={() => {
          if (closeOnBackdrop) onClose();
        }}
      />
      <div
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        aria-describedby={description ? descId : undefined}
        className={['m3-dialog', `m3-dialog--${size}`, className ?? '']
          .filter(Boolean)
          .join(' ')}
      >
        {icon && (
          <div className="m3-dialog__icon">
            <M3Icon name={icon} size={24} />
          </div>
        )}
        <h2 id={titleId} className="m3-dialog__title">
          {title}
        </h2>
        {description && (
          <p id={descId} className="m3-dialog__description">
            {description}
          </p>
        )}
        {children && <div className="m3-dialog__body">{children}</div>}
        {actions && <div className="m3-dialog__actions">{actions}</div>}
      </div>
    </div>
  );
}
