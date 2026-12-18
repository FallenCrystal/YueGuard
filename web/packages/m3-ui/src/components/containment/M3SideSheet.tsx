import React, { useId } from 'react';
import { M3IconButton } from '../actions/M3IconButton.tsx';
import { useOverlayEscape } from '../../utils/overlayStack.ts';

export interface M3SideSheetProps {
  open: boolean;
  onClose: () => void;
  title: string;
  subtitle?: string;
  variant?: 'modal' | 'standard';
  width?: number;
  closeOnBackdrop?: boolean;
  closeOnEscape?: boolean;
  children: React.ReactNode;
  footer?: React.ReactNode;
  className?: string;
}

export function M3SideSheet({
  open,
  onClose,
  title,
  subtitle,
  variant = 'modal',
  width,
  closeOnBackdrop = true,
  closeOnEscape = true,
  children,
  footer,
  className,
}: M3SideSheetProps): React.JSX.Element | null {
  const titleId = useId();

  useOverlayEscape(open, closeOnEscape, onClose);

  if (!open) return null;

  const style: React.CSSProperties | undefined = width
    ? { maxWidth: `min(${width}px, 100vw)` }
    : undefined;

  const panel = (
    <aside
      role="dialog"
      aria-modal={variant === 'modal' ? true : undefined}
      aria-labelledby={titleId}
      style={style}
      className={['m3-side-sheet', `m3-side-sheet--${variant}`, className ?? '']
        .filter(Boolean)
        .join(' ')}
    >
      <div className="m3-side-sheet__header">
        <div className="m3-side-sheet__headings">
          <h2 id={titleId} className="m3-side-sheet__title">
            {title}
          </h2>
          {subtitle && <div className="m3-side-sheet__subtitle">{subtitle}</div>}
        </div>
        <M3IconButton icon="close" ariaLabel="Close side sheet" onClick={onClose} />
      </div>
      <div className="m3-side-sheet__body">{children}</div>
      {footer && <div className="m3-side-sheet__footer">{footer}</div>}
    </aside>
  );

  if (variant === 'modal') {
    return (
      <div className="m3-side-sheet-root">
        <div
          className="m3-scrim"
          aria-hidden="true"
          onClick={() => {
            if (closeOnBackdrop) onClose();
          }}
        />
        {panel}
      </div>
    );
  }

  return panel;
}
