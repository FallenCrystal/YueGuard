import React, { useId } from 'react';
import { M3IconButton } from '../actions/M3IconButton.tsx';
import { useOverlayEscape } from '../../utils/overlayStack.ts';

export interface M3BottomSheetProps {
  open: boolean;
  onClose: () => void;
  title?: string;
  closeOnBackdrop?: boolean;
  closeOnEscape?: boolean;
  children: React.ReactNode;
  actions?: React.ReactNode;
  className?: string;
}

export function M3BottomSheet({
  open,
  onClose,
  title,
  closeOnBackdrop = true,
  closeOnEscape = true,
  children,
  actions,
  className,
}: M3BottomSheetProps): React.JSX.Element | null {
  const titleId = useId();

  useOverlayEscape(open, closeOnEscape, onClose);

  if (!open) return null;

  return (
    <div className="m3-bottom-sheet-root">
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
        aria-labelledby={title ? titleId : undefined}
        aria-label={title ? undefined : 'Bottom sheet'}
        className={['m3-bottom-sheet', className ?? ''].filter(Boolean).join(' ')}
      >
        <div className="m3-bottom-sheet__handle-wrap" aria-hidden="true">
          <span className="m3-bottom-sheet__handle" />
        </div>
        {title && (
          <div className="m3-bottom-sheet__header">
            <h2 id={titleId} className="m3-bottom-sheet__title">
              {title}
            </h2>
            <M3IconButton icon="close" ariaLabel="Close sheet" onClick={onClose} />
          </div>
        )}
        <div className="m3-bottom-sheet__body">{children}</div>
        {actions && <div className="m3-bottom-sheet__actions">{actions}</div>}
      </div>
    </div>
  );
}
