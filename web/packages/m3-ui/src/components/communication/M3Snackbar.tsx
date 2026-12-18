import React, { createContext, useCallback, useContext, useEffect, useMemo, useState } from 'react';
import { M3IconButton } from '../actions/M3IconButton.tsx';

export type M3SnackbarTone = 'default' | 'error' | 'warning';

export interface M3SnackbarProps {
  open: boolean;
  message: string;
  actionLabel?: string;
  onAction?: () => void;
  onClose: () => void;
  tone?: M3SnackbarTone;
  durationMs?: number;
  className?: string;
}

export function M3Snackbar({
  open,
  message,
  actionLabel,
  onAction,
  onClose,
  tone = 'default',
  durationMs = 5000,
  className,
}: M3SnackbarProps): React.JSX.Element | null {
  useEffect(() => {
    if (!open || durationMs <= 0) return;
    const timer = setTimeout(() => {
      onClose();
    }, durationMs);
    return () => clearTimeout(timer);
  }, [open, durationMs, onClose, message]);

  if (!open) return null;

  return (
    <div
      role={tone === 'error' ? 'alert' : 'status'}
      aria-live={tone === 'error' ? 'assertive' : 'polite'}
      className={['m3-snackbar', `m3-snackbar--${tone}`, className ?? '']
        .filter(Boolean)
        .join(' ')}
    >
      <span className="m3-snackbar__message">{message}</span>
      <div className="m3-snackbar__actions">
        {actionLabel && onAction && (
          <button
            type="button"
            className="m3-snackbar__action-btn"
            onClick={() => {
              onAction();
              onClose();
            }}
          >
            {actionLabel}
          </button>
        )}
        <M3IconButton
          icon="close"
          size="sm"
          ariaLabel="Dismiss notification"
          className="m3-snackbar__close-btn"
          onClick={onClose}
        />
      </div>
    </div>
  );
}

export interface M3SnackbarOptions {
  message: string;
  actionLabel?: string;
  onAction?: () => void;
  tone?: M3SnackbarTone;
  durationMs?: number;
}

export interface M3SnackbarContextValue {
  showSnackbar: (options: M3SnackbarOptions | string) => void;
  dismissSnackbar: () => void;
}

const M3SnackbarContext = createContext<M3SnackbarContextValue | null>(null);

export function M3SnackbarProvider({
  children,
}: {
  children: React.ReactNode;
}): React.JSX.Element {
  const [state, setState] = useState<(M3SnackbarOptions & { id: number; open: boolean }) | null>(
    null,
  );

  const showSnackbar = useCallback((options: M3SnackbarOptions | string) => {
    const normalized: M3SnackbarOptions =
      typeof options === 'string' ? { message: options } : options;
    setState({
      ...normalized,
      id: Date.now() + Math.random(),
      open: true,
    });
  }, []);

  const dismissSnackbar = useCallback(() => {
    setState((prev) => (prev ? { ...prev, open: false } : null));
  }, []);

  const value = useMemo(
    () => ({ showSnackbar, dismissSnackbar }),
    [showSnackbar, dismissSnackbar],
  );

  return (
    <M3SnackbarContext.Provider value={value}>
      {children}
      <div className="m3-snackbar-host">
        {state && (
          <M3Snackbar
            key={state.id}
            open={state.open}
            message={state.message}
            actionLabel={state.actionLabel}
            onAction={state.onAction}
            tone={state.tone}
            durationMs={state.durationMs}
            onClose={dismissSnackbar}
          />
        )}
      </div>
    </M3SnackbarContext.Provider>
  );
}

export function useM3Snackbar(): M3SnackbarContextValue {
  const ctx = useContext(M3SnackbarContext);
  if (!ctx) {
    throw new Error('useM3Snackbar must be used within an M3SnackbarProvider');
  }
  return ctx;
}
