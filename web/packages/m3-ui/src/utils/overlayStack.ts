import { useEffect, useRef } from 'react';

export interface OverlayStackEntry {
  readonly id: symbol;
  readonly closeOnEscape: boolean;
  onClose: () => void;
}

const overlayStack: OverlayStackEntry[] = [];
let keydownBound = false;

function handleGlobalKeyDown(ev: KeyboardEvent): void {
  if (ev.key !== 'Escape' || overlayStack.length === 0) return;
  const top = overlayStack[overlayStack.length - 1];
  if (!top) return;

  // Always intercept Escape at the top-most overlay so underlying sheets/drawers
  // NEVER dismiss behind a stacked dialog — even when the top overlay sets closeOnEscape={false}.
  ev.stopPropagation();
  if (top.closeOnEscape) {
    top.onClose();
  }
}

function syncGlobalListener(): void {
  if (typeof window === 'undefined') return;
  if (overlayStack.length > 0 && !keydownBound) {
    window.addEventListener('keydown', handleGlobalKeyDown);
    keydownBound = true;
  } else if (overlayStack.length === 0 && keydownBound) {
    window.removeEventListener('keydown', handleGlobalKeyDown);
    keydownBound = false;
  }
}

export function registerOverlay(entry: OverlayStackEntry): () => void {
  const existingIdx = overlayStack.findIndex((item) => item.id === entry.id);
  if (existingIdx !== -1) {
    overlayStack.splice(existingIdx, 1);
  }
  overlayStack.push(entry);
  syncGlobalListener();

  return () => {
    const idx = overlayStack.findIndex((item) => item.id === entry.id);
    if (idx !== -1) {
      overlayStack.splice(idx, 1);
    }
    syncGlobalListener();
  };
}

/**
 * Registers an open modal overlay on the LIFO Escape-key stack.
 * Uses a ref for `closeOnEscape` and `onClose` so parent re-renders never
 * reorder stacked overlays while always invoking the latest callback.
 */
export function useOverlayEscape(
  active: boolean,
  closeOnEscape: boolean,
  onClose?: () => void,
): void {
  const stateRef = useRef({ closeOnEscape, onClose });
  stateRef.current = { closeOnEscape, onClose };

  useEffect(() => {
    if (!active) return;
    const entry: OverlayStackEntry = {
      id: Symbol('m3-overlay'),
      get closeOnEscape() {
        return stateRef.current.closeOnEscape;
      },
      onClose: () => {
        stateRef.current.onClose?.();
      },
    };
    return registerOverlay(entry);
  }, [active]);
}
