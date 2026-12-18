import React from 'react';
import ReactDOM from 'react-dom/client';
import { BrowserRouter } from 'react-router-dom';
import '@yueguard/m3/styles.css';
import './styles/app.css';
import { M3SnackbarProvider, M3ThemeProvider, initM3Theme } from '@yueguard/m3';
import { GUARDED_STATE_STORAGE_KEY } from './api/clients.ts';
import { UnifiedApp, resolveAppBasename } from './App.tsx';

// Synchronously initialize Material Design 3 HCT CSS tokens before first render (zero FOUC).
initM3Theme();

function isPersistedStandbySilent(): boolean {
  try {
    const raw = globalThis.localStorage?.getItem(GUARDED_STATE_STORAGE_KEY);
    if (!raw) return false;
    const parsed = JSON.parse(raw) as { networkGateState?: string; presenceState?: string };
    return parsed.networkGateState === 'STANDBY_SILENT' || parsed.presenceState === 'STANDBY';
  } catch {
    return false;
  }
}

// Eagerly warm bundled Roboto weights once on initial online boot so cold-cache
// navigation during STANDBY_SILENT never triggers a lazy .woff2 HTTP fetch.
if (
  typeof document !== 'undefined' &&
  document.fonts &&
  typeof document.fonts.load === 'function' &&
  (typeof navigator === 'undefined' || navigator.onLine !== false) &&
  !isPersistedStandbySilent()
) {
  void Promise.allSettled([
    document.fonts.load('400 16px Roboto'),
    document.fonts.load('500 16px Roboto'),
    document.fonts.load('700 16px Roboto'),
  ]);
}

const rootEl = document.getElementById('root');
if (!rootEl) {
  throw new Error('Root element #root not found');
}

ReactDOM.createRoot(rootEl).render(
  <React.StrictMode>
    <M3ThemeProvider>
      <M3SnackbarProvider>
        <BrowserRouter basename={resolveAppBasename()}>
          <UnifiedApp />
        </BrowserRouter>
      </M3SnackbarProvider>
    </M3ThemeProvider>
  </React.StrictMode>,
);
