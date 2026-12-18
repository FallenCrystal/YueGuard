import React from 'react';
import ReactDOM from 'react-dom/client';
import { BrowserRouter } from 'react-router-dom';
import {
  M3SnackbarProvider,
  M3ThemeProvider,
  initM3Theme,
} from '@yueguard/m3';
import '@yueguard/m3/styles.css';
import './styles/admin.css';
import { AdminApp } from './App.tsx';

// Synchronously populate all 53 HCT --md-sys-color-* variables on :root before first paint (zero FOUC)
initM3Theme();

const rootEl = document.getElementById('root');
if (!rootEl) {
  throw new Error('Root element #root not found');
}

ReactDOM.createRoot(rootEl).render(
  <React.StrictMode>
    <M3ThemeProvider>
      <M3SnackbarProvider>
        <BrowserRouter basename="/admin">
          <AdminApp />
        </BrowserRouter>
      </M3SnackbarProvider>
    </M3ThemeProvider>
  </React.StrictMode>,
);
