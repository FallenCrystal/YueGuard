import React from 'react';
import { beforeEach, describe, expect, it } from 'vitest';
import { cleanup, render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import {
  M3ThemeControls,
  M3ThemeProvider,
  generateM3ColorTokens,
  initM3Theme,
  useM3Theme,
} from '../index.ts';

function createMockMatchMedia(initialDark: boolean): {
  matchMedia: typeof window.matchMedia;
  setDark: (nextDark: boolean) => void;
} {
  let dark = initialDark;
  const listeners = new Set<(ev: MediaQueryListEvent) => void>();

  const matchMedia: typeof window.matchMedia = (query: string) => {
    const mql = {
      get matches() {
        return query === '(prefers-color-scheme: dark)' ? dark : false;
      },
      media: query,
      onchange: null,
      addEventListener: (_type: string, listener: EventListenerOrEventListenerObject) => {
        if (typeof listener === 'function') {
          listeners.add(listener as (ev: MediaQueryListEvent) => void);
        }
      },
      removeEventListener: (_type: string, listener: EventListenerOrEventListenerObject) => {
        if (typeof listener === 'function') {
          listeners.delete(listener as (ev: MediaQueryListEvent) => void);
        }
      },
      addListener: (listener: (ev: MediaQueryListEvent) => void) => {
        listeners.add(listener);
      },
      removeListener: (listener: (ev: MediaQueryListEvent) => void) => {
        listeners.delete(listener);
      },
      dispatchEvent: () => true,
    };
    return mql as unknown as MediaQueryList;
  };

  return {
    matchMedia,
    setDark(nextDark: boolean) {
      dark = nextDark;
      const ev = { matches: dark, media: '(prefers-color-scheme: dark)' } as MediaQueryListEvent;
      for (const fn of listeners) {
        fn(ev);
      }
    },
  };
}

function ThemeProbe(): React.JSX.Element {
  const { mode, resolvedMode, seed, toggleMode, setSeed } = useM3Theme();
  return (
    <div>
      <span data-testid="mode">{mode}</span>
      <span data-testid="resolved">{resolvedMode}</span>
      <span data-testid="seed">{seed}</span>
      <button type="button" onClick={toggleMode}>
        Flip Mode
      </button>
      <button type="button" onClick={() => setSeed('#006874')}>
        Set Teal
      </button>
      <M3ThemeControls />
    </div>
  );
}

describe('M3ThemeProvider & initM3Theme', () => {
  beforeEach(() => {
    cleanup();
    window.localStorage.clear();
    document.documentElement.removeAttribute('style');
    document.documentElement.removeAttribute('data-m3-theme');
    document.documentElement.removeAttribute('data-m3-seed');
  });

  it('synchronously populates :root HCT tokens and attributes on mount and initM3Theme()', () => {
    const initialized = initM3Theme();
    expect(initialized.resolvedMode).toBe('light');
    expect(initialized.seed).toBe('#4355B9');
    expect(document.documentElement.style.getPropertyValue('--md-sys-color-primary')).toMatch(
      /^#[0-9a-f]{6}$/i,
    );
    expect(
      document.documentElement.style.getPropertyValue('--md-sys-color-surface-container-highest'),
    ).toMatch(/^#[0-9a-f]{6}$/i);
    expect(document.documentElement.getAttribute('data-m3-theme')).toBe('light');
    expect(document.documentElement.getAttribute('data-m3-seed')).toBe('#4355B9');
  });

  it('persists light/dark toggle and dynamic seed changes in localStorage across remounts', async () => {
    const user = userEvent.setup();
    const { unmount } = render(
      <M3ThemeProvider>
        <ThemeProbe />
      </M3ThemeProvider>,
    );

    const lightSurface = document.documentElement.style.getPropertyValue('--md-sys-color-surface');
    const indigoPrimary = document.documentElement.style.getPropertyValue('--md-sys-color-primary');

    await user.click(screen.getByRole('button', { name: 'Flip Mode' }));
    expect(screen.getByTestId('resolved')).toHaveTextContent('dark');
    expect(window.localStorage.getItem('yueguard.m3.theme.mode')).toBe('dark');
    expect(document.documentElement.getAttribute('data-m3-theme')).toBe('dark');
    const darkSurface = document.documentElement.style.getPropertyValue('--md-sys-color-surface');
    expect(darkSurface).not.toBe(lightSurface);

    await user.click(screen.getByRole('button', { name: 'Set Teal' }));
    expect(screen.getByTestId('seed')).toHaveTextContent('#006874');
    expect(window.localStorage.getItem('yueguard.m3.theme.seed')).toBe('#006874');
    const tealPrimary = document.documentElement.style.getPropertyValue('--md-sys-color-primary');
    expect(tealPrimary).not.toBe(indigoPrimary);

    unmount();

    // Remount fresh provider — must restore persisted dark mode + #006874 seed
    render(
      <M3ThemeProvider>
        <ThemeProbe />
      </M3ThemeProvider>,
    );
    expect(screen.getByTestId('mode')).toHaveTextContent('dark');
    expect(screen.getByTestId('resolved')).toHaveTextContent('dark');
    expect(screen.getByTestId('seed')).toHaveTextContent('#006874');
  });

  it('recovers cleanly from corrupted localStorage entries and missing window.matchMedia', () => {
    window.localStorage.setItem('yueguard.m3.theme.mode', 'invalid-mode');
    window.localStorage.setItem('yueguard.m3.theme.seed', '#NOTHEX');

    const origMatchMedia = window.matchMedia;
    // @ts-expect-error simulating jsdom without matchMedia
    window.matchMedia = undefined;
    try {
      render(
        <M3ThemeProvider defaultMode="system">
          <ThemeProbe />
        </M3ThemeProvider>,
      );
      expect(screen.getByTestId('mode')).toHaveTextContent('system');
      expect(screen.getByTestId('resolved')).toHaveTextContent('light');
      expect(screen.getByTestId('seed')).toHaveTextContent('#4355B9');
    } finally {
      window.matchMedia = origMatchMedia;
    }
  });

  it('syncs systemScheme when switching Light -> OS(dark) -> System so setSeed keeps dark and toggleMode flips on first click', async () => {
    const user = userEvent.setup();
    const origMatchMedia = window.matchMedia;
    const mock = createMockMatchMedia(false);
    window.matchMedia = mock.matchMedia;

    try {
      render(
        <M3ThemeProvider defaultMode="light">
          <ThemeProbe />
        </M3ThemeProvider>,
      );

      expect(screen.getByTestId('mode')).toHaveTextContent('light');
      expect(screen.getByTestId('resolved')).toHaveTextContent('light');
      expect(document.documentElement.getAttribute('data-m3-theme')).toBe('light');

      // OS switches to dark while provider is in explicit light mode (listener inactive)
      mock.setDark(true);
      expect(screen.getByTestId('resolved')).toHaveTextContent('light');
      expect(document.documentElement.getAttribute('data-m3-theme')).toBe('light');

      // Switch to System mode: BOTH React resolvedMode and DOM :root must agree on 'dark'
      await user.click(screen.getByRole('button', { name: 'System' }));
      expect(screen.getByTestId('mode')).toHaveTextContent('system');
      expect(screen.getByTestId('resolved')).toHaveTextContent('dark');
      expect(document.documentElement.getAttribute('data-m3-theme')).toBe('dark');
      expect(document.documentElement.style.getPropertyValue('--md-sys-color-surface')).toBe(
        generateM3ColorTokens('#4355B9', 'dark')['--md-sys-color-surface'],
      );

      // Selecting a new dynamic seed MUST preserve dark mode (no reversion to light!)
      await user.click(screen.getByRole('button', { name: 'Forest Shield (#3B6939)' }));
      expect(screen.getByTestId('mode')).toHaveTextContent('system');
      expect(screen.getByTestId('resolved')).toHaveTextContent('dark');
      expect(screen.getByTestId('seed')).toHaveTextContent('#3B6939');
      expect(document.documentElement.getAttribute('data-m3-theme')).toBe('dark');
      expect(document.documentElement.style.getPropertyValue('--md-sys-color-primary')).toBe(
        generateM3ColorTokens('#3B6939', 'dark')['--md-sys-color-primary'],
      );

      // Clicking toggleMode() MUST flip immediately to 'light' on the very first click
      await user.click(screen.getByRole('button', { name: 'Flip Mode' }));
      expect(screen.getByTestId('mode')).toHaveTextContent('light');
      expect(screen.getByTestId('resolved')).toHaveTextContent('light');
      expect(document.documentElement.getAttribute('data-m3-theme')).toBe('light');
    } finally {
      window.matchMedia = origMatchMedia;
    }
  });

  it('syncs systemScheme when switching Dark -> OS(light) -> System so setSeed keeps light', async () => {
    const user = userEvent.setup();
    const origMatchMedia = window.matchMedia;
    const mock = createMockMatchMedia(true);
    window.matchMedia = mock.matchMedia;

    try {
      render(
        <M3ThemeProvider defaultMode="dark">
          <ThemeProbe />
        </M3ThemeProvider>,
      );

      expect(screen.getByTestId('mode')).toHaveTextContent('dark');
      expect(screen.getByTestId('resolved')).toHaveTextContent('dark');
      expect(document.documentElement.getAttribute('data-m3-theme')).toBe('dark');

      // OS switches to light while provider is in explicit dark mode
      mock.setDark(false);
      expect(screen.getByTestId('resolved')).toHaveTextContent('dark');

      // Switch to System mode: BOTH React resolvedMode and DOM :root must agree on 'light'
      await user.click(screen.getByRole('button', { name: 'System' }));
      expect(screen.getByTestId('mode')).toHaveTextContent('system');
      expect(screen.getByTestId('resolved')).toHaveTextContent('light');
      expect(document.documentElement.getAttribute('data-m3-theme')).toBe('light');

      // Selecting Deep Teal (#006874) MUST preserve light mode (no reversion to dark!)
      await user.click(screen.getByRole('button', { name: 'Set Teal' }));
      expect(screen.getByTestId('mode')).toHaveTextContent('system');
      expect(screen.getByTestId('resolved')).toHaveTextContent('light');
      expect(screen.getByTestId('seed')).toHaveTextContent('#006874');
      expect(document.documentElement.getAttribute('data-m3-theme')).toBe('light');
      expect(document.documentElement.style.getPropertyValue('--md-sys-color-primary')).toBe(
        generateM3ColorTokens('#006874', 'light')['--md-sys-color-primary'],
      );
    } finally {
      window.matchMedia = origMatchMedia;
    }
  });
});
