import React, {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useLayoutEffect,
  useMemo,
  useState,
} from 'react';
import {
  generateM3ColorTokens,
  type M3ResolvedTheme,
} from '../tokens/colorEngine.ts';
import {
  M3_DEFAULT_SEED,
  M3_SEED_PRESETS,
  normalizeSeedColor,
  type M3SeedColor,
  type M3SeedPreset,
} from '../tokens/constants.ts';

export type M3ThemeMode = 'light' | 'dark' | 'system';

export interface M3ThemeContextValue {
  mode: M3ThemeMode;
  resolvedMode: M3ResolvedTheme;
  seed: M3SeedColor;
  tokens: Readonly<Record<string, string>>;
  setMode: (mode: M3ThemeMode) => void;
  toggleMode: () => void;
  setSeed: (seed: M3SeedColor) => void;
  presets: readonly M3SeedPreset[];
}

export interface M3ThemeInitOptions {
  defaultMode?: M3ThemeMode;
  defaultSeed?: M3SeedColor;
  storageKeyPrefix?: string;
  targetElement?: HTMLElement | null;
}

export interface M3ThemeProviderProps extends M3ThemeInitOptions {
  children: React.ReactNode;
}

const DEFAULT_STORAGE_PREFIX = 'yueguard.m3.theme';

export function getSystemColorScheme(): M3ResolvedTheme {
  if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') {
    return 'light';
  }
  try {
    return window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
  } catch {
    return 'light';
  }
}

function readStoredMode(prefix: string, fallback: M3ThemeMode): M3ThemeMode {
  try {
    if (typeof window === 'undefined' || !window.localStorage) return fallback;
    const raw = window.localStorage.getItem(`${prefix}.mode`);
    if (raw === 'light' || raw === 'dark' || raw === 'system') {
      return raw;
    }
    return fallback;
  } catch {
    return fallback;
  }
}

function readStoredSeed(prefix: string, fallback: M3SeedColor): M3SeedColor {
  try {
    if (typeof window === 'undefined' || !window.localStorage) return fallback;
    const raw = window.localStorage.getItem(`${prefix}.seed`);
    return normalizeSeedColor(raw) ?? fallback;
  } catch {
    return fallback;
  }
}

function persistValue(key: string, value: string): void {
  try {
    if (typeof window !== 'undefined' && window.localStorage) {
      window.localStorage.setItem(key, value);
    }
  } catch {
    // Ignore restricted storage errors
  }
}

export function applyM3ThemeToRoot(
  tokens: Readonly<Record<string, string>>,
  resolvedMode: M3ResolvedTheme,
  seed: M3SeedColor,
  targetElement?: HTMLElement | null,
): void {
  const el =
    targetElement ?? (typeof document !== 'undefined' ? document.documentElement : null);
  if (!el) return;

  for (const [prop, val] of Object.entries(tokens)) {
    el.style.setProperty(prop, val);
  }
  el.setAttribute('data-m3-theme', resolvedMode);
  el.setAttribute('data-m3-seed', seed);
  el.style.colorScheme = resolvedMode;
}

/**
 * Synchronously initializes all 53 HCT-generated --md-sys-color-* variables on :root
 * before React renders, preventing FOUC without static hardcoded color maps in CSS.
 */
export function initM3Theme(options: M3ThemeInitOptions = {}): {
  mode: M3ThemeMode;
  resolvedMode: M3ResolvedTheme;
  seed: M3SeedColor;
  tokens: Readonly<Record<string, string>>;
} {
  const prefix = options.storageKeyPrefix ?? DEFAULT_STORAGE_PREFIX;
  const defaultMode = options.defaultMode ?? 'light';
  const defaultSeed = options.defaultSeed ?? M3_DEFAULT_SEED;

  const mode = readStoredMode(prefix, defaultMode);
  const seed = readStoredSeed(prefix, defaultSeed);
  const resolvedMode: M3ResolvedTheme =
    mode === 'system' ? getSystemColorScheme() : mode;
  const tokens = generateM3ColorTokens(seed, resolvedMode);

  applyM3ThemeToRoot(tokens, resolvedMode, seed, options.targetElement);
  return { mode, resolvedMode, seed, tokens };
}

const useIsomorphicLayoutEffect =
  typeof window !== 'undefined' ? useLayoutEffect : useEffect;

const M3ThemeContext = createContext<M3ThemeContextValue | null>(null);

export function M3ThemeProvider({
  children,
  defaultMode = 'light',
  defaultSeed = M3_DEFAULT_SEED,
  storageKeyPrefix = DEFAULT_STORAGE_PREFIX,
  targetElement,
}: M3ThemeProviderProps): React.JSX.Element {
  const [mode, setModeState] = useState<M3ThemeMode>(() =>
    readStoredMode(storageKeyPrefix, defaultMode),
  );
  const [seed, setSeedState] = useState<M3SeedColor>(() =>
    readStoredSeed(storageKeyPrefix, defaultSeed),
  );
  const [systemScheme, setSystemScheme] = useState<M3ResolvedTheme>(() =>
    getSystemColorScheme(),
  );

  const resolvedMode: M3ResolvedTheme = mode === 'system' ? systemScheme : mode;
  const tokens = useMemo(
    () => generateM3ColorTokens(seed, resolvedMode),
    [seed, resolvedMode],
  );

  // Synchronously populate :root before first paint so frame 0 has all HCT tokens
  useIsomorphicLayoutEffect(() => {
    applyM3ThemeToRoot(tokens, resolvedMode, seed, targetElement);
  }, [tokens, resolvedMode, seed, targetElement]);

  // Listen for OS prefers-color-scheme changes when in 'system' mode
  useEffect(() => {
    if (mode !== 'system') return;
    if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') return;

    let mq: MediaQueryList;
    try {
      mq = window.matchMedia('(prefers-color-scheme: dark)');
    } catch {
      return;
    }
    setSystemScheme(mq.matches ? 'dark' : 'light');

    const handleChange = (ev: MediaQueryListEvent): void => {
      const next: M3ResolvedTheme = ev.matches ? 'dark' : 'light';
      setSystemScheme(next);
      const nextTokens = generateM3ColorTokens(seed, next);
      applyM3ThemeToRoot(nextTokens, next, seed, targetElement);
    };

    if (typeof mq.addEventListener === 'function') {
      mq.addEventListener('change', handleChange);
      return () => mq.removeEventListener('change', handleChange);
    }
    if (typeof mq.addListener === 'function') {
      mq.addListener(handleChange);
      return () => mq.removeListener(handleChange);
    }
    return undefined;
  }, [mode, seed, targetElement]);

  const setMode = useCallback(
    (nextMode: M3ThemeMode) => {
      const nextResolved: M3ResolvedTheme =
        nextMode === 'system' ? getSystemColorScheme() : nextMode;
      if (nextMode === 'system') {
        setSystemScheme(nextResolved);
      }
      setModeState(nextMode);
      persistValue(`${storageKeyPrefix}.mode`, nextMode);
      const nextTokens = generateM3ColorTokens(seed, nextResolved);
      applyM3ThemeToRoot(nextTokens, nextResolved, seed, targetElement);
    },
    [seed, storageKeyPrefix, targetElement],
  );

  const toggleMode = useCallback(() => {
    const nextResolved: M3ResolvedTheme = resolvedMode === 'dark' ? 'light' : 'dark';
    setMode(nextResolved);
  }, [resolvedMode, setMode]);

  const setSeed = useCallback(
    (nextSeed: M3SeedColor) => {
      const valid = normalizeSeedColor(nextSeed) ?? M3_DEFAULT_SEED;
      setSeedState(valid);
      persistValue(`${storageKeyPrefix}.seed`, valid);
      const nextTokens = generateM3ColorTokens(valid, resolvedMode);
      applyM3ThemeToRoot(nextTokens, resolvedMode, valid, targetElement);
    },
    [resolvedMode, storageKeyPrefix, targetElement],
  );

  const value = useMemo<M3ThemeContextValue>(
    () => ({
      mode,
      resolvedMode,
      seed,
      tokens,
      setMode,
      toggleMode,
      setSeed,
      presets: M3_SEED_PRESETS,
    }),
    [mode, resolvedMode, seed, tokens, setMode, toggleMode, setSeed],
  );

  return <M3ThemeContext.Provider value={value}>{children}</M3ThemeContext.Provider>;
}

export function useM3Theme(): M3ThemeContextValue {
  const ctx = useContext(M3ThemeContext);
  if (!ctx) {
    throw new Error('useM3Theme must be used within an M3ThemeProvider');
  }
  return ctx;
}
