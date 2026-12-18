import { useEffect, useState } from 'react';

const COMPACT_QUERY = '(max-width: 599px)';

function readCompactMatch(): boolean {
  if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') {
    return false;
  }
  try {
    return window.matchMedia(COMPACT_QUERY).matches;
  } catch {
    return false;
  }
}

/**
 * Returns true when viewport width is < 600px (M3 Compact window size class).
 * Safe in jsdom environments where window.matchMedia may be absent.
 */
export function useIsCompactViewport(): boolean {
  const [compact, setCompact] = useState<boolean>(() => readCompactMatch());

  useEffect(() => {
    if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') {
      return;
    }
    const mql = window.matchMedia(COMPACT_QUERY);
    setCompact(mql.matches);
    const handler = (event: MediaQueryListEvent) => {
      setCompact(event.matches);
    };
    if (typeof mql.addEventListener === 'function') {
      mql.addEventListener('change', handler);
      return () => mql.removeEventListener('change', handler);
    }
    mql.addListener(handler);
    return () => mql.removeListener(handler);
  }, []);

  return compact;
}
