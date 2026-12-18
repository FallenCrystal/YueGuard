import {
  argbFromHex,
  Blend,
  Hct,
  hexFromArgb,
  MaterialDynamicColors,
  SchemeTonalSpot,
  TonalPalette,
} from '@material/material-color-utilities';

export type M3ResolvedTheme = 'light' | 'dark';

const tokenCache = new Map<string, Readonly<Record<string, string>>>();

function computeHarmonizedStatusRole(
  baseHex: string,
  sourceArgb: number,
  isDark: boolean,
): { color: string; onColor: string; container: string; onContainer: string } {
  const harmonized = Blend.harmonize(argbFromHex(baseHex), sourceArgb);
  const palette = TonalPalette.fromInt(harmonized);

  // Canonical M3 custom color tone mapping: Light 40/100/90/10; Dark 80/20/30/90
  if (isDark) {
    return {
      color: hexFromArgb(palette.tone(80)),
      onColor: hexFromArgb(palette.tone(20)),
      container: hexFromArgb(palette.tone(30)),
      onContainer: hexFromArgb(palette.tone(90)),
    };
  }
  return {
    color: hexFromArgb(palette.tone(40)),
    onColor: hexFromArgb(palette.tone(100)),
    container: hexFromArgb(palette.tone(90)),
    onContainer: hexFromArgb(palette.tone(10)),
  };
}

/**
 * Generates all 33 required Material Design 3 dynamic color roles + 4 supplementary roles
 * + 16 harmonized YueGuard status roles (53 total CSS custom properties) purely via HCT
 * tonal palettes using Google's @material/material-color-utilities@0.3.0.
 */
export function generateM3ColorTokens(
  seedHex: string,
  mode: M3ResolvedTheme,
  contrastLevel = 0.0,
): Readonly<Record<string, string>> {
  const cacheKey = `${seedHex.toUpperCase()}:${mode}:${contrastLevel}`;
  const cached = tokenCache.get(cacheKey);
  if (cached) {
    return cached;
  }

  const isDark = mode === 'dark';
  const sourceArgb = argbFromHex(seedHex);
  const hct = Hct.fromInt(sourceArgb);
  const scheme = new SchemeTonalSpot(hct, isDark, contrastLevel);

  const hex = (argb: number): string => hexFromArgb(argb);

  const active = computeHarmonizedStatusRole('#2E7D32', sourceArgb, isDark);
  const standby = computeHarmonizedStatusRole('#4A6572', sourceArgb, isDark);
  const warning = computeHarmonizedStatusRole('#B26A00', sourceArgb, isDark);

  const errorHex = hex(MaterialDynamicColors.error.getArgb(scheme));
  const onErrorHex = hex(MaterialDynamicColors.onError.getArgb(scheme));
  const errorContainerHex = hex(MaterialDynamicColors.errorContainer.getArgb(scheme));
  const onErrorContainerHex = hex(MaterialDynamicColors.onErrorContainer.getArgb(scheme));

  const tokens: Record<string, string> = {
    // 33 Required M3 System Roles
    '--md-sys-color-primary': hex(MaterialDynamicColors.primary.getArgb(scheme)),
    '--md-sys-color-on-primary': hex(MaterialDynamicColors.onPrimary.getArgb(scheme)),
    '--md-sys-color-primary-container': hex(MaterialDynamicColors.primaryContainer.getArgb(scheme)),
    '--md-sys-color-on-primary-container': hex(
      MaterialDynamicColors.onPrimaryContainer.getArgb(scheme),
    ),
    '--md-sys-color-secondary': hex(MaterialDynamicColors.secondary.getArgb(scheme)),
    '--md-sys-color-on-secondary': hex(MaterialDynamicColors.onSecondary.getArgb(scheme)),
    '--md-sys-color-secondary-container': hex(
      MaterialDynamicColors.secondaryContainer.getArgb(scheme),
    ),
    '--md-sys-color-on-secondary-container': hex(
      MaterialDynamicColors.onSecondaryContainer.getArgb(scheme),
    ),
    '--md-sys-color-tertiary': hex(MaterialDynamicColors.tertiary.getArgb(scheme)),
    '--md-sys-color-on-tertiary': hex(MaterialDynamicColors.onTertiary.getArgb(scheme)),
    '--md-sys-color-tertiary-container': hex(
      MaterialDynamicColors.tertiaryContainer.getArgb(scheme),
    ),
    '--md-sys-color-on-tertiary-container': hex(
      MaterialDynamicColors.onTertiaryContainer.getArgb(scheme),
    ),
    '--md-sys-color-error': errorHex,
    '--md-sys-color-on-error': onErrorHex,
    '--md-sys-color-error-container': errorContainerHex,
    '--md-sys-color-on-error-container': onErrorContainerHex,
    '--md-sys-color-surface': hex(MaterialDynamicColors.surface.getArgb(scheme)),
    '--md-sys-color-surface-dim': hex(MaterialDynamicColors.surfaceDim.getArgb(scheme)),
    '--md-sys-color-surface-bright': hex(MaterialDynamicColors.surfaceBright.getArgb(scheme)),
    '--md-sys-color-surface-container-lowest': hex(
      MaterialDynamicColors.surfaceContainerLowest.getArgb(scheme),
    ),
    '--md-sys-color-surface-container-low': hex(
      MaterialDynamicColors.surfaceContainerLow.getArgb(scheme),
    ),
    '--md-sys-color-surface-container': hex(MaterialDynamicColors.surfaceContainer.getArgb(scheme)),
    '--md-sys-color-surface-container-high': hex(
      MaterialDynamicColors.surfaceContainerHigh.getArgb(scheme),
    ),
    '--md-sys-color-surface-container-highest': hex(
      MaterialDynamicColors.surfaceContainerHighest.getArgb(scheme),
    ),
    '--md-sys-color-on-surface': hex(MaterialDynamicColors.onSurface.getArgb(scheme)),
    '--md-sys-color-on-surface-variant': hex(MaterialDynamicColors.onSurfaceVariant.getArgb(scheme)),
    '--md-sys-color-outline': hex(MaterialDynamicColors.outline.getArgb(scheme)),
    '--md-sys-color-outline-variant': hex(MaterialDynamicColors.outlineVariant.getArgb(scheme)),
    '--md-sys-color-inverse-surface': hex(MaterialDynamicColors.inverseSurface.getArgb(scheme)),
    '--md-sys-color-inverse-on-surface': hex(MaterialDynamicColors.inverseOnSurface.getArgb(scheme)),
    '--md-sys-color-inverse-primary': hex(MaterialDynamicColors.inversePrimary.getArgb(scheme)),
    '--md-sys-color-scrim': hex(MaterialDynamicColors.scrim.getArgb(scheme)),
    '--md-sys-color-shadow': hex(MaterialDynamicColors.shadow.getArgb(scheme)),

    // 4 Supplementary Standard M3 Roles
    '--md-sys-color-background': hex(MaterialDynamicColors.background.getArgb(scheme)),
    '--md-sys-color-on-background': hex(MaterialDynamicColors.onBackground.getArgb(scheme)),
    '--md-sys-color-surface-variant': hex(MaterialDynamicColors.surfaceVariant.getArgb(scheme)),
    '--md-sys-color-surface-tint': hex(MaterialDynamicColors.surfaceTint.getArgb(scheme)),

    // 16 Harmonized YueGuard Guard Status Roles
    '--md-sys-color-status-active': active.color,
    '--md-sys-color-on-status-active': active.onColor,
    '--md-sys-color-status-active-container': active.container,
    '--md-sys-color-on-status-active-container': active.onContainer,

    '--md-sys-color-status-standby': standby.color,
    '--md-sys-color-on-status-standby': standby.onColor,
    '--md-sys-color-status-standby-container': standby.container,
    '--md-sys-color-on-status-standby-container': standby.onContainer,

    '--md-sys-color-status-warning': warning.color,
    '--md-sys-color-on-status-warning': warning.onColor,
    '--md-sys-color-status-warning-container': warning.container,
    '--md-sys-color-on-status-warning-container': warning.onContainer,

    '--md-sys-color-status-interrupted': errorHex,
    '--md-sys-color-on-status-interrupted': onErrorHex,
    '--md-sys-color-status-interrupted-container': errorContainerHex,
    '--md-sys-color-on-status-interrupted-container': onErrorContainerHex,
  };

  const frozen = Object.freeze(tokens);
  tokenCache.set(cacheKey, frozen);
  return frozen;
}

/**
 * Computes WCAG 2.x relative luminance (0.0..1.0) from a #RRGGBB hex string.
 */
export function getRelativeLuminanceFromHex(hex: string): number {
  const clean = hex.replace('#', '');
  const r = parseInt(clean.slice(0, 2), 16) / 255;
  const g = parseInt(clean.slice(2, 4), 16) / 255;
  const b = parseInt(clean.slice(4, 6), 16) / 255;
  const toLinear = (c: number): number =>
    c <= 0.03928 ? c / 12.92 : Math.pow((c + 0.055) / 1.055, 2.4);
  return 0.2126 * toLinear(r) + 0.7152 * toLinear(g) + 0.0722 * toLinear(b);
}
