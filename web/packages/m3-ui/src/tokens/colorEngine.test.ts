import { describe, expect, it } from 'vitest';
import {
  HARMONIZED_STATUS_TOKENS,
  M3_SEED_PRESETS,
  REQUIRED_M3_COLOR_TOKENS,
  generateM3ColorTokens,
  getRelativeLuminanceFromHex,
} from '../index.ts';

function contrastRatio(hexA: string, hexB: string): number {
  const lumA = getRelativeLuminanceFromHex(hexA);
  const lumB = getRelativeLuminanceFromHex(hexB);
  const lighter = Math.max(lumA, lumB);
  const darker = Math.min(lumA, lumB);
  return (lighter + 0.05) / (darker + 0.05);
}

describe('HCT colorEngine (@material/material-color-utilities@0.3.0)', () => {
  it('generates all 33 required M3 tokens + 16 harmonized status tokens as valid hex for every seed in light & dark', () => {
    for (const preset of M3_SEED_PRESETS) {
      for (const mode of ['light', 'dark'] as const) {
        const tokens = generateM3ColorTokens(preset.hex, mode);

        for (const name of REQUIRED_M3_COLOR_TOKENS) {
          expect(tokens[name], `${preset.hex} ${mode} ${name}`).toMatch(/^#[0-9a-f]{6}$/i);
        }
        for (const name of HARMONIZED_STATUS_TOKENS) {
          expect(tokens[name], `${preset.hex} ${mode} ${name}`).toMatch(/^#[0-9a-f]{6}$/i);
        }
        expect(Object.keys(tokens).length).toBe(53);
      }
    }
  });

  it('orders surface-container-lowest through surface-container-highest monotonically in luminance', () => {
    const ladder = [
      '--md-sys-color-surface-container-lowest',
      '--md-sys-color-surface-container-low',
      '--md-sys-color-surface-container',
      '--md-sys-color-surface-container-high',
      '--md-sys-color-surface-container-highest',
    ] as const;

    const light = generateM3ColorTokens('#4355B9', 'light');
    const lightLums = ladder.map((k) => getRelativeLuminanceFromHex(light[k]!));
    for (let i = 1; i < lightLums.length; i++) {
      expect(lightLums[i]!).toBeLessThan(lightLums[i - 1]!);
    }

    const dark = generateM3ColorTokens('#4355B9', 'dark');
    const darkLums = ladder.map((k) => getRelativeLuminanceFromHex(dark[k]!));
    for (let i = 1; i < darkLums.length; i++) {
      expect(darkLums[i]!).toBeGreaterThan(darkLums[i - 1]!);
    }

    expect(getRelativeLuminanceFromHex(light['--md-sys-color-surface']!)).toBeGreaterThan(
      getRelativeLuminanceFromHex(dark['--md-sys-color-surface']!) + 0.5,
    );
  });

  it('produces distinct primary and harmonized status colors across all 4 seed presets', () => {
    const primaries = new Set(
      M3_SEED_PRESETS.map((p) => generateM3ColorTokens(p.hex, 'light')['--md-sys-color-primary']),
    );
    expect(primaries.size).toBe(4);

    const activeStatuses = new Set(
      M3_SEED_PRESETS.map(
        (p) => generateM3ColorTokens(p.hex, 'light')['--md-sys-color-status-active'],
      ),
    );
    expect(activeStatuses.size).toBeGreaterThanOrEqual(3);
  });

  it('meets WCAG AA (>= 4.5:1) contrast on core and harmonized role pairs', () => {
    const pairs: Array<[string, string]> = [
      ['--md-sys-color-primary', '--md-sys-color-on-primary'],
      ['--md-sys-color-surface', '--md-sys-color-on-surface'],
      ['--md-sys-color-error', '--md-sys-color-on-error'],
      ['--md-sys-color-status-active', '--md-sys-color-on-status-active'],
      ['--md-sys-color-status-standby', '--md-sys-color-on-status-standby'],
      ['--md-sys-color-status-warning', '--md-sys-color-on-status-warning'],
    ];

    for (const preset of M3_SEED_PRESETS) {
      for (const mode of ['light', 'dark'] as const) {
        const tokens = generateM3ColorTokens(preset.hex, mode);
        for (const [bg, fg] of pairs) {
          const ratio = contrastRatio(tokens[bg]!, tokens[fg]!);
          expect(ratio, `${preset.hex} ${mode} ${bg}/${fg}`).toBeGreaterThanOrEqual(4.5);
        }
      }
    }
  });
});
