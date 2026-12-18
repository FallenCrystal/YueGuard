import React from 'react';
import { useM3Theme, type M3ThemeMode } from './M3ThemeProvider.tsx';
import { M3Icon } from '../icons/M3Icon.tsx';
import { M3IconButton } from '../components/actions/M3IconButton.tsx';
import { M3SegmentedButton } from '../components/actions/M3SegmentedButton.tsx';

export interface M3ThemeControlsProps {
  compact?: boolean;
  showSeeds?: boolean;
  showSystemOption?: boolean;
  className?: string;
}

export function M3ThemeControls({
  compact = false,
  showSeeds = true,
  showSystemOption = true,
  className,
}: M3ThemeControlsProps): React.JSX.Element {
  const { mode, resolvedMode, seed, presets, setMode, toggleMode, setSeed } = useM3Theme();

  if (compact) {
    return (
      <div className={['m3-theme-controls', 'm3-theme-controls--compact', className ?? ''].filter(Boolean).join(' ')}>
        <M3IconButton
          icon={resolvedMode === 'dark' ? 'light_mode' : 'dark_mode'}
          ariaLabel="Toggle color theme"
          title={resolvedMode === 'dark' ? 'Switch to light theme' : 'Switch to dark theme'}
          onClick={toggleMode}
        />
      </div>
    );
  }

  const modeOptions: Array<{ value: M3ThemeMode; label: string; icon: 'light_mode' | 'dark_mode' | 'contrast' }> = [
    { value: 'light', label: 'Light', icon: 'light_mode' },
    { value: 'dark', label: 'Dark', icon: 'dark_mode' },
    ...(showSystemOption
      ? [{ value: 'system' as const, label: 'System', icon: 'contrast' as const }]
      : []),
  ];

  return (
    <div className={['m3-theme-controls', className ?? ''].filter(Boolean).join(' ')}>
      <div className="m3-theme-controls__section">
        <span className="m3-theme-controls__label">Color Mode</span>
        <M3SegmentedButton<M3ThemeMode>
          ariaLabel="Theme color mode"
          options={modeOptions}
          value={mode}
          onChange={setMode}
        />
      </div>

      {showSeeds && (
        <div className="m3-theme-controls__section">
          <span className="m3-theme-controls__label">Dynamic Seed Color (HCT)</span>
          <div className="m3-seed-grid" role="group" aria-label="Dynamic seed color presets">
            {presets.map((preset) => {
              const active = seed.toUpperCase() === preset.hex.toUpperCase();
              return (
                <button
                  key={preset.hex}
                  type="button"
                  aria-pressed={active}
                  aria-label={`${preset.name} (${preset.hex})`}
                  className={[
                    'm3-seed-swatch',
                    'm3-state-layer',
                    active ? 'm3-seed-swatch--active' : '',
                  ]
                    .filter(Boolean)
                    .join(' ')}
                  onClick={() => setSeed(preset.hex)}
                >
                  <span
                    className="m3-seed-swatch__dot"
                    style={{ backgroundColor: preset.hex }}
                    aria-hidden="true"
                  >
                    {active && <M3Icon name="check" size={16} />}
                  </span>
                  <span className="m3-seed-swatch__meta">
                    <span className="m3-seed-swatch__name">{preset.name}</span>
                    <span className="m3-seed-swatch__hex">{preset.hex}</span>
                  </span>
                </button>
              );
            })}
          </div>
        </div>
      )}
    </div>
  );
}
