export type M3SeedColor = '#4355B9' | '#3B6939' | '#006874' | '#8B5000';

export interface M3SeedPreset {
  hex: M3SeedColor;
  id: 'indigo' | 'forest' | 'teal' | 'amber';
  name: string;
  labelZh: string;
}

export const M3_DEFAULT_SEED: M3SeedColor = '#4355B9';

export const M3_SEED_PRESETS: readonly M3SeedPreset[] = [
  { hex: '#4355B9', id: 'indigo', name: 'Moonlight Indigo', labelZh: '月守蓝' },
  { hex: '#3B6939', id: 'forest', name: 'Forest Shield', labelZh: '森护绿' },
  { hex: '#006874', id: 'teal', name: 'Deep Teal', labelZh: '澄海青' },
  { hex: '#8B5000', id: 'amber', name: 'Warm Amber', labelZh: '暖琥珀' },
] as const;

export function isValidM3SeedColor(value: string | null | undefined): value is M3SeedColor {
  if (!value) return false;
  const upper = value.toUpperCase();
  return M3_SEED_PRESETS.some((p) => p.hex.toUpperCase() === upper);
}

export function normalizeSeedColor(value: string | null | undefined): M3SeedColor | null {
  if (!value) return null;
  const upper = value.toUpperCase();
  const match = M3_SEED_PRESETS.find((p) => p.hex.toUpperCase() === upper);
  return match ? match.hex : null;
}

export type M3PresenceState =
  | 'ACTIVE'
  | 'STANDBY'
  | 'DISCONNECT_GRACE'
  | 'INTERRUPTED_KILLED'
  | 'OFFLINE_TIMEOUT'
  | 'PERMISSION_REVOKED'
  | 'PAUSED'
  | 'UNPAIRED';

export const M3_PRESENCE_STATES: readonly M3PresenceState[] = [
  'ACTIVE',
  'STANDBY',
  'DISCONNECT_GRACE',
  'INTERRUPTED_KILLED',
  'OFFLINE_TIMEOUT',
  'PERMISSION_REVOKED',
  'PAUSED',
  'UNPAIRED',
] as const;

export const REQUIRED_M3_COLOR_TOKENS = [
  '--md-sys-color-primary',
  '--md-sys-color-on-primary',
  '--md-sys-color-primary-container',
  '--md-sys-color-on-primary-container',
  '--md-sys-color-secondary',
  '--md-sys-color-on-secondary',
  '--md-sys-color-secondary-container',
  '--md-sys-color-on-secondary-container',
  '--md-sys-color-tertiary',
  '--md-sys-color-on-tertiary',
  '--md-sys-color-tertiary-container',
  '--md-sys-color-on-tertiary-container',
  '--md-sys-color-error',
  '--md-sys-color-on-error',
  '--md-sys-color-error-container',
  '--md-sys-color-on-error-container',
  '--md-sys-color-surface',
  '--md-sys-color-surface-dim',
  '--md-sys-color-surface-bright',
  '--md-sys-color-surface-container-lowest',
  '--md-sys-color-surface-container-low',
  '--md-sys-color-surface-container',
  '--md-sys-color-surface-container-high',
  '--md-sys-color-surface-container-highest',
  '--md-sys-color-on-surface',
  '--md-sys-color-on-surface-variant',
  '--md-sys-color-outline',
  '--md-sys-color-outline-variant',
  '--md-sys-color-inverse-surface',
  '--md-sys-color-inverse-on-surface',
  '--md-sys-color-inverse-primary',
  '--md-sys-color-scrim',
  '--md-sys-color-shadow',
] as const;

export const HARMONIZED_STATUS_TOKENS = [
  '--md-sys-color-status-active',
  '--md-sys-color-on-status-active',
  '--md-sys-color-status-active-container',
  '--md-sys-color-on-status-active-container',
  '--md-sys-color-status-standby',
  '--md-sys-color-on-status-standby',
  '--md-sys-color-status-standby-container',
  '--md-sys-color-on-status-standby-container',
  '--md-sys-color-status-warning',
  '--md-sys-color-on-status-warning',
  '--md-sys-color-status-warning-container',
  '--md-sys-color-on-status-warning-container',
  '--md-sys-color-status-interrupted',
  '--md-sys-color-on-status-interrupted',
  '--md-sys-color-status-interrupted-container',
  '--md-sys-color-on-status-interrupted-container',
] as const;
