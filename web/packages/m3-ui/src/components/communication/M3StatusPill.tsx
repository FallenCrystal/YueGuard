import React from 'react';
import { M3Icon, type M3IconName } from '../../icons/M3Icon.tsx';
import type { M3PresenceState } from '../../tokens/constants.ts';

export type M3StatusTone =
  | 'active'
  | 'standby'
  | 'warning'
  | 'interrupted'
  | 'paused'
  | 'neutral'
  | 'primary';

export interface M3PresenceMeta {
  label: string;
  icon: M3IconName;
  tone: M3StatusTone;
}

export const M3_PRESENCE_META: Readonly<Record<M3PresenceState, M3PresenceMeta>> = {
  ACTIVE: {
    label: 'Active',
    icon: 'shield',
    tone: 'active',
  },
  STANDBY: {
    label: 'Standby',
    icon: 'bedtime',
    tone: 'standby',
  },
  DISCONNECT_GRACE: {
    label: 'Disconnect Grace',
    icon: 'sync_problem',
    tone: 'warning',
  },
  INTERRUPTED_KILLED: {
    label: 'Interrupted (Killed)',
    icon: 'gpp_bad',
    tone: 'interrupted',
  },
  OFFLINE_TIMEOUT: {
    label: 'Offline Timeout',
    icon: 'cloud_off',
    tone: 'interrupted',
  },
  PERMISSION_REVOKED: {
    label: 'Permission Revoked',
    icon: 'warning',
    tone: 'warning',
  },
  PAUSED: {
    label: 'Paused',
    icon: 'pause_circle',
    tone: 'paused',
  },
  UNPAIRED: {
    label: 'Unpaired',
    icon: 'link_off',
    tone: 'neutral',
  },
};

export interface M3StatusPillProps {
  state?: M3PresenceState;
  tone?: M3StatusTone;
  label?: string;
  icon?: M3IconName;
  size?: 'sm' | 'md';
  pulse?: boolean;
  className?: string;
}

export function M3StatusPill({
  state,
  tone,
  label,
  icon,
  size = 'md',
  pulse = false,
  className,
}: M3StatusPillProps): React.JSX.Element {
  const meta = state ? M3_PRESENCE_META[state] : undefined;
  const resolvedTone: M3StatusTone = tone ?? meta?.tone ?? 'neutral';
  const resolvedIcon: M3IconName | undefined = icon ?? meta?.icon;
  const resolvedLabel = label ?? meta?.label ?? state ?? 'Unknown';

  return (
    <span
      data-presence-state={state}
      data-status-tone={resolvedTone}
      className={[
        'm3-status-pill',
        `m3-status-pill--${resolvedTone}`,
        `m3-status-pill--${size}`,
        pulse ? 'm3-status-pill--pulse' : '',
        className ?? '',
      ]
        .filter(Boolean)
        .join(' ')}
    >
      {pulse && <span className="m3-status-pill__dot" aria-hidden="true" />}
      {resolvedIcon && <M3Icon name={resolvedIcon} size={size === 'sm' ? 14 : 16} />}
      <span className="m3-status-pill__label">{resolvedLabel}</span>
    </span>
  );
}
