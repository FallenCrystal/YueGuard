import React from 'react';
import { M3StatusPill, M3_PRESENCE_META } from '../communication/M3StatusPill.tsx';
import { M3Chip } from '../inputs/M3Chip.tsx';
import type { M3PresenceState } from '../../tokens/constants.ts';

export interface M3TimelineEntry {
  id: string;
  timestamp: string;
  state: M3PresenceState;
  title: string;
  detail?: string;
  downtimeMs?: number | null;
  exitReason?: string | null;
  meta?: Record<string, string>;
}

export interface M3PresenceTimelineProps {
  entries: readonly M3TimelineEntry[];
  emptyText?: string;
  className?: string;
}

export function formatDowntimeMs(ms: number): string {
  if (ms < 1000) return `${ms}ms downtime`;
  if (ms < 60_000) return `${(ms / 1000).toFixed(1)}s downtime`;
  const mins = Math.floor(ms / 60_000);
  const secs = Math.round((ms % 60_000) / 1000);
  return secs > 0 ? `${mins}m ${secs}s downtime` : `${mins}m downtime`;
}

export function M3PresenceTimeline({
  entries,
  emptyText = 'No presence events recorded.',
  className,
}: M3PresenceTimelineProps): React.JSX.Element {
  if (entries.length === 0) {
    return (
      <div className={['m3-timeline', 'm3-timeline--empty', className ?? ''].filter(Boolean).join(' ')}>
        {emptyText}
      </div>
    );
  }

  return (
    <ol className={['m3-timeline', className ?? ''].filter(Boolean).join(' ')}>
      {entries.map((entry) => {
        const tone = M3_PRESENCE_META[entry.state]?.tone ?? 'neutral';
        return (
          <li key={entry.id} className="m3-timeline__item">
            <span
              className={`m3-timeline__marker m3-timeline__marker--${tone}`}
              aria-hidden="true"
            />
            <div className="m3-timeline__card">
              <div className="m3-timeline__top">
                <M3StatusPill state={entry.state} size="sm" />
                <time className="m3-timeline__time">{entry.timestamp}</time>
              </div>
              <div className="m3-timeline__title">{entry.title}</div>
              {entry.detail && <div className="m3-timeline__detail">{entry.detail}</div>}
              {(entry.downtimeMs != null || entry.exitReason || entry.meta) && (
                <div className="m3-timeline__chips">
                  {typeof entry.downtimeMs === 'number' && entry.downtimeMs >= 0 && (
                    <M3Chip
                      variant="assist"
                      leadingIcon="timer"
                      label={formatDowntimeMs(entry.downtimeMs)}
                    />
                  )}
                  {entry.exitReason && (
                    <M3Chip
                      variant="assist"
                      leadingIcon="gpp_bad"
                      label={`Exit: ${entry.exitReason}`}
                    />
                  )}
                  {entry.meta &&
                    Object.entries(entry.meta).map(([k, v]) => (
                      <M3Chip key={k} variant="assist" label={`${k}: ${v}`} />
                    ))}
                </div>
              )}
            </div>
          </li>
        );
      })}
    </ol>
  );
}
