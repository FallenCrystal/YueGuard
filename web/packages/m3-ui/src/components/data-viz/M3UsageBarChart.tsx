import React, { useId, useState } from 'react';

export interface M3BarDatum {
  id: string;
  label: string;
  value: number;
  formattedValue?: string;
  tone?: 'primary' | 'secondary' | 'tertiary' | 'active' | 'standby' | 'warning' | 'error';
  subLabel?: string;
}

export interface M3UsageBarChartProps {
  data: readonly M3BarDatum[];
  title: string;
  maxValue?: number;
  thresholdValue?: number;
  thresholdLabel?: string;
  height?: number;
  unit?: string;
  emptyText?: string;
  onBarClick?: (datum: M3BarDatum) => void;
  className?: string;
}

const TONE_FILL: Record<NonNullable<M3BarDatum['tone']>, string> = {
  primary: 'var(--md-sys-color-primary)',
  secondary: 'var(--md-sys-color-secondary)',
  tertiary: 'var(--md-sys-color-tertiary)',
  active: 'var(--md-sys-color-status-active)',
  standby: 'var(--md-sys-color-status-standby)',
  warning: 'var(--md-sys-color-status-warning)',
  error: 'var(--md-sys-color-error)',
};

export function M3UsageBarChart({
  data,
  title,
  maxValue,
  thresholdValue,
  thresholdLabel,
  height = 220,
  unit = '',
  emptyText = 'No usage data available.',
  onBarClick,
  className,
}: M3UsageBarChartProps): React.JSX.Element {
  const titleId = useId();
  const descId = useId();
  const [hoveredId, setHoveredId] = useState<string | null>(null);

  if (data.length === 0) {
    return (
      <div className={['m3-chart', 'm3-chart--empty', className ?? ''].filter(Boolean).join(' ')}>
        <div className="m3-chart__title">{title}</div>
        <div className="m3-chart__empty-msg">{emptyText}</div>
      </div>
    );
  }

  const maxDatum = Math.max(
    1,
    maxValue ?? 0,
    thresholdValue ?? 0,
    ...data.map((d) => Math.max(0, d.value)),
  );

  const svgWidth = Math.max(360, data.length * 46 + 48);
  const padTop = 20;
  const padBottom = 34;
  const padLeft = 36;
  const padRight = 16;
  const plotW = svgWidth - padLeft - padRight;
  const plotH = height - padTop - padBottom;
  const slotW = plotW / data.length;
  const barW = Math.max(10, Math.min(36, slotW * 0.62));

  const hovered = data.find((d) => d.id === hoveredId) ?? null;
  const formatVal = (d: M3BarDatum): string =>
    d.formattedValue ?? `${d.value}${unit ? ` ${unit}` : ''}`;

  const gridSteps = [0, 0.25, 0.5, 0.75, 1];
  const thresholdY =
    thresholdValue !== undefined
      ? padTop + plotH - (Math.min(thresholdValue, maxDatum) / maxDatum) * plotH
      : null;

  return (
    <div className={['m3-chart', className ?? ''].filter(Boolean).join(' ')}>
      <div className="m3-chart__header">
        <div className="m3-chart__title">{title}</div>
        <div className="m3-chart__readout" aria-live="polite">
          {hovered ? (
            <span>
              <strong>{hovered.label}</strong>: {formatVal(hovered)}
              {hovered.subLabel ? ` (${hovered.subLabel})` : ''}
            </span>
          ) : (
            <span className="m3-chart__hint">Hover or select a bar for details</span>
          )}
        </div>
      </div>

      <div className="m3-chart__svg-wrap">
        <svg
          role="img"
          aria-labelledby={`${titleId} ${descId}`}
          viewBox={`0 0 ${svgWidth} ${height}`}
          className="m3-chart__svg"
          style={
            data.length > 10
              ? { minWidth: `${Math.round(svgWidth * 0.65)}px` }
              : undefined
          }
        >
          <title id={titleId}>{title}</title>
          <desc id={descId}>
            {data.map((d) => `${d.label}: ${formatVal(d)}`).join(', ')}
          </desc>

          {gridSteps.map((ratio) => {
            const y = padTop + plotH - ratio * plotH;
            const tickVal = Math.round(maxDatum * ratio);
            return (
              <g key={ratio}>
                <line
                  x1={padLeft}
                  y1={y}
                  x2={svgWidth - padRight}
                  y2={y}
                  className="m3-chart__gridline"
                />
                <text
                  x={padLeft - 6}
                  y={y + 4}
                  textAnchor="end"
                  className="m3-chart__axis-label"
                >
                  {tickVal}
                </text>
              </g>
            );
          })}

          {data.map((d, i) => {
            const clampedVal = Math.max(0, d.value);
            const barH = (clampedVal / maxDatum) * plotH;
            const drawH = clampedVal > 0 ? Math.max(2, barH) : 0;
            const x = padLeft + i * slotW + (slotW - barW) / 2;
            const y = padTop + plotH - drawH;
            const fill = TONE_FILL[d.tone ?? 'primary'];
            const isHovered = hoveredId === d.id;

            return (
              <g
                key={d.id}
                className={onBarClick ? 'm3-chart__bar-group m3-chart__bar-group--clickable' : 'm3-chart__bar-group'}
                tabIndex={0}
                role={onBarClick ? 'button' : undefined}
                aria-label={`${d.label}: ${formatVal(d)}`}
                onMouseEnter={() => setHoveredId(d.id)}
                onMouseLeave={() => setHoveredId(null)}
                onFocus={() => setHoveredId(d.id)}
                onBlur={() => setHoveredId(null)}
                onClick={() => onBarClick?.(d)}
                onKeyDown={(ev) => {
                  if (onBarClick && (ev.key === 'Enter' || ev.key === ' ')) {
                    ev.preventDefault();
                    onBarClick(d);
                  }
                }}
              >
                <rect
                  x={x}
                  y={y}
                  width={barW}
                  height={drawH}
                  rx={4}
                  ry={4}
                  fill={fill}
                  opacity={hoveredId && !isHovered ? 0.6 : 1}
                />
                <text
                  x={x + barW / 2}
                  y={height - 12}
                  textAnchor="middle"
                  className="m3-chart__x-label"
                >
                  {d.label.length > 10 ? `${d.label.slice(0, 9)}…` : d.label}
                </text>
              </g>
            );
          })}

          {thresholdY !== null && (
            <g className="m3-chart__threshold">
              <line
                x1={padLeft}
                y1={thresholdY}
                x2={svgWidth - padRight}
                y2={thresholdY}
                className="m3-chart__threshold-line"
              />
              {thresholdLabel && (
                <text
                  x={svgWidth - padRight}
                  y={Math.max(12, thresholdY - 5)}
                  textAnchor="end"
                  className="m3-chart__threshold-label"
                >
                  {thresholdLabel}
                </text>
              )}
            </g>
          )}
        </svg>
      </div>

      <ul className="m3-sr-only">
        {data.map((d) => (
          <li key={d.id}>
            {d.label}: {formatVal(d)}
          </li>
        ))}
      </ul>
    </div>
  );
}
