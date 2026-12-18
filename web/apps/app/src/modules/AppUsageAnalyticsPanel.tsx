import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import type {
  AppUsageSummary,
  AppUsageSummaryPeriod,
  AppUsageTimelineItem,
  YueGuardApiClient,
} from '@yueguard/api-client';
import {
  M3Banner,
  M3Button,
  M3Card,
  M3Chip,
  M3CircularProgress,
  M3LinearProgress,
  M3List,
  M3ListItem,
  M3SegmentedButton,
  M3UsageBarChart,
  useM3Snackbar,
  type M3BarDatum,
} from '@yueguard/m3';
import {
  formatDateTime,
  formatDurationMs,
  formatDurationSec,
  todayLocalDateString,
  triggerBlobDownload,
} from '../utils/format.ts';

export interface AppUsageAnalyticsPanelProps {
  client: YueGuardApiClient;
  deviceId: string;
  lastUsageUpdatedAt?: string | null;
}

export function AppUsageAnalyticsPanel({
  client,
  deviceId,
  lastUsageUpdatedAt,
}: AppUsageAnalyticsPanelProps) {
  const { showSnackbar } = useM3Snackbar();
  const [period, setPeriod] = useState<AppUsageSummaryPeriod>('daily');
  const [summary, setSummary] = useState<AppUsageSummary | null>(null);
  const [loadingSummary, setLoadingSummary] = useState(true);
  const [errorText, setErrorText] = useState<string | null>(null);

  const [timeline, setTimeline] = useState<AppUsageTimelineItem[]>([]);
  const [nextCursor, setNextCursor] = useState('');
  const [loadingTimeline, setLoadingTimeline] = useState(false);
  const [exporting, setExporting] = useState<'json' | 'csv' | null>(null);

  const activeDeviceRef = useRef(deviceId);
  activeDeviceRef.current = deviceId;
  const summaryRequestSeqRef = useRef(0);
  const timelineRequestSeqRef = useRef(0);

  const loadSummary = useCallback(async () => {
    const targetId = deviceId;
    const seq = ++summaryRequestSeqRef.current;
    setLoadingSummary(true);
    setErrorText(null);
    try {
      const res = await client.getAppUsageSummary(targetId, {
        period,
        date: todayLocalDateString(),
      });
      if (activeDeviceRef.current !== targetId || summaryRequestSeqRef.current !== seq) return;
      setSummary(res);
    } catch (err) {
      if (activeDeviceRef.current !== targetId || summaryRequestSeqRef.current !== seq) return;
      setErrorText(err instanceof Error ? err.message : 'Failed to load usage summary.');
    } finally {
      if (activeDeviceRef.current === targetId && summaryRequestSeqRef.current === seq) {
        setLoadingSummary(false);
      }
    }
  }, [client, deviceId, period]);

  const loadTimeline = useCallback(
    async (cursor?: string) => {
      const targetId = deviceId;
      const seq = ++timelineRequestSeqRef.current;
      setLoadingTimeline(true);
      try {
        const res = await client.getAppUsageTimeline(targetId, {
          cursor: cursor || undefined,
          limit: 25,
        });
        if (activeDeviceRef.current !== targetId || timelineRequestSeqRef.current !== seq) return;
        setTimeline((prev) => (cursor ? [...prev, ...(res.items ?? [])] : res.items ?? []));
        setNextCursor(res.next_cursor ?? '');
      } catch (err) {
        if (activeDeviceRef.current !== targetId || timelineRequestSeqRef.current !== seq) return;
        showSnackbar({
          message: err instanceof Error ? err.message : 'Failed to load activity timeline.',
          tone: 'error',
        });
      } finally {
        if (activeDeviceRef.current === targetId && timelineRequestSeqRef.current === seq) {
          setLoadingTimeline(false);
        }
      }
    },
    [client, deviceId, showSnackbar],
  );

  useEffect(() => {
    void loadSummary();
  }, [loadSummary, lastUsageUpdatedAt]);

  useEffect(() => {
    void loadTimeline();
  }, [loadTimeline, lastUsageUpdatedAt]);

  const chartData = useMemo<M3BarDatum[]>(() => {
    if (!summary) return [];
    if (period === 'daily') {
      const hourly = Array.isArray(summary.hourly_ms) && summary.hourly_ms.length === 24
        ? summary.hourly_ms
        : Array.from({ length: 24 }, () => 0);
      return hourly.map((ms, hour) => {
        const mins = Math.round(ms / 60_000);
        return {
          id: `h-${hour}`,
          label: `${String(hour).padStart(2, '0')}h`,
          value: mins,
          formattedValue: `${mins}m`,
          tone: mins > 45 ? 'warning' : 'primary',
        };
      });
    }
    return (summary.daily_breakdown ?? []).map((item) => {
      const mins = Math.round(item.duration_ms / 60_000);
      return {
        id: item.date,
        label: item.date.slice(5),
        value: mins,
        formattedValue: formatDurationMs(item.duration_ms),
        tone: 'primary',
      };
    });
  }, [period, summary]);

  const handleExport = async (format: 'json' | 'csv') => {
    setExporting(format);
    try {
      const res = await client.exportAppUsage(deviceId, { format });
      if (res.format === 'csv') {
        triggerBlobDownload(res.csv, 'text/csv;charset=utf-8', `app_usage_${deviceId}.csv`);
      } else {
        triggerBlobDownload(
          JSON.stringify(res.data, null, 2),
          'application/json;charset=utf-8',
          `app_usage_${deviceId}.json`,
        );
      }
      showSnackbar({ message: `Exported usage report as ${format.toUpperCase()}.` });
    } catch (err) {
      showSnackbar({
        message: err instanceof Error ? err.message : `Failed to export ${format.toUpperCase()}.`,
        tone: 'error',
      });
    } finally {
      setExporting(null);
    }
  };

  const deltaLabel = useMemo(() => {
    if (!summary) return '—';
    const d = summary.delta_ms ?? 0;
    if (d === 0) return 'Same as prior period';
    const prefix = d > 0 ? '+' : '-';
    return `${prefix}${formatDurationMs(Math.abs(d))} vs prior`;
  }, [summary]);

  return (
    <div className="yg-stack-md">
      <div className="yg-row-between yg-wrap-gap">
        <M3SegmentedButton<AppUsageSummaryPeriod>
          ariaLabel="Analytics period"
          value={period}
          onChange={setPeriod}
          options={[
            { value: 'daily', label: 'Today' },
            { value: 'weekly', label: '7d' },
            { value: 'monthly', label: '30d' },
          ]}
        />
        <div className="yg-row-gap yg-wrap-gap">
          <M3Button
            variant="outlined"
            size="sm"
            leadingIcon="download"
            loading={exporting === 'csv'}
            onClick={() => void handleExport('csv')}
          >
            Export CSV
          </M3Button>
          <M3Button
            variant="outlined"
            size="sm"
            leadingIcon="code"
            loading={exporting === 'json'}
            onClick={() => void handleExport('json')}
          >
            Export JSON
          </M3Button>
        </div>
      </div>

      {errorText && (
        <M3Banner tone="error" title="Analytics unavailable" message={errorText} />
      )}

      {loadingSummary && !summary ? (
        <div className="yg-center-pad">
          <M3CircularProgress ariaLabel="Loading usage analytics" />
        </div>
      ) : (
        <>
          <div className="yg-kpi-grid">
            <M3Card variant="filled" padding="md">
              <div className="m3-type-label-medium yg-muted">Total Screen Time</div>
              <div className="m3-type-headline-medium yg-kpi-value">
                {formatDurationMs(summary?.total_duration_ms)}
              </div>
              <div className="m3-type-body-small yg-muted">{deltaLabel}</div>
            </M3Card>
            <M3Card variant="filled" padding="md">
              <div className="m3-type-label-medium yg-muted">Apps Recorded</div>
              <div className="m3-type-headline-medium yg-kpi-value">
                {summary?.by_app.length ?? 0}
              </div>
              <div className="m3-type-body-small yg-muted">
                {summary?.by_category.length ?? 0} categories
              </div>
            </M3Card>
            <M3Card variant="filled" padding="md">
              <div className="m3-type-label-medium yg-muted">Daily Average</div>
              <div className="m3-type-headline-medium yg-kpi-value">
                {formatDurationMs(summary?.daily_average_ms ?? summary?.total_duration_ms)}
              </div>
              <div className="m3-type-body-small yg-muted">{summary?.date ?? todayLocalDateString()}</div>
            </M3Card>
          </div>

          <M3Card variant="outlined" padding="md">
            <M3UsageBarChart
              title={period === 'daily' ? 'Hourly Screen Time (Minutes)' : 'Daily Screen Time (Minutes)'}
              data={chartData}
              unit="m"
              emptyText="No screen time recorded in this period yet."
            />
          </M3Card>

          <div className="yg-two-col-grid">
            <M3Card variant="outlined" padding="md" className="yg-stack-sm">
              <h3 className="m3-type-title-medium">Per-App Usage &amp; Quota</h3>
              {summary && summary.by_app.length > 0 ? (
                <div className="yg-stack-sm">
                  {summary.by_app.map((app) => {
                    const pct = app.daily_limit_sec
                      ? Math.min(100, Math.round(app.utilization_pct))
                      : 0;
                    const tone =
                      pct >= 100 ? 'error' : pct >= 80 ? 'warning' : 'primary';
                    return (
                      <div key={app.package_id} className="yg-quota-row">
                        <div className="yg-row-between yg-wrap-gap">
                          <div className="yg-minw0">
                            <div className="m3-type-body-large yg-break">
                              {app.display_name || app.package_id}
                            </div>
                            <div className="m3-type-body-small yg-muted yg-break">
                              {app.package_id} · {app.category} · {app.launch_count} launches
                            </div>
                          </div>
                          <div className="m3-type-label-large yg-nowrap">
                            {formatDurationMs(app.duration_ms)}
                            {app.daily_limit_sec
                              ? ` / ${formatDurationSec(app.daily_limit_sec)}`
                              : ''}
                          </div>
                        </div>
                        {app.daily_limit_sec ? (
                          <M3LinearProgress
                            value={pct}
                            max={100}
                            tone={tone}
                            showLabel
                            ariaLabel={`${app.display_name || app.package_id} quota usage`}
                          />
                        ) : (
                          <M3LinearProgress
                            value={
                              summary.total_duration_ms > 0
                                ? Math.round((app.duration_ms / summary.total_duration_ms) * 100)
                                : 0
                            }
                            max={100}
                            tone="primary"
                            ariaLabel={`${app.display_name || app.package_id} share`}
                          />
                        )}
                      </div>
                    );
                  })}
                </div>
              ) : (
                <p className="m3-type-body-small yg-muted">No app usage recorded yet.</p>
              )}
            </M3Card>

            <M3Card variant="outlined" padding="md" className="yg-stack-sm">
              <h3 className="m3-type-title-medium">Category Breakdown</h3>
              {summary && summary.by_category.length > 0 ? (
                <div className="yg-stack-sm">
                  {summary.by_category.map((cat) => {
                    const share =
                      typeof cat.share_pct === 'number'
                        ? Math.round(cat.share_pct)
                        : summary.total_duration_ms > 0
                          ? Math.round((cat.duration_ms / summary.total_duration_ms) * 100)
                          : 0;
                    return (
                      <div key={cat.category} className="yg-quota-row">
                        <div className="yg-row-between yg-wrap-gap">
                          <span className="m3-type-body-medium yg-capitalize">{cat.category}</span>
                          <span className="m3-type-label-medium">
                            {formatDurationMs(cat.duration_ms)} ({share}%)
                          </span>
                        </div>
                        <M3LinearProgress
                          value={share}
                          max={100}
                          tone="active"
                          ariaLabel={`${cat.category} usage share`}
                        />
                      </div>
                    );
                  })}
                </div>
              ) : (
                <p className="m3-type-body-small yg-muted">No category statistics yet.</p>
              )}
            </M3Card>
          </div>
        </>
      )}

      <M3Card variant="outlined" padding="md" className="yg-stack-sm">
        <div className="yg-row-between yg-wrap-gap">
          <h3 className="m3-type-title-medium">Session &amp; Enforcement Timeline</h3>
          <M3Button
            variant="text"
            size="sm"
            leadingIcon="refresh"
            onClick={() => void loadTimeline()}
          >
            Refresh
          </M3Button>
        </div>

        {timeline.length === 0 && !loadingTimeline ? (
          <p className="m3-type-body-small yg-muted">
            No sessions or enforcement events recorded yet.
          </p>
        ) : (
          <M3List divided ariaLabel="Session and enforcement timeline">
            {timeline.map((item, idx) => {
              const kind = item.item_type ?? item.type ?? 'session';
              const isEnforcement = kind === 'enforcement';
              const key = item.id || `${kind}-${item.package_id}-${idx}`;
              return (
                <M3ListItem
                  key={key}
                  overline={isEnforcement ? 'ENFORCEMENT' : 'SESSION'}
                  headline={
                    <span className="yg-break">
                      {item.display_name || item.package_id}
                    </span>
                  }
                  supportingText={
                    <span className="yg-break">
                      {isEnforcement
                        ? `${item.event_type ?? item.decision ?? 'event'} · ${item.reason ?? 'policy'}`
                        : `${formatDurationMs(item.duration_ms)} · ${item.termination_reason ?? 'ended'}`}{' '}
                      · {formatDateTime(item.occurred_at ?? item.ended_at ?? item.started_at)}
                    </span>
                  }
                  trailing={
                    <M3Chip
                      label={isEnforcement ? (item.decision ?? item.event_type ?? 'Rule') : (item.category ?? 'app')}
                      variant="assist"
                      leadingIcon={isEnforcement ? 'shield' : 'apps'}
                    />
                  }
                />
              );
            })}
          </M3List>
        )}

        {nextCursor && (
          <div className="yg-row-center">
            <M3Button
              variant="tonal"
              size="sm"
              loading={loadingTimeline}
              onClick={() => void loadTimeline(nextCursor)}
            >
              Load More History
            </M3Button>
          </div>
        )}
      </M3Card>
    </div>
  );
}
