import { useMemo } from 'react';
import {
  M3Banner,
  M3Card,
  M3Chip,
  M3LinearProgress,
  M3List,
  M3ListItem,
} from '@yueguard/m3';
import { useGuardedRuntime } from '../context/GuardedRuntimeContext.tsx';
import { parseRuleTarget } from '../guarded/evaluator.ts';
import { formatDateTime, formatDurationSec } from '../utils/format.ts';

export function GuardedUsagePage() {
  const { state, networkGateState, serverSkewMs, evaluatePackageNow } = useGuardedRuntime();

  const rules = state.policyBundle?.rules ?? [];
  const activeSchedules = useMemo(
    () => rules.filter((r) => r.enabled && r.module_id === 'app_usage' && r.rule_type === 'schedule_block'),
    [rules],
  );

  const activeGrants = useMemo(() => {
    const adjustedNow = Date.now() - serverSkewMs;
    return [...(state.policyBundle?.active_grants ?? []), ...state.localGrants].filter(
      (g) => Date.parse(g.expires_at) > adjustedNow,
    );
  }, [serverSkewMs, state.localGrants, state.policyBundle?.active_grants]);

  const appGroupPackagesById = useMemo(() => {
    const map = new Map<string, Set<string>>();
    for (const ag of state.appGroups) {
      map.set(ag.id, new Set(ag.packages));
    }
    return map;
  }, [state.appGroups]);

  const appRows = useMemo(() => {
    const isWeekend = (() => {
      const d = new Date(Date.now() - serverSkewMs).getDay();
      return d === 0 || d === 6;
    })();
    return state.installedApps.map((app) => {
      const usedSec = state.dailyUsedByAppSec[app.package_id] ?? 0;
      let limitSec: number | null = null;
      for (const r of rules) {
        if (!r.enabled || r.module_id !== 'app_usage' || r.rule_type !== 'daily_quota') continue;
        const t = parseRuleTarget(r.payload);
        if (!t) continue;
        const matches =
          t.type === 'global' ||
          (t.type === 'package' && t.value === app.package_id) ||
          (t.type === 'category' && t.value === app.category) ||
          (t.type === 'app_group' && (appGroupPackagesById.get(t.value)?.has(app.package_id) ?? false));
        if (!matches) continue;
        const candidate = isWeekend
          ? (typeof r.payload['weekend_limit_sec'] === 'number'
              ? (r.payload['weekend_limit_sec'] as number)
              : typeof r.payload['weekday_limit_sec'] === 'number'
                ? (r.payload['weekday_limit_sec'] as number)
                : null)
          : (typeof r.payload['weekday_limit_sec'] === 'number'
              ? (r.payload['weekday_limit_sec'] as number)
              : null);
        if (candidate !== null && (limitSec === null || candidate < limitSec)) {
          limitSec = candidate;
        }
      }
      const evaluation = evaluatePackageNow(app.package_id);
      return { app, usedSec, limitSec, evaluation };
    });
  }, [
    appGroupPackagesById,
    evaluatePackageNow,
    rules,
    serverSkewMs,
    state.dailyUsedByAppSec,
    state.installedApps,
  ]);

  return (
    <div className="yg-stack-md">
      {networkGateState === 'STANDBY_SILENT' && (
        <M3Banner
          tone="info"
          title="Viewing Local Cached Quotas (0 Network)"
          message="Standby Silent mode is active. Usage and rules below are evaluated strictly from local device storage."
        />
      )}

      {activeSchedules.length > 0 && (
        <M3Card variant="filled" padding="md" className="yg-stack-sm">
          <h2 className="m3-type-title-medium">Active Schedules &amp; Bedtime Rules</h2>
          <div className="yg-stack-xs">
            {activeSchedules.map((r) => {
              const rid = r.rule_id || r.id;
              const start = String(r.payload['start_local_time'] ?? '22:00');
              const end = String(r.payload['end_local_time'] ?? '07:00');
              const label = String(r.payload['label'] ?? 'Scheduled quiet hours');
              return (
                <div key={rid} className="yg-row-between yg-wrap-gap">
                  <span className="m3-type-body-medium yg-break">{label}</span>
                  <M3Chip label={`${start} – ${end}`} variant="assist" leadingIcon="bedtime" />
                </div>
              );
            })}
          </div>
        </M3Card>
      )}

      {activeGrants.length > 0 && (
        <M3Card variant="outlined" padding="md" className="yg-stack-sm">
          <h2 className="m3-type-title-medium">Active Temporary Grants</h2>
          <M3List divided ariaLabel="Active temporary grants">
            {activeGrants.map((g) => (
              <M3ListItem
                key={g.grant_id || g.id}
                headline={
                  <span className="yg-break">
                    {String(g.payload?.['package_id'] ?? 'All Apps')}
                  </span>
                }
                supportingText={`Active until ${formatDateTime(g.expires_at)}`}
                trailing={
                  <M3Chip
                    label={g.grant_type === 'offline_unlock' ? 'Offline Unlock' : 'Extra Time'}
                    variant="assist"
                    leadingIcon="lock_open"
                  />
                }
              />
            ))}
          </M3List>
        </M3Card>
      )}

      <M3Card variant="outlined" padding="md" className="yg-stack-sm">
        <h2 className="m3-type-title-medium">My App Usage &amp; Daily Quotas</h2>
        <div className="yg-stack-md">
          {appRows.map(({ app, usedSec, limitSec, evaluation }) => {
            const pct = limitSec && limitSec > 0 ? Math.min(100, Math.round((usedSec / limitSec) * 100)) : 0;
            const tone =
              evaluation.decision === 'HARD_BLOCK' || evaluation.decision === 'SOFT_BLOCK'
                ? 'error'
                : evaluation.decision === 'WARN' || pct >= 80
                  ? 'warning'
                  : 'active';
            return (
              <div key={app.package_id} className="yg-quota-row">
                <div className="yg-row-between yg-wrap-gap">
                  <div className="yg-minw0">
                    <div className="m3-type-body-large yg-break">{app.display_name}</div>
                    <div className="m3-type-body-small yg-muted yg-break">
                      {app.package_id} · {app.category} · {evaluation.decision}
                    </div>
                  </div>
                  <div className="m3-type-label-large yg-nowrap">
                    {formatDurationSec(usedSec)}
                    {limitSec !== null ? ` / ${formatDurationSec(limitSec)}` : ' (No daily cap)'}
                  </div>
                </div>
                {limitSec !== null && (
                  <M3LinearProgress
                    value={pct}
                    max={100}
                    tone={tone}
                    showLabel
                    ariaLabel={`${app.display_name} daily quota`}
                  />
                )}
              </div>
            );
          })}
        </div>
      </M3Card>
    </div>
  );
}
