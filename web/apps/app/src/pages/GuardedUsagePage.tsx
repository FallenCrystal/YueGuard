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
import {
  DEFAULT_SYSTEM_MANDATORY_WHITELIST,
  buildAppGroupMap,
  computeUsedTodayForTarget,
  evaluateScheduleWindow,
  isDateInRange,
  parseEffectiveDateRange,
  parseRuleTarget,
  parseTimeWindow,
  resolveDailyQuotaLimits,
  targetMatchesApp,
  type QuotaMode,
} from '../guarded/evaluator.ts';
import { formatDateTime, formatDurationSec, getDeviceTimezoneOffsetMin } from '../utils/format.ts';

function formatGrantTarget(
  payload: Record<string, unknown> | undefined,
  appNameByPkg: Map<string, string>,
  groupNameById: Map<string, string>,
): string {
  const target = parseRuleTarget(payload ?? {});
  if (!target || target.type === 'global') return 'All Apps';
  if (target.type === 'package') return appNameByPkg.get(target.value) ?? target.value;
  if (target.type === 'packages') {
    const pkgs = target.packages ?? [];
    if (pkgs.length === 0) return 'All Apps';
    const names = pkgs.slice(0, 3).map((p) => appNameByPkg.get(p) ?? p);
    return pkgs.length > 3 ? `${names.join(', ')} +${pkgs.length - 3}` : names.join(', ');
  }
  return `Group: ${groupNameById.get(target.value) ?? target.value}`;
}

export function GuardedUsagePage() {
  const { state, networkGateState, serverSkewMs, evaluatePackageNow } = useGuardedRuntime();

  const rules = state.policyBundle?.rules ?? [];

  const localTimeCtx = useMemo(() => {
    const tzOffsetMin = getDeviceTimezoneOffsetMin();
    const shifted = new Date(Date.now() - serverSkewMs + tzOffsetMin * 60_000);
    const y = shifted.getUTCFullYear();
    const m = shifted.getUTCMonth();
    const d = shifted.getUTCDate();
    const todayFloorMs = Date.UTC(y, m, d);
    const todayDate = `${y}-${String(m + 1).padStart(2, '0')}-${String(d).padStart(2, '0')}`;
    const prevDt = new Date(todayFloorMs - 86_400_000);
    const prevDate = `${prevDt.getUTCFullYear()}-${String(prevDt.getUTCMonth() + 1).padStart(2, '0')}-${String(prevDt.getUTCDate()).padStart(2, '0')}`;
    const rawDay = shifted.getUTCDay();
    const todayISO = rawDay === 0 ? 7 : rawDay;
    const prevISO = ((todayISO + 5) % 7) + 1;
    const nowMin = shifted.getUTCHours() * 60 + shifted.getUTCMinutes();
    const nowSecOfDay = nowMin * 60 + shifted.getUTCSeconds();
    const isWeekend = todayISO === 6 || todayISO === 7;
    return { todayFloorMs, todayDate, prevDate, todayISO, prevISO, nowMin, nowSecOfDay, isWeekend };
  }, [serverSkewMs]);

  const activeAccessRules = useMemo(
    () =>
      rules.filter((r) => {
        if (!r.enabled || r.module_id !== 'app_usage') return false;
        if (r.rule_type !== 'blocklist' && r.rule_type !== 'allowlist') return false;
        const sched = parseTimeWindow(r.payload);
        const dr = parseEffectiveDateRange(r.payload);
        if (!sched || !dr) return false;
        return evaluateScheduleWindow(
          sched,
          dr,
          localTimeCtx.todayFloorMs,
          localTimeCtx.todayDate,
          localTimeCtx.prevDate,
          localTimeCtx.todayISO,
          localTimeCtx.prevISO,
          localTimeCtx.nowMin,
          localTimeCtx.nowSecOfDay,
        ).active;
      }),
    [localTimeCtx, rules],
  );

  const activeGrants = useMemo(() => {
    const adjustedNow = Date.now() - serverSkewMs;
    return [...(state.policyBundle?.active_grants ?? []), ...state.localGrants].filter(
      (g) => Date.parse(g.expires_at) > adjustedNow,
    );
  }, [serverSkewMs, state.localGrants, state.policyBundle?.active_grants]);

  const appGroupMap = useMemo(
    () => buildAppGroupMap(state.appGroups, state.policyBundle),
    [state.appGroups, state.policyBundle],
  );
  const appNameByPkg = useMemo(() => {
    const map = new Map<string, string>();
    for (const a of state.installedApps) map.set(a.package_id, a.display_name || a.package_id);
    return map;
  }, [state.installedApps]);
  const groupNameById = useMemo(() => {
    const map = new Map<string, string>();
    for (const ag of state.appGroups) map.set(ag.id, ag.name);
    return map;
  }, [state.appGroups]);

  const appRows = useMemo(() => {
    const { todayDate, todayISO, isWeekend } = localTimeCtx;
    const totalUsedSec = Object.values(state.dailyUsedByAppSec).reduce((acc, v) => acc + v, 0);

    return state.installedApps.map((app) => {
      const ownUsedSec = state.dailyUsedByAppSec[app.package_id] ?? 0;
      const isSysWhitelisted = DEFAULT_SYSTEM_MANDATORY_WHITELIST.includes(app.package_id);

      // Mirror server computeEffectiveDailyLimitSec: all-day allowlist (bypass_quotas) beating all-day blocklists exempts quotas.
      let maxAllDayAllow = -Infinity;
      let maxAllDayBlock = -Infinity;
      for (const r of rules) {
        if (!r.enabled || r.module_id !== 'app_usage') continue;
        if (r.rule_type !== 'allowlist' && r.rule_type !== 'blocklist') continue;
        const t = parseRuleTarget(r.payload);
        const dr = parseEffectiveDateRange(r.payload);
        const tw = parseTimeWindow(r.payload);
        if (!t || !dr || !tw || tw.hasTimeWindow) continue;
        if (!isDateInRange(todayDate, dr) || !tw.daysOfWeek.includes(todayISO)) continue;
        if (!targetMatchesApp(t, app.package_id, appGroupMap)) continue;
        if (r.rule_type === 'allowlist') {
          if (r.payload['bypass_quotas'] !== false && r.priority > maxAllDayAllow) {
            maxAllDayAllow = r.priority;
          }
        } else if (r.priority > maxAllDayBlock) {
          maxAllDayBlock = r.priority;
        }
      }
      const quotaExempt = isSysWhitelisted || (maxAllDayAllow > -Infinity && maxAllDayAllow > maxAllDayBlock);

      let limitSec: number | null = null;
      let usedSec = ownUsedSec;
      let quotaMode: QuotaMode | null = null;
      let minRemaining = Infinity;
      if (!quotaExempt) {
        for (const r of rules) {
          if (!r.enabled || r.module_id !== 'app_usage' || r.rule_type !== 'daily_quota') continue;
          const t = parseRuleTarget(r.payload);
          const dr = parseEffectiveDateRange(r.payload);
          const tw = parseTimeWindow(r.payload);
          if (!t || !dr || !tw) continue;
          if (!isDateInRange(todayDate, dr) || !tw.daysOfWeek.includes(todayISO)) continue;
          if (!targetMatchesApp(t, app.package_id, appGroupMap)) continue;
          const limits = resolveDailyQuotaLimits(r.payload);
          if (!limits) continue;
          const candidateLimit = isWeekend ? limits.weekendSec : limits.weekdaySec;
          const mode: QuotaMode = t.type === 'package' || String(r.payload['quota_mode'] ?? 'shared').toLowerCase() === 'per_app' ? 'per_app' : 'shared';
          const candidateUsed = computeUsedTodayForTarget(t, mode, app.package_id, state.dailyUsedByAppSec, totalUsedSec, appGroupMap);
          const candidateRem = candidateLimit - candidateUsed;
          if (
            limitSec === null ||
            candidateRem < minRemaining ||
            (candidateRem === minRemaining && candidateLimit < limitSec)
          ) {
            limitSec = candidateLimit;
            usedSec = candidateUsed;
            quotaMode = mode;
            minRemaining = candidateRem;
          }
        }
      }
      const evaluation = evaluatePackageNow(app.package_id);
      return { app, usedSec, limitSec, quotaMode, quotaExempt, evaluation };
    });
  }, [
    appGroupMap,
    evaluatePackageNow,
    localTimeCtx,
    rules,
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

      {activeAccessRules.length > 0 && (
        <M3Card variant="filled" padding="md" className="yg-stack-sm">
          <h2 className="m3-type-title-medium">Active Allowlist &amp; Blocklist Rules</h2>
          <div className="yg-stack-xs">
            {activeAccessRules.map((r) => {
              const rid = r.rule_id || r.id;
              const tw = parseTimeWindow(r.payload);
              const timeChip = tw?.hasTimeWindow
                ? `${tw.startLocalTime} – ${tw.endLocalTime}`
                : 'All day';
              const label =
                (typeof r.payload['label'] === 'string' && r.payload['label'].trim()) ||
                (typeof r.payload['reason'] === 'string' && r.payload['reason'].trim()) ||
                (r.rule_type === 'allowlist' ? 'Allowlist Rule' : 'Blocklist Rule');
              return (
                <div key={rid} className="yg-row-between yg-wrap-gap">
                  <span className="m3-type-body-medium yg-break">
                    {label} (P{r.priority})
                  </span>
                  <M3Chip
                    label={`${r.rule_type === 'allowlist' ? 'Allow' : 'Block'} · ${timeChip}`}
                    variant="assist"
                    leadingIcon={r.rule_type === 'allowlist' ? 'verified_user' : 'block'}
                  />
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
                    {formatGrantTarget(g.payload, appNameByPkg, groupNameById)}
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
          {appRows.map(({ app, usedSec, limitSec, quotaMode, quotaExempt, evaluation }) => {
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
                      {app.package_id} · {evaluation.decision}
                      {quotaExempt ? ' · Exempt' : quotaMode === 'shared' ? ' · Shared Pool' : ''}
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
