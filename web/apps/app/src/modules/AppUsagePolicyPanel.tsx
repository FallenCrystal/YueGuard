import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  isYueGuardApiError,
  type AppGroup,
  type AppInventoryItem,
  type OfflineUnlockCodeResponse,
  type OfflineUnlockDurationBucket,
  type PolicyBundle,
  type PolicyRule,
  type YueGuardApiClient,
} from '@yueguard/api-client';
import {
  M3Banner,
  M3Button,
  M3Card,
  M3Checkbox,
  M3Chip,
  M3Dialog,
  M3Divider,
  M3IconButton,
  M3List,
  M3ListItem,
  M3SegmentedButton,
  M3Select,
  M3Switch,
  M3TextField,
  useM3Snackbar,
} from '@yueguard/m3';
import {
  getRuleDateStatus,
  parseEffectiveDateRange,
  parseRuleTarget,
  parseTimeWindow,
  resolveDailyQuotaLimits,
  type AppUsageRuleType,
  type QuotaMode,
} from '../guarded/evaluator.ts';
import { formatDateTime, formatDurationSec, formatRelativeCountdown } from '../utils/format.ts';

type EditorTargetMode = 'packages' | 'app_group' | 'global';

const ISO_WEEKDAYS: readonly { iso: number; label: string }[] = [
  { iso: 1, label: 'Mon' },
  { iso: 2, label: 'Tue' },
  { iso: 3, label: 'Wed' },
  { iso: 4, label: 'Thu' },
  { iso: 5, label: 'Fri' },
  { iso: 6, label: 'Sat' },
  { iso: 7, label: 'Sun' },
];

const ALL_WEEKDAYS = [1, 2, 3, 4, 5, 6, 7];

export interface AppUsagePolicyPanelProps {
  client: YueGuardApiClient;
  deviceId: string;
  groupId: string;
  policyBundle: PolicyBundle;
  policyEtag: string;
  onPolicyMutated: () => Promise<void>;
}

function localTodayYYYYMMDD(offsetDays = 0): string {
  const dt = new Date();
  dt.setDate(dt.getDate() + offsetDays);
  const y = dt.getFullYear();
  const m = String(dt.getMonth() + 1).padStart(2, '0');
  const d = String(dt.getDate()).padStart(2, '0');
  return `${y}-${m}-${d}`;
}

function formatWeekdaysLabel(days: readonly number[]): string {
  const sorted = [...days].sort((a, b) => a - b);
  if (sorted.length === 0 || sorted.length >= 7) return 'Every day';
  if (sorted.join(',') === '1,2,3,4,5') return 'Mon–Fri';
  if (sorted.join(',') === '6,7') return 'Sat–Sun';
  return sorted.map((d) => ISO_WEEKDAYS.find((w) => w.iso === d)?.label ?? String(d)).join(', ');
}

function formatRuleTypeLabel(ruleType: string): string {
  switch (ruleType) {
    case 'allowlist':
      return 'Allowlist';
    case 'blocklist':
      return 'Blocklist';
    case 'daily_quota':
      return 'Daily Quota';
    case 'session_limit':
      return 'Session Limit';
    default:
      return ruleType;
  }
}

function rulePillClass(ruleType: string): string {
  switch (ruleType) {
    case 'allowlist':
      return 'yg-rule-pill yg-rule-pill--allow';
    case 'blocklist':
      return 'yg-rule-pill yg-rule-pill--block';
    case 'daily_quota':
      return 'yg-rule-pill yg-rule-pill--quota';
    case 'session_limit':
      return 'yg-rule-pill yg-rule-pill--session';
    default:
      return 'yg-rule-pill yg-rule-pill--neutral';
  }
}

function summarizeRule(
  rule: PolicyRule,
  appNameByPkg: Map<string, string>,
  groupNameById: Map<string, string>,
): string {
  const target = parseRuleTarget(rule.payload);
  let targetStr = 'Unknown target';
  if (target) {
    if (target.type === 'global') {
      targetStr = 'All Apps';
    } else if (target.type === 'package') {
      targetStr = appNameByPkg.get(target.value) ?? target.value;
    } else if (target.type === 'packages') {
      const pkgs = target.packages ?? [];
      const names = pkgs.slice(0, 3).map((p) => appNameByPkg.get(p) ?? p);
      targetStr = pkgs.length > 3 ? `${names.join(', ')} +${pkgs.length - 3}` : names.join(', ');
    } else if (target.type === 'app_group') {
      targetStr = `Group: ${groupNameById.get(target.value) ?? target.value}`;
    }
  }

  const p = rule.payload;
  const label =
    (typeof p['label'] === 'string' && p['label'].trim()) ||
    (typeof p['reason'] === 'string' && p['reason'].trim()) ||
    '';
  const prefix = label ? `${label} · ${targetStr}` : targetStr;

  switch (rule.rule_type) {
    case 'allowlist': {
      const tw = parseTimeWindow(p);
      const timeStr = tw
        ? tw.hasTimeWindow
          ? `${formatWeekdaysLabel(tw.daysOfWeek)} ${tw.startLocalTime}–${tw.endLocalTime}`
          : `${formatWeekdaysLabel(tw.daysOfWeek)} All day`
        : 'All day';
      const bypass = p['bypass_quotas'] !== false ? 'Bypasses quotas' : 'Respects quotas';
      return `${prefix} · ${timeStr} · ${bypass}`;
    }
    case 'blocklist': {
      const tw = parseTimeWindow(p);
      const timeStr = tw
        ? tw.hasTimeWindow
          ? `${formatWeekdaysLabel(tw.daysOfWeek)} ${tw.startLocalTime}–${tw.endLocalTime}`
          : `${formatWeekdaysLabel(tw.daysOfWeek)} All day`
        : 'All day';
      const act = String(p['action'] ?? 'hard_block') === 'soft_block' ? 'Soft Block' : 'Hard Block';
      return `${prefix} · ${timeStr} · ${act}`;
    }
    case 'daily_quota': {
      const limits = resolveDailyQuotaLimits(p);
      const wd = limits?.weekdaySec ?? 0;
      const we = limits?.weekendSec ?? 0;
      const mode = String(p['quota_mode'] ?? 'shared') === 'per_app' ? 'Per App' : 'Shared Pool';
      const act = String(p['action'] ?? 'hard_block');
      return `${prefix} · ${mode} · Weekday ${formatDurationSec(wd)} / Weekend ${formatDurationSec(we)} · ${act}`;
    }
    case 'session_limit': {
      const max = typeof p['max_continuous_sec'] === 'number' ? p['max_continuous_sec'] : 0;
      const cd = typeof p['cooldown_sec'] === 'number' ? p['cooldown_sec'] : 0;
      return `${prefix} · Max ${formatDurationSec(max)}${cd > 0 ? ` / Cooldown ${formatDurationSec(cd)}` : ''} · ${String(p['action'] ?? 'hard_block')}`;
    }
    default:
      return prefix;
  }
}

export function AppUsagePolicyPanel({
  client,
  deviceId,
  groupId,
  policyBundle,
  policyEtag,
  onPolicyMutated,
}: AppUsagePolicyPanelProps) {
  const { showSnackbar } = useM3Snackbar();
  const [apps, setApps] = useState<AppInventoryItem[]>([]);
  const [appGroups, setAppGroups] = useState<AppGroup[]>([]);
  const [conflictBanner, setConflictBanner] = useState<string | null>(null);
  const [ruleFilter, setRuleFilter] = useState<'all' | AppUsageRuleType>('all');

  // Rule dialog state
  const [ruleDialogOpen, setRuleDialogOpen] = useState(false);
  const [editingRule, setEditingRule] = useState<PolicyRule | null>(null);
  const [ruleType, setRuleType] = useState<AppUsageRuleType>('blocklist');
  const [targetMode, setTargetMode] = useState<EditorTargetMode>('packages');
  const [selectedPackages, setSelectedPackages] = useState<string[]>([]);
  const [selectedAppGroupId, setSelectedAppGroupId] = useState('');
  const [manualPkgInput, setManualPkgInput] = useState('');
  const [appSearch, setAppSearch] = useState('');
  const [showSystemApps, setShowSystemApps] = useState(false);

  const [ruleLabel, setRuleLabel] = useState('');
  const [rulePriority, setRulePriority] = useState('100');
  const [action, setAction] = useState<'warn' | 'soft_block' | 'hard_block'>('hard_block');
  const [bypassQuotas, setBypassQuotas] = useState(true);

  // Schedule state (allowlist / blocklist) + active weekdays (daily_quota / session_limit)
  const [useTimeWindow, setUseTimeWindow] = useState(false);
  const [scheduleDays, setScheduleDays] = useState<number[]>(ALL_WEEKDAYS);
  const [startLocalTime, setStartLocalTime] = useState('22:00');
  const [endLocalTime, setEndLocalTime] = useState('07:00');

  // Temporary rule effective date range
  const [isTemporary, setIsTemporary] = useState(false);
  const [effectiveFrom, setEffectiveFrom] = useState('');
  const [effectiveTo, setEffectiveTo] = useState('');

  // Quota & session fields
  const [quotaMode, setQuotaMode] = useState<QuotaMode>('shared');
  const [weekdayMin, setWeekdayMin] = useState('60');
  const [weekendMin, setWeekendMin] = useState('90');
  const [warnThreshSec, setWarnThreshSec] = useState('300, 60');
  const [maxSessionMin, setMaxSessionMin] = useState('30');
  const [cooldownMin, setCooldownMin] = useState('10');

  const [savingRule, setSavingRule] = useState(false);
  const [ruleFormError, setRuleFormError] = useState<string | null>(null);

  // App Group dialog state
  const [groupDialogOpen, setGroupDialogOpen] = useState(false);
  const [editingGroup, setEditingGroup] = useState<AppGroup | null>(null);
  const [agName, setAgName] = useState('');
  const [agPackagesText, setAgPackagesText] = useState('');
  const [savingGroup, setSavingGroup] = useState(false);

  // Temporary Grant dialog state
  const [grantDialogOpen, setGrantDialogOpen] = useState(false);
  const [grantPackage, setGrantPackage] = useState('com.demo.game');
  const [grantMinutes, setGrantMinutes] = useState('15');
  const [grantOverrideHard, setGrantOverrideHard] = useState(true);
  const [savingGrant, setSavingGrant] = useState(false);

  // Offline 8-Digit HMAC Code dialog state
  const [offlineDialogOpen, setOfflineDialogOpen] = useState(false);
  const [offlineBucket, setOfflineBucket] = useState<OfflineUnlockDurationBucket>(15);
  const [offlineResult, setOfflineResult] = useState<OfflineUnlockCodeResponse | null>(null);
  const [generatingOffline, setGeneratingOffline] = useState(false);
  const [nowTick, setNowTick] = useState(() => Date.now());

  const activeDeviceRef = useRef(deviceId);
  activeDeviceRef.current = deviceId;

  const loadInventoryAndGroups = useCallback(async () => {
    const targetId = deviceId;
    try {
      const [appsRes, groupsRes] = await Promise.all([
        client.listDeviceApps(targetId),
        client.listAppGroups(groupId),
      ]);
      if (activeDeviceRef.current !== targetId) return;
      setApps(appsRes.apps ?? []);
      setAppGroups(groupsRes.app_groups ?? []);
    } catch {
      // Non-fatal; rules remain editable even if inventory is empty.
    }
  }, [client, deviceId, groupId]);

  useEffect(() => {
    void loadInventoryAndGroups();
  }, [loadInventoryAndGroups]);

  useEffect(() => {
    if (!offlineDialogOpen || !offlineResult) return;
    const t = setInterval(() => setNowTick(Date.now()), 1000);
    return () => clearInterval(t);
  }, [offlineDialogOpen, offlineResult]);

  const appNameByPkg = useMemo(() => {
    const map = new Map<string, string>();
    for (const a of apps) {
      map.set(a.package_id, a.display_name || a.package_id);
    }
    return map;
  }, [apps]);

  const groupNameById = useMemo(() => {
    const map = new Map<string, string>();
    for (const ag of appGroups) {
      map.set(ag.id, ag.name);
    }
    return map;
  }, [appGroups]);

  const appUsageRules = useMemo(() => {
    const list = policyBundle.rules
      .filter((r) => r.module_id === 'app_usage')
      .filter((r) => ruleFilter === 'all' || r.rule_type === ruleFilter);
    return [...list].sort((a, b) => {
      if (a.priority !== b.priority) return b.priority - a.priority;
      return (a.rule_id || a.id).localeCompare(b.rule_id || b.id);
    });
  }, [policyBundle.rules, ruleFilter]);

  const activeGrants = (policyBundle.active_grants ?? []).filter((g) => g.module_id === 'app_usage');
  const todayStr = localTodayYYYYMMDD();

  const filteredApps = useMemo(() => {
    const q = appSearch.trim().toLowerCase();
    return apps
      .filter((a) => showSystemApps || !a.is_system_app)
      .filter(
        (a) =>
          !q ||
          a.display_name.toLowerCase().includes(q) ||
          a.package_id.toLowerCase().includes(q),
      )
      .sort((a, b) => (a.display_name || a.package_id).localeCompare(b.display_name || b.package_id));
  }, [apps, appSearch, showSystemApps]);

  const openCreateRule = () => {
    setEditingRule(null);
    setRuleType('blocklist');
    setTargetMode('packages');
    setSelectedPackages(apps[0] ? [apps[0].package_id] : []);
    setSelectedAppGroupId(appGroups[0]?.id ?? '');
    setManualPkgInput('');
    setAppSearch('');
    setShowSystemApps(false);
    setRuleLabel('');
    setRulePriority('100');
    setAction('hard_block');
    setBypassQuotas(true);
    setUseTimeWindow(false);
    setScheduleDays(ALL_WEEKDAYS);
    setStartLocalTime('22:00');
    setEndLocalTime('07:00');
    setIsTemporary(false);
    setEffectiveFrom(localTodayYYYYMMDD(0));
    setEffectiveTo(localTodayYYYYMMDD(0));
    setQuotaMode('shared');
    setWeekdayMin('60');
    setWeekendMin('90');
    setWarnThreshSec('300, 60');
    setMaxSessionMin('30');
    setCooldownMin('10');
    setRuleFormError(null);
    setRuleDialogOpen(true);
  };

  const openEditRule = (rule: PolicyRule) => {
    setEditingRule(rule);
    const rt = (['allowlist', 'blocklist', 'daily_quota', 'session_limit'].includes(rule.rule_type)
      ? rule.rule_type
      : 'blocklist') as AppUsageRuleType;
    setRuleType(rt);

    const parsedTarget = parseRuleTarget(rule.payload);
    if (parsedTarget?.type === 'global') {
      setTargetMode('global');
      setSelectedPackages([]);
    } else if (parsedTarget?.type === 'app_group') {
      setTargetMode('app_group');
      setSelectedAppGroupId(parsedTarget.value);
      setSelectedPackages([]);
    } else if (parsedTarget?.type === 'packages') {
      setTargetMode('packages');
      setSelectedPackages(parsedTarget.packages ?? []);
    } else if (parsedTarget?.type === 'package') {
      setTargetMode('packages');
      setSelectedPackages([parsedTarget.value]);
    } else {
      setTargetMode('packages');
      setSelectedPackages([]);
    }
    setManualPkgInput('');
    setAppSearch('');
    setShowSystemApps(false);

    const p = rule.payload;
    const initialLabel =
      (typeof p['label'] === 'string' && p['label'].trim()) ||
      (typeof p['reason'] === 'string' && p['reason'].trim()) ||
      '';
    setRuleLabel(initialLabel);
    setRulePriority(String(rule.priority ?? 100));

    const act = String(p['action'] ?? 'hard_block').toLowerCase();
    setAction(act === 'warn' || act === 'soft_block' ? act : 'hard_block');
    setBypassQuotas(p['bypass_quotas'] !== false);

    const tw = parseTimeWindow(p);
    setScheduleDays(tw?.daysOfWeek ?? ALL_WEEKDAYS);
    setUseTimeWindow(Boolean(tw?.hasTimeWindow));
    setStartLocalTime(tw?.startLocalTime ?? '22:00');
    setEndLocalTime(tw?.endLocalTime ?? '07:00');

    const dr = parseEffectiveDateRange(p);
    const hasTemp = Boolean(dr?.effectiveFrom || dr?.effectiveTo);
    setIsTemporary(hasTemp);
    setEffectiveFrom(dr?.effectiveFrom ?? '');
    setEffectiveTo(dr?.effectiveTo ?? '');

    const qm = String(p['quota_mode'] ?? 'shared').toLowerCase();
    setQuotaMode(qm === 'per_app' ? 'per_app' : 'shared');
    const secToMinStr = (sec: number): string => {
      const mins = sec / 60;
      return Number.isInteger(mins) ? String(mins) : String(Number(mins.toFixed(2)));
    };
    const limits = resolveDailyQuotaLimits(p);
    setWeekdayMin(limits ? secToMinStr(limits.weekdaySec) : '60');
    setWeekendMin(limits ? secToMinStr(limits.weekendSec) : '90');
    setWarnThreshSec(
      Array.isArray(p['warn_thresholds_sec'])
        ? (p['warn_thresholds_sec'] as number[]).join(', ')
        : '300, 60',
    );
    setMaxSessionMin(
      typeof p['max_continuous_sec'] === 'number'
        ? secToMinStr(p['max_continuous_sec'] as number)
        : '30',
    );
    setCooldownMin(
      typeof p['cooldown_sec'] === 'number'
        ? secToMinStr(p['cooldown_sec'] as number)
        : '10',
    );

    setRuleFormError(null);
    setRuleDialogOpen(true);
  };

  const handleRuleTypeChange = (nextType: AppUsageRuleType) => {
    setRuleType(nextType);
    if (!editingRule) {
      if (nextType === 'allowlist' && rulePriority === '100') {
        setRulePriority('200');
      } else if (nextType !== 'allowlist' && rulePriority === '200') {
        setRulePriority('100');
      }
    }
    if (nextType === 'blocklist' && action === 'warn') {
      setAction('hard_block');
    }
  };

  const toggleScheduleDay = (iso: number) => {
    setScheduleDays((prev) =>
      prev.includes(iso) ? prev.filter((d) => d !== iso) : [...prev, iso].sort((a, b) => a - b),
    );
  };

  const togglePackageSelection = (pkg: string) => {
    setSelectedPackages((prev) =>
      prev.includes(pkg) ? prev.filter((p) => p !== pkg) : [...prev, pkg],
    );
  };

  const handleAddManualPackage = () => {
    const parts = manualPkgInput
      .split(/[\s,]+/)
      .map((s) => s.trim())
      .filter(Boolean);
    if (parts.length === 0) return;
    setSelectedPackages((prev) => {
      const next = new Set(prev);
      for (const p of parts) next.add(p);
      return [...next];
    });
    setManualPkgInput('');
  };

  const buildRulePayload = (): Record<string, unknown> | null => {
    let target: Record<string, unknown>;
    if (targetMode === 'global') {
      target = { type: 'global', value: '*' };
    } else if (targetMode === 'app_group') {
      const agId = selectedAppGroupId.trim();
      if (!agId) {
        setRuleFormError('Please select an App Group.');
        return null;
      }
      target = { type: 'app_group', value: agId };
    } else {
      const pendingManual = manualPkgInput
        .split(/[\s,]+/)
        .map((s) => s.trim())
        .filter(Boolean);
      const cleanPkgs = [...new Set([...selectedPackages.map((p) => p.trim()).filter(Boolean), ...pendingManual])];
      if (pendingManual.length > 0) {
        setSelectedPackages(cleanPkgs);
        setManualPkgInput('');
      }
      if (cleanPkgs.length === 0) {
        setRuleFormError('Select at least one app (or add a package ID manually).');
        return null;
      }
      target = { type: 'packages', packages: cleanPkgs };
    }

    if (scheduleDays.length === 0) {
      setRuleFormError('Select at least one active day of the week (Mon–Sun).');
      return null;
    }

    const commonFields: Record<string, unknown> = {
      target,
      days_of_week: scheduleDays,
    };

    if (ruleLabel.trim()) {
      commonFields['label'] = ruleLabel.trim();
    }

    if (isTemporary) {
      const from = effectiveFrom.trim();
      const to = effectiveTo.trim();
      if (!from && !to) {
        setRuleFormError('Temporary rules require a start date, an end date, or both.');
        return null;
      }
      if (from && to && from > to) {
        setRuleFormError('Effective start date must be on or before end date.');
        return null;
      }
      if (from) commonFields['effective_from'] = from;
      if (to) commonFields['effective_to'] = to;
    }

    const thresholds: number[] = [];
    if (ruleType === 'daily_quota' || ruleType === 'session_limit') {
      const rawTokens = warnThreshSec
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);
      if (rawTokens.length > 10) {
        setRuleFormError('Warning thresholds may contain at most 10 values.');
        return null;
      }
      for (const tok of rawTokens) {
        const n = Number(tok);
        if (!Number.isFinite(n) || !Number.isInteger(n) || n < 1 || n > 86400) {
          setRuleFormError(`Invalid warning threshold "${tok}". Use integers between 1 and 86400 seconds.`);
          return null;
        }
        thresholds.push(n);
      }
    }

    switch (ruleType) {
      case 'allowlist': {
        if (useTimeWindow) {
          if (!/^\d{2}:\d{2}$/.test(startLocalTime) || !/^\d{2}:\d{2}$/.test(endLocalTime)) {
            setRuleFormError('Start and end times must use HH:MM format.');
            return null;
          }
          if (startLocalTime === endLocalTime) {
            setRuleFormError('Start and end times must differ.');
            return null;
          }
          commonFields['start_local_time'] = startLocalTime;
          commonFields['end_local_time'] = endLocalTime;
        }
        return {
          ...commonFields,
          bypass_quotas: bypassQuotas,
        };
      }
      case 'blocklist': {
        if (useTimeWindow) {
          if (!/^\d{2}:\d{2}$/.test(startLocalTime) || !/^\d{2}:\d{2}$/.test(endLocalTime)) {
            setRuleFormError('Start and end times must use HH:MM format.');
            return null;
          }
          if (startLocalTime === endLocalTime) {
            setRuleFormError('Start and end times must differ.');
            return null;
          }
          commonFields['start_local_time'] = startLocalTime;
          commonFields['end_local_time'] = endLocalTime;
        }
        return {
          ...commonFields,
          action: action === 'warn' ? 'hard_block' : action,
        };
      }
      case 'daily_quota': {
        const wdSec = Math.round(Number(weekdayMin) * 60);
        const weSec = Math.round(Number(weekendMin) * 60);
        if (!Number.isFinite(wdSec) || wdSec < 0 || wdSec > 86400 || !Number.isFinite(weSec) || weSec < 0 || weSec > 86400) {
          setRuleFormError('Daily limits must be between 0 and 1440 minutes (0–86400 sec).');
          return null;
        }
        if (wdSec === 0 && weSec === 0) {
          setRuleFormError('At least one of weekday or weekend daily limit must be greater than 0.');
          return null;
        }
        return {
          ...commonFields,
          quota_mode: quotaMode,
          weekday_limit_sec: wdSec,
          weekend_limit_sec: weSec,
          warn_thresholds_sec: thresholds,
          action,
        };
      }
      case 'session_limit': {
        const maxSec = Math.round(Number(maxSessionMin) * 60);
        const cdSec = Math.round(Number(cooldownMin || '0') * 60);
        if (!Number.isFinite(maxSec) || maxSec < 1 || maxSec > 86400) {
          setRuleFormError('Max continuous session must be between 1 and 1440 minutes.');
          return null;
        }
        if (!Number.isFinite(cdSec) || cdSec < 0 || cdSec > 86400) {
          setRuleFormError('Cooldown must be between 0 and 1440 minutes.');
          return null;
        }
        return {
          ...commonFields,
          max_continuous_sec: maxSec,
          cooldown_sec: cdSec,
          warn_thresholds_sec: thresholds,
          action,
        };
      }
    }
  };

  const handleSaveRule = async (e: React.FormEvent) => {
    e.preventDefault();
    setRuleFormError(null);
    const payload = buildRulePayload();
    if (!payload) return;

    const parsedPriority = Number(rulePriority.trim());
    if (!rulePriority.trim() || !Number.isFinite(parsedPriority) || !Number.isInteger(parsedPriority) || parsedPriority < 1 || parsedPriority > 1000) {
      setRuleFormError('Priority must be an integer between 1 and 1000.');
      return;
    }

    setSavingRule(true);
    setConflictBanner(null);
    try {
      const priority = parsedPriority;
      const concurrency = {
        ifMatch: policyEtag || undefined,
        expectedPolicyVersion: policyBundle.policy_version,
      };
      if (editingRule) {
        await client.updatePolicyRule(
          deviceId,
          editingRule.rule_id || editingRule.id,
          {
            module_id: 'app_usage',
            rule_type: ruleType,
            schema_version: 1,
            enabled: editingRule.enabled,
            priority,
            payload,
          },
          concurrency,
        );
        showSnackbar({ message: 'Policy rule updated.' });
      } else {
        await client.createPolicyRule(
          deviceId,
          {
            module_id: 'app_usage',
            rule_type: ruleType,
            schema_version: 1,
            enabled: true,
            priority,
            payload,
          },
          concurrency,
        );
        showSnackbar({ message: 'Policy rule created.' });
      }
      await onPolicyMutated();
      setRuleDialogOpen(false);
    } catch (err) {
      if (isYueGuardApiError(err) && err.status === 409) {
        const msg = `Conflict (409): ${err.message}`;
        setRuleFormError(msg);
        setConflictBanner(msg);
      } else {
        setRuleFormError(err instanceof Error ? err.message : 'Failed to save rule.');
      }
    } finally {
      setSavingRule(false);
    }
  };

  const handleToggleRule = async (rule: PolicyRule, nextEnabled: boolean) => {
    setConflictBanner(null);
    try {
      await client.updatePolicyRule(
        deviceId,
        rule.rule_id || rule.id,
        {
          module_id: rule.module_id,
          rule_type: rule.rule_type,
          schema_version: rule.schema_version,
          enabled: nextEnabled,
          priority: rule.priority,
          payload: rule.payload,
        },
        {
          ifMatch: policyEtag || undefined,
          expectedPolicyVersion: policyBundle.policy_version,
        },
      );
      await onPolicyMutated();
    } catch (err) {
      const msg = isYueGuardApiError(err)
        ? `${err.code} (${err.status}): ${err.message}`
        : 'Failed to toggle rule.';
      if (isYueGuardApiError(err) && err.status === 409) {
        setConflictBanner(msg);
      }
      showSnackbar({ message: msg, tone: 'error' });
    }
  };

  const handleDeleteRule = async (rule: PolicyRule) => {
    setConflictBanner(null);
    try {
      await client.deletePolicyRule(deviceId, rule.rule_id || rule.id, {
        ifMatch: policyEtag || undefined,
        expectedPolicyVersion: policyBundle.policy_version,
      });
      showSnackbar({ message: 'Policy rule deleted.' });
      await onPolicyMutated();
    } catch (err) {
      const msg = isYueGuardApiError(err)
        ? `${err.code} (${err.status}): ${err.message}`
        : err instanceof Error
          ? err.message
          : 'Failed to delete rule.';
      if (isYueGuardApiError(err) && err.status === 409) {
        setConflictBanner(msg);
      }
      showSnackbar({ message: msg, tone: 'error' });
    }
  };

  const openAppGroupDialog = (group?: AppGroup) => {
    setEditingGroup(group ?? null);
    setAgName(group?.name ?? '');
    setAgPackagesText((group?.packages ?? []).join('\n'));
    setGroupDialogOpen(true);
  };

  const handleSaveAppGroup = async (e: React.FormEvent) => {
    e.preventDefault();
    const name = agName.trim();
    if (!name) return;
    const packages = agPackagesText
      .split(/[\n,]/)
      .map((p) => p.trim())
      .filter(Boolean);
    setSavingGroup(true);
    try {
      if (editingGroup) {
        await client.updateAppGroup(groupId, editingGroup.id, { name, packages });
        showSnackbar({ message: `Updated App Group "${name}".` });
      } else {
        await client.createAppGroup(groupId, { name, packages });
        showSnackbar({ message: `Created App Group "${name}".` });
      }
      await loadInventoryAndGroups();
      await onPolicyMutated();
      setGroupDialogOpen(false);
    } catch (err) {
      showSnackbar({
        message: err instanceof Error ? err.message : 'Failed to save App Group.',
        tone: 'error',
      });
    } finally {
      setSavingGroup(false);
    }
  };

  const handleDeleteAppGroup = async (ag: AppGroup) => {
    try {
      await client.deleteAppGroup(groupId, ag.id);
      showSnackbar({ message: `Deleted App Group "${ag.name}".` });
      await loadInventoryAndGroups();
      await onPolicyMutated();
    } catch (err) {
      showSnackbar({
        message: err instanceof Error ? err.message : 'Failed to delete App Group.',
        tone: 'error',
      });
    }
  };

  const handleCreateGrant = async (e: React.FormEvent) => {
    e.preventDefault();
    const mins = Number(grantMinutes);
    if (!Number.isFinite(mins) || mins < 1) return;
    setSavingGrant(true);
    try {
      await client.createGrant(deviceId, {
        module_id: 'app_usage',
        grant_type: 'extra_time',
        duration_sec: Math.round(mins * 60),
        override_hard_block: grantOverrideHard,
        payload: { package_id: grantPackage.trim() || '*' },
      });
      showSnackbar({ message: `Granted ${mins}m extra time.` });
      await onPolicyMutated();
      setGrantDialogOpen(false);
    } catch (err) {
      showSnackbar({
        message: err instanceof Error ? err.message : 'Failed to create temporary grant.',
        tone: 'error',
      });
    } finally {
      setSavingGrant(false);
    }
  };

  const handleDeleteGrant = async (grantId: string) => {
    try {
      await client.deleteGrant(deviceId, grantId);
      showSnackbar({ message: 'Revoked temporary grant.' });
      await onPolicyMutated();
    } catch (err) {
      showSnackbar({
        message: err instanceof Error ? err.message : 'Failed to revoke grant.',
        tone: 'error',
      });
    }
  };

  const handleGenerateOfflineCode = async () => {
    setGeneratingOffline(true);
    try {
      const res = await client.generateOfflineUnlockCode(deviceId, offlineBucket);
      setOfflineResult(res);
      setNowTick(Date.now());
    } catch (err) {
      showSnackbar({
        message: err instanceof Error ? err.message : 'Failed to generate offline unlock code.',
        tone: 'error',
      });
    } finally {
      setGeneratingOffline(false);
    }
  };

  const copyOfflineCode = async () => {
    if (!offlineResult) return;
    try {
      await navigator.clipboard?.writeText(offlineResult.code);
      showSnackbar({ message: 'Copied 8-digit offline unlock code.' });
    } catch {
      showSnackbar({ message: `Offline code: ${offlineResult.code}` });
    }
  };

  return (
    <div className="yg-stack-md">
      {conflictBanner && (
        <M3Banner
          tone="error"
          title="Policy Conflict Detected"
          message={conflictBanner}
          actions={
            <M3Button
              variant="text"
              size="sm"
              onClick={() => {
                setConflictBanner(null);
                void onPolicyMutated();
              }}
            >
              Reload Policy
            </M3Button>
          }
          onDismiss={() => setConflictBanner(null)}
        />
      )}

      {/* Rules Section */}
      <M3Card variant="outlined" padding="md" className="yg-stack-sm">
        <div className="yg-row-between yg-wrap-gap">
          <div>
            <h3 className="m3-type-title-medium">
              Control Rules (Policy v{policyBundle.policy_version})
            </h3>
            <p className="m3-type-body-small yg-muted">
              Priority allowlists &amp; blocklists (higher priority wins), temporary date rules, multi-app selection, and per-app or shared daily quotas.
            </p>
          </div>
          <div className="yg-row-gap yg-wrap-gap">
            <M3Button
              variant="tonal"
              size="sm"
              leadingIcon="key"
              onClick={() => {
                setOfflineResult(null);
                setOfflineDialogOpen(true);
              }}
            >
              Offline Unlock Code
            </M3Button>
            <M3Button
              variant="filled"
              size="sm"
              leadingIcon="add"
              onClick={openCreateRule}
            >
              Add Rule
            </M3Button>
          </div>
        </div>

        {policyBundle.rules.filter((r) => r.module_id === 'app_usage').length > 0 && (
          <div className="yg-chip-wrap">
            {([
              ['all', 'All'],
              ['blocklist', 'Blocklist'],
              ['allowlist', 'Allowlist'],
              ['daily_quota', 'Daily Quota'],
              ['session_limit', 'Session Limit'],
            ] as const).map(([val, lbl]) => (
              <M3Chip
                key={val}
                variant="filter"
                label={lbl}
                selected={ruleFilter === val}
                onClick={() => setRuleFilter(val)}
              />
            ))}
          </div>
        )}

        {appUsageRules.length === 0 ? (
          <p className="m3-type-body-small yg-muted">
            No matching rules configured yet. Click &ldquo;Add Rule&rdquo; to create an allowlist, blocklist, daily quota, or session limit.
          </p>
        ) : (
          <M3List divided ariaLabel="App usage policy rules">
            {appUsageRules.map((rule) => {
              const rid = rule.rule_id || rule.id;
              const dr = parseEffectiveDateRange(rule.payload);
              const dateStatus = dr ? getRuleDateStatus(dr, todayStr) : 'permanent';
              const dateRangeText = dr && (dr.effectiveFrom || dr.effectiveTo)
                ? `${dr.effectiveFrom ?? '…'} ~ ${dr.effectiveTo ?? '…'}`
                : null;
              return (
                <M3ListItem
                  key={rid}
                  overline={
                    <span className="yg-rule-badges">
                      <span className={rulePillClass(rule.rule_type)}>
                        {formatRuleTypeLabel(rule.rule_type)}
                      </span>
                      <span className="yg-rule-pill yg-rule-pill--neutral">
                        Priority {rule.priority}
                      </span>
                      {dateRangeText && (
                        <span className="yg-rule-pill yg-rule-pill--neutral">
                          Temp: {dateRangeText}
                          {dateStatus === 'upcoming' ? ' (Upcoming)' : dateStatus === 'expired' ? ' (Expired)' : ''}
                        </span>
                      )}
                      {!rule.enabled && (
                        <span className="yg-rule-pill yg-rule-pill--neutral">Disabled</span>
                      )}
                    </span>
                  }
                  headline={
                    <span className="yg-break">
                      {summarizeRule(rule, appNameByPkg, groupNameById)}
                    </span>
                  }
                  supportingText={`ID ${rid}`}
                  trailing={
                    <div className="yg-row-gap yg-nowrap">
                      <M3Switch
                        checked={rule.enabled}
                        onChange={(checked) => void handleToggleRule(rule, checked)}
                        ariaLabel={`Toggle rule ${rid}`}
                      />
                      <M3IconButton
                        icon="edit"
                        ariaLabel={`Edit rule ${rid}`}
                        onClick={() => openEditRule(rule)}
                      />
                      <M3IconButton
                        icon="delete"
                        ariaLabel={`Delete rule ${rid}`}
                        onClick={() => void handleDeleteRule(rule)}
                      />
                    </div>
                  }
                />
              );
            })}
          </M3List>
        )}
      </M3Card>

      {/* Active Temporary Grants */}
      <M3Card variant="outlined" padding="md" className="yg-stack-sm">
        <div className="yg-row-between yg-wrap-gap">
          <h3 className="m3-type-title-medium">Temporary Grants</h3>
          <M3Button
            variant="tonal"
            size="sm"
            leadingIcon="lock_open"
            onClick={() => setGrantDialogOpen(true)}
          >
            Grant Extra Time
          </M3Button>
        </div>
        {activeGrants.length === 0 ? (
          <p className="m3-type-body-small yg-muted">No active temporary grants.</p>
        ) : (
          <M3List divided ariaLabel="Temporary grants">
            {activeGrants.map((g) => {
              const gid = g.grant_id || g.id;
              const parsed = parseRuleTarget(g.payload ?? {});
              let grantTargetLabel = 'All Apps';
              if (parsed?.type === 'package') {
                grantTargetLabel = appNameByPkg.get(parsed.value) ?? parsed.value;
              } else if (parsed?.type === 'packages') {
                const pkgs = parsed.packages ?? [];
                const names = pkgs.slice(0, 3).map((p) => appNameByPkg.get(p) ?? p);
                grantTargetLabel = pkgs.length > 3 ? `${names.join(', ')} +${pkgs.length - 3}` : (names.join(', ') || 'All Apps');
              } else if (parsed?.type === 'app_group') {
                grantTargetLabel = `Group: ${groupNameById.get(parsed.value) ?? parsed.value}`;
              }
              return (
                <M3ListItem
                  key={gid}
                  headline={<span className="yg-break">{grantTargetLabel}</span>}
                  supportingText={`Expires ${formatDateTime(g.expires_at)}${g.override_hard_block ? ' · Overrides hard block' : ''}`}
                  trailing={
                    <M3Button
                      variant="text"
                      tone="error"
                      size="sm"
                      onClick={() => void handleDeleteGrant(gid)}
                    >
                      Revoke
                    </M3Button>
                  }
                />
              );
            })}
          </M3List>
        )}
      </M3Card>

      {/* App Groups + App Inventory */}
      <div className="yg-two-col-grid">
        <M3Card variant="outlined" padding="md" className="yg-stack-sm">
          <div className="yg-row-between yg-wrap-gap">
            <h3 className="m3-type-title-medium">Reusable App Groups</h3>
            <M3Button
              variant="outlined"
              size="sm"
              leadingIcon="add"
              onClick={() => openAppGroupDialog()}
            >
              New Group
            </M3Button>
          </div>
          {appGroups.length === 0 ? (
            <p className="m3-type-body-small yg-muted">
              Optional reusable collections of apps. You can also multi-select apps directly inside any rule.
            </p>
          ) : (
            <M3List divided ariaLabel="App groups">
              {appGroups.map((ag) => (
                <M3ListItem
                  key={ag.id}
                  headline={<span className="yg-break">{ag.name}</span>}
                  supportingText={
                    <span className="yg-break">
                      {ag.packages.length > 0
                        ? ag.packages.map((p) => appNameByPkg.get(p) ?? p).join(', ')
                        : 'No packages'}
                    </span>
                  }
                  trailing={
                    <div className="yg-row-gap">
                      <M3IconButton
                        icon="edit"
                        ariaLabel={`Edit group ${ag.name}`}
                        onClick={() => openAppGroupDialog(ag)}
                      />
                      <M3IconButton
                        icon="delete"
                        ariaLabel={`Delete group ${ag.name}`}
                        onClick={() => void handleDeleteAppGroup(ag)}
                      />
                    </div>
                  }
                />
              ))}
            </M3List>
          )}
        </M3Card>

        <M3Card variant="outlined" padding="md" className="yg-stack-sm">
          <h3 className="m3-type-title-medium">Installed Apps ({apps.length})</h3>
          {apps.length === 0 ? (
            <p className="m3-type-body-small yg-muted">
              No apps synced from this device yet. Connect the device to sync installed apps.
            </p>
          ) : (
            <div className="yg-stack-xs">
              {apps.map((app) => (
                <div key={app.package_id} className="yg-inventory-row">
                  <div className="yg-minw0">
                    <div className="m3-type-body-medium yg-break">{app.display_name}</div>
                    <div className="m3-type-body-small yg-muted yg-break">{app.package_id}</div>
                  </div>
                  {app.is_system_app && (
                    <span className="yg-rule-pill yg-rule-pill--neutral">System</span>
                  )}
                </div>
              ))}
            </div>
          )}
        </M3Card>
      </div>

      {/* Add / Edit Rule Dialog */}
      <M3Dialog
        open={ruleDialogOpen}
        onClose={() => setRuleDialogOpen(false)}
        title={editingRule ? 'Edit Control Rule' : 'Create Control Rule'}
        icon="tune"
        size="md"
      >
        <form className="yg-stack-md" onSubmit={handleSaveRule}>
          {ruleFormError && <M3Banner tone="error" message={ruleFormError} />}

          <div className="yg-form-grid-2">
            <M3Select
              label="Rule Type"
              value={ruleType}
              onChange={(v) => handleRuleTypeChange(v as AppUsageRuleType)}
              options={[
                { value: 'blocklist', label: 'Blocklist (Blacklist)' },
                { value: 'allowlist', label: 'Allowlist (Whitelist)' },
                { value: 'daily_quota', label: 'Daily Quota' },
                { value: 'session_limit', label: 'Session Limit & Cooldown' },
              ]}
            />
            <M3TextField
              label="Rule Name / Note (optional)"
              value={ruleLabel}
              onChange={setRuleLabel}
              placeholder={
                ruleType === 'blocklist'
                  ? 'Bedtime / Exam Week'
                  : ruleType === 'allowlist'
                    ? 'Study Apps / Weekend Bonus'
                    : 'Game Time Cap'
              }
            />
          </div>

          {/* Target Section (Multi-app / All Apps / App Group — NO Category) */}
          <div className="yg-rule-section">
            <div className="yg-row-between yg-wrap-gap">
              <span className="m3-type-label-large">Target Apps</span>
              <M3SegmentedButton<EditorTargetMode>
                ariaLabel="Target scope"
                value={targetMode}
                onChange={(v) => {
                  setTargetMode(v);
                  if (v === 'app_group' && !selectedAppGroupId && appGroups[0]) {
                    setSelectedAppGroupId(appGroups[0].id);
                  }
                }}
                options={[
                  { value: 'packages', label: 'Select Apps' },
                  { value: 'global', label: 'All Apps' },
                  ...(appGroups.length > 0 || targetMode === 'app_group'
                    ? [{ value: 'app_group' as const, label: 'App Group' }]
                    : []),
                ]}
              />
            </div>

            {targetMode === 'global' && (
              <p className="m3-type-body-small yg-muted">
                Applies to all apps on the device (except mandatory OS system apps).
              </p>
            )}

            {targetMode === 'app_group' && (
              <M3Select
                label="App Group"
                value={selectedAppGroupId}
                onChange={setSelectedAppGroupId}
                options={[
                  ...appGroups.map((ag) => ({
                    value: ag.id,
                    label: `${ag.name} (${ag.packages.length} apps)`,
                  })),
                  ...(selectedAppGroupId && !appGroups.some((ag) => ag.id === selectedAppGroupId)
                    ? [{ value: selectedAppGroupId, label: `${selectedAppGroupId} (missing group)` }]
                    : []),
                ]}
              />
            )}

            {targetMode === 'packages' && (
              <div className="yg-stack-xs">
                {selectedPackages.length > 0 && (
                  <div className="yg-chip-wrap">
                    {selectedPackages.map((pkg) => (
                      <M3Chip
                        key={pkg}
                        variant="input"
                        label={appNameByPkg.get(pkg) ?? pkg}
                        title={pkg}
                        onRemove={() => togglePackageSelection(pkg)}
                      />
                    ))}
                  </div>
                )}

                {apps.length > 0 && (
                  <>
                    <div className="yg-row-between yg-wrap-gap">
                      <div className="yg-flex-1">
                        <M3TextField
                          label="Search Installed Apps"
                          value={appSearch}
                          onChange={setAppSearch}
                          placeholder="Filter by app name or package ID"
                        />
                      </div>
                      {apps.some((a) => a.is_system_app) && (
                        <M3Chip
                          variant="filter"
                          label="System Apps"
                          selected={showSystemApps}
                          onClick={() => setShowSystemApps((prev) => !prev)}
                        />
                      )}
                    </div>
                    <div className="yg-app-picker-list" role="group" aria-label="Installed apps multi-select">
                      {filteredApps.length === 0 ? (
                        <div className="yg-app-picker-item">
                          <span className="m3-type-body-small yg-muted">No matching installed apps.</span>
                        </div>
                      ) : (
                        filteredApps.map((app) => (
                          <div key={app.package_id} className="yg-app-picker-item">
                            <M3Checkbox
                              checked={selectedPackages.includes(app.package_id)}
                              onChange={() => togglePackageSelection(app.package_id)}
                              label={
                                <span>
                                  <span className="m3-type-body-medium">{app.display_name}</span>{' '}
                                  <span className="m3-type-body-small yg-muted">{app.package_id}</span>
                                </span>
                              }
                            />
                          </div>
                        ))
                      )}
                    </div>
                  </>
                )}

                <div className="yg-row-gap yg-align-end">
                  <div className="yg-flex-1">
                    <M3TextField
                      label="Add Package ID Manually"
                      value={manualPkgInput}
                      onChange={setManualPkgInput}
                      placeholder="com.tencent.mm, com.ss.android.ugc.aweme"
                    />
                  </div>
                  <M3Button
                    type="button"
                    variant="tonal"
                    size="sm"
                    onClick={handleAddManualPackage}
                  >
                    Add
                  </M3Button>
                </div>
              </div>
            )}
          </div>

          {/* Allowlist / Blocklist Priority + Schedule */}
          {(ruleType === 'allowlist' || ruleType === 'blocklist') && (
            <div className="yg-rule-section">
              <div className="yg-form-grid-2">
                <M3TextField
                  label="Priority (Higher Wins)"
                  type="number"
                  min={1}
                  max={1000}
                  value={rulePriority}
                  onChange={setRulePriority}
                  supportingText="Allowlist beats Blocklist when Allowlist priority > Blocklist priority."
                  required
                />
                {ruleType === 'blocklist' ? (
                  <M3Select
                    label="Block Action"
                    value={action === 'warn' ? 'hard_block' : action}
                    onChange={(v) => setAction(v as 'soft_block' | 'hard_block')}
                    options={[
                      { value: 'hard_block', label: 'Hard Block (Requires Unlock)' },
                      { value: 'soft_block', label: 'Soft Block (Bypass Alerts Guardian)' },
                    ]}
                  />
                ) : (
                  <M3Switch
                    checked={bypassQuotas}
                    onChange={setBypassQuotas}
                    label="Bypass Daily & Session Quotas"
                    supportingText="Turn off to carve out an allowed time window while still enforcing quotas."
                  />
                )}
              </div>

              <div className="yg-chip-wrap">
                <span className="m3-type-label-small yg-muted">Quick Priority:</span>
                {[50, 100, 200, 500].map((val) => (
                  <M3Chip
                    key={val}
                    variant="filter"
                    label={String(val)}
                    selected={rulePriority === String(val)}
                    onClick={() => setRulePriority(String(val))}
                  />
                ))}
              </div>

              <M3Divider />

              <div className="yg-row-between yg-wrap-gap">
                <span className="m3-type-label-medium">Time Schedule</span>
                <M3SegmentedButton<'all_day' | 'window'>
                  ariaLabel="Time schedule mode"
                  value={useTimeWindow ? 'window' : 'all_day'}
                  onChange={(v) => setUseTimeWindow(v === 'window')}
                  options={[
                    { value: 'all_day', label: 'All Day' },
                    { value: 'window', label: 'Time Window' },
                  ]}
                />
              </div>

              {useTimeWindow && (
                <div className="yg-stack-xs">
                  <div className="yg-form-grid-2">
                    <M3TextField
                      label="Start Time (HH:MM)"
                      type="time"
                      value={startLocalTime}
                      onChange={setStartLocalTime}
                      required
                    />
                    <M3TextField
                      label="End Time (HH:MM)"
                      type={endLocalTime === '24:00' ? 'text' : 'time'}
                      value={endLocalTime}
                      onChange={setEndLocalTime}
                      supportingText="Overnight wrap (e.g. 22:00 → 07:00) or 24:00 supported"
                      required
                    />
                  </div>
                  <div className="yg-row-gap">
                    <M3Button
                      type="button"
                      variant="text"
                      size="sm"
                      onClick={() => setEndLocalTime(endLocalTime === '24:00' ? '23:59' : '24:00')}
                    >
                      {endLocalTime === '24:00' ? 'Use standard time picker' : 'End at Midnight (24:00)'}
                    </M3Button>
                  </div>
                </div>
              )}

              <div className="yg-stack-xs">
                <div className="yg-row-between yg-wrap-gap">
                  <span className="m3-type-label-medium">Days of Week</span>
                  <div className="yg-row-gap">
                    <M3Button type="button" variant="text" size="sm" onClick={() => setScheduleDays(ALL_WEEKDAYS)}>
                      Every day
                    </M3Button>
                    <M3Button type="button" variant="text" size="sm" onClick={() => setScheduleDays([1, 2, 3, 4, 5])}>
                      Weekdays
                    </M3Button>
                    <M3Button type="button" variant="text" size="sm" onClick={() => setScheduleDays([6, 7])}>
                      Weekend
                    </M3Button>
                  </div>
                </div>
                <div className="yg-chip-wrap">
                  {ISO_WEEKDAYS.map((day) => (
                    <M3Chip
                      key={day.iso}
                      variant="filter"
                      label={day.label}
                      selected={scheduleDays.includes(day.iso)}
                      onClick={() => toggleScheduleDay(day.iso)}
                    />
                  ))}
                </div>
              </div>
            </div>
          )}

          {/* Daily Quota Fields */}
          {ruleType === 'daily_quota' && (
            <div className="yg-rule-section">
              <div className="yg-row-between yg-wrap-gap">
                <span className="m3-type-label-large">Quota Scope</span>
                <M3SegmentedButton<QuotaMode>
                  ariaLabel="Quota accounting mode"
                  value={quotaMode}
                  onChange={setQuotaMode}
                  options={[
                    { value: 'shared', label: 'Shared Pool' },
                    { value: 'per_app', label: 'Per App' },
                  ]}
                />
              </div>
              <p className="m3-type-body-small yg-muted">
                {quotaMode === 'shared'
                  ? 'Shared Pool: usage across all selected apps counts toward one combined quota. Exhausting ANY matching quota blocks the app.'
                  : 'Per App: each selected app gets its own independent daily limit. Exhausting ANY matching quota blocks the app.'}
              </p>

              <div className="yg-form-grid-2">
                <M3TextField
                  label="Weekday Limit (minutes)"
                  type="number"
                  min={0}
                  max={1440}
                  value={weekdayMin}
                  onChange={setWeekdayMin}
                  required
                />
                <M3TextField
                  label="Weekend Limit (minutes)"
                  type="number"
                  min={0}
                  max={1440}
                  value={weekendMin}
                  onChange={setWeekendMin}
                  required
                />
              </div>

              <div className="yg-form-grid-2">
                <M3TextField
                  label="Warn Thresholds (seconds)"
                  value={warnThreshSec}
                  onChange={setWarnThreshSec}
                  placeholder="300, 60"
                />
                <M3Select
                  label="Action When Exhausted"
                  value={action}
                  onChange={(v) => setAction(v as 'warn' | 'soft_block' | 'hard_block')}
                  options={[
                    { value: 'hard_block', label: 'Hard Block (Requires Unlock)' },
                    { value: 'soft_block', label: 'Soft Block (Bypass Alerts Guardian)' },
                    { value: 'warn', label: 'Warn Only' },
                  ]}
                />
              </div>

              <div className="yg-stack-xs">
                <span className="m3-type-label-medium">Active Days of Week</span>
                <div className="yg-chip-wrap">
                  {ISO_WEEKDAYS.map((day) => (
                    <M3Chip
                      key={day.iso}
                      variant="filter"
                      label={day.label}
                      selected={scheduleDays.includes(day.iso)}
                      onClick={() => toggleScheduleDay(day.iso)}
                    />
                  ))}
                </div>
              </div>
            </div>
          )}

          {/* Session Limit Fields */}
          {ruleType === 'session_limit' && (
            <div className="yg-rule-section">
              <div className="yg-form-grid-2">
                <M3TextField
                  label="Max Continuous Session (minutes)"
                  type="number"
                  min={1}
                  max={1440}
                  value={maxSessionMin}
                  onChange={setMaxSessionMin}
                  required
                />
                <M3TextField
                  label="Cooldown (minutes)"
                  type="number"
                  min={0}
                  max={1440}
                  value={cooldownMin}
                  onChange={setCooldownMin}
                />
              </div>
              <div className="yg-form-grid-2">
                <M3TextField
                  label="Warn Thresholds (seconds)"
                  value={warnThreshSec}
                  onChange={setWarnThreshSec}
                />
                <M3Select
                  label="Action When Exceeded"
                  value={action}
                  onChange={(v) => setAction(v as 'warn' | 'soft_block' | 'hard_block')}
                  options={[
                    { value: 'hard_block', label: 'Hard Block (Requires Unlock)' },
                    { value: 'soft_block', label: 'Soft Block (Bypass Alerts Guardian)' },
                    { value: 'warn', label: 'Warn Only' },
                  ]}
                />
              </div>
              <div className="yg-stack-xs">
                <span className="m3-type-label-medium">Active Days of Week</span>
                <div className="yg-chip-wrap">
                  {ISO_WEEKDAYS.map((day) => (
                    <M3Chip
                      key={day.iso}
                      variant="filter"
                      label={day.label}
                      selected={scheduleDays.includes(day.iso)}
                      onClick={() => toggleScheduleDay(day.iso)}
                    />
                  ))}
                </div>
              </div>
            </div>
          )}

          {/* Temporary Effective Date Range (ALL rule types) */}
          <div className="yg-rule-section">
            <M3Switch
              checked={isTemporary}
              onChange={(checked) => {
                setIsTemporary(checked);
                if (checked && !effectiveFrom && !effectiveTo) {
                  setEffectiveFrom(localTodayYYYYMMDD(0));
                  setEffectiveTo(localTodayYYYYMMDD(0));
                }
              }}
              label="Temporary Rule (Effective Date Range)"
              supportingText="Restrict this rule to specific local calendar dates (inclusive)."
            />
            {isTemporary && (
              <>
                <div className="yg-chip-wrap">
                  <M3Chip
                    variant="assist"
                    label="Today Only"
                    onClick={() => {
                      const t = localTodayYYYYMMDD(0);
                      setEffectiveFrom(t);
                      setEffectiveTo(t);
                    }}
                  />
                  <M3Chip
                    variant="assist"
                    label="Next 3 Days"
                    onClick={() => {
                      setEffectiveFrom(localTodayYYYYMMDD(0));
                      setEffectiveTo(localTodayYYYYMMDD(2));
                    }}
                  />
                  <M3Chip
                    variant="assist"
                    label="Next 7 Days"
                    onClick={() => {
                      setEffectiveFrom(localTodayYYYYMMDD(0));
                      setEffectiveTo(localTodayYYYYMMDD(6));
                    }}
                  />
                </div>
                <div className="yg-form-grid-2">
                  <M3TextField
                    label="Effective From (optional)"
                    type="date"
                    value={effectiveFrom}
                    onChange={setEffectiveFrom}
                  />
                  <M3TextField
                    label="Effective To (optional)"
                    type="date"
                    value={effectiveTo}
                    onChange={setEffectiveTo}
                  />
                </div>
              </>
            )}
          </div>

          <div className="yg-row-end yg-row-gap yg-wrap-gap">
            <M3Button variant="text" onClick={() => setRuleDialogOpen(false)}>
              Cancel
            </M3Button>
            <M3Button type="submit" variant="filled" loading={savingRule}>
              {editingRule ? 'Save Changes' : 'Create Rule'}
            </M3Button>
          </div>
        </form>
      </M3Dialog>

      {/* App Group Dialog */}
      <M3Dialog
        open={groupDialogOpen}
        onClose={() => setGroupDialogOpen(false)}
        title={editingGroup ? 'Edit App Group' : 'Create App Group'}
        icon="apps"
        size="sm"
      >
        <form className="yg-stack-md" onSubmit={handleSaveAppGroup}>
          <M3TextField
            label="Group Name"
            value={agName}
            onChange={setAgName}
            placeholder="Games"
            required
          />
          <M3TextField
            label="Packages (one per line or comma-separated)"
            value={agPackagesText}
            onChange={setAgPackagesText}
            multiline
            rows={4}
            placeholder="com.demo.game&#10;com.example.arcade"
          />
          <div className="yg-row-end yg-row-gap yg-wrap-gap">
            <M3Button variant="text" onClick={() => setGroupDialogOpen(false)}>
              Cancel
            </M3Button>
            <M3Button type="submit" variant="filled" loading={savingGroup}>
              Save Group
            </M3Button>
          </div>
        </form>
      </M3Dialog>

      {/* Temporary Grant Dialog */}
      <M3Dialog
        open={grantDialogOpen}
        onClose={() => setGrantDialogOpen(false)}
        title="Grant Temporary Extra Time"
        icon="lock_open"
        size="sm"
      >
        <form className="yg-stack-md" onSubmit={handleCreateGrant}>
          <M3TextField
            label="Target Package ID (or * for all)"
            value={grantPackage}
            onChange={setGrantPackage}
            placeholder="com.demo.game"
            required
          />
          <M3TextField
            label="Duration (minutes)"
            type="number"
            min={1}
            max={1440}
            value={grantMinutes}
            onChange={setGrantMinutes}
            required
          />
          <M3Switch
            checked={grantOverrideHard}
            onChange={setGrantOverrideHard}
            label="Override Hard Block"
            supportingText="Allow access even when a hard-block blocklist rule is active."
          />
          <div className="yg-row-end yg-row-gap yg-wrap-gap">
            <M3Button variant="text" onClick={() => setGrantDialogOpen(false)}>
              Cancel
            </M3Button>
            <M3Button type="submit" variant="filled" loading={savingGrant}>
              Grant Time
            </M3Button>
          </div>
        </form>
      </M3Dialog>

      {/* 8-Digit Offline HMAC Unlock Code Dialog */}
      <M3Dialog
        open={offlineDialogOpen}
        onClose={() => setOfflineDialogOpen(false)}
        title="Generate 8-Digit Offline Unlock Code"
        description="Single-use HMAC-SHA256 code verifiable on the guarded device with zero network connectivity."
        icon="key"
        size="sm"
      >
        <div className="yg-stack-md">
          <M3SegmentedButton<'15' | '30' | '60'>
            ariaLabel="Unlock duration bucket"
            value={String(offlineBucket) as '15' | '30' | '60'}
            onChange={(v) => setOfflineBucket(Number(v) as OfflineUnlockDurationBucket)}
            options={[
              { value: '15', label: '15 min' },
              { value: '30', label: '30 min' },
              { value: '60', label: '60 min' },
            ]}
          />
          <M3Button
            variant="filled"
            leadingIcon="key"
            loading={generatingOffline}
            fullWidth
            onClick={() => void handleGenerateOfflineCode()}
          >
            Generate Code
          </M3Button>

          {offlineResult && (
            <>
              <M3Divider />
              <div className="yg-code-hero">
                <div className="m3-type-label-medium yg-muted">
                  Valid for {offlineResult.duration_bucket_min} min unlock
                </div>
                <div className="yg-mono-code" data-testid="offline-unlock-code">
                  {offlineResult.code}
                </div>
                <div className="m3-type-body-small yg-muted">
                  Window expires in {formatRelativeCountdown(offlineResult.valid_until, nowTick)}
                </div>
                <M3Button
                  variant="tonal"
                  size="sm"
                  leadingIcon="content_copy"
                  onClick={() => void copyOfflineCode()}
                >
                  Copy Code
                </M3Button>
              </div>
            </>
          )}
        </div>
      </M3Dialog>
    </div>
  );
}
