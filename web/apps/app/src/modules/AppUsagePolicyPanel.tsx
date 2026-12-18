import React, { useCallback, useEffect, useRef, useState } from 'react';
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
import { STANDARD_APP_CATEGORIES, parseRuleTarget, type RuleTargetType } from '../guarded/evaluator.ts';
import { formatDateTime, formatDurationSec, formatRelativeCountdown } from '../utils/format.ts';

type AppUsageRuleType =
  | 'daily_quota'
  | 'session_limit'
  | 'schedule_block'
  | 'app_block'
  | 'whitelist';

const ISO_WEEKDAYS: readonly { iso: number; label: string }[] = [
  { iso: 1, label: 'Mon' },
  { iso: 2, label: 'Tue' },
  { iso: 3, label: 'Wed' },
  { iso: 4, label: 'Thu' },
  { iso: 5, label: 'Fri' },
  { iso: 6, label: 'Sat' },
  { iso: 7, label: 'Sun' },
];

export interface AppUsagePolicyPanelProps {
  client: YueGuardApiClient;
  deviceId: string;
  groupId: string;
  policyBundle: PolicyBundle;
  policyEtag: string;
  onPolicyMutated: () => Promise<void>;
}

function summarizeRule(rule: PolicyRule): string {
  const target = parseRuleTarget(rule.payload);
  const targetStr = target ? `${target.type}: ${target.value}` : 'unknown target';
  const p = rule.payload;
  switch (rule.rule_type) {
    case 'daily_quota': {
      const wd = typeof p['weekday_limit_sec'] === 'number' ? p['weekday_limit_sec'] : 0;
      const we = typeof p['weekend_limit_sec'] === 'number' ? p['weekend_limit_sec'] : wd;
      return `${targetStr} · Weekday ${formatDurationSec(wd)} / Weekend ${formatDurationSec(we)} · ${String(p['action'] ?? 'hard_block')}`;
    }
    case 'session_limit': {
      const max = typeof p['max_continuous_sec'] === 'number' ? p['max_continuous_sec'] : 0;
      const cd = typeof p['cooldown_sec'] === 'number' ? p['cooldown_sec'] : 0;
      return `${targetStr} · Max ${formatDurationSec(max)}${cd > 0 ? ` / Cooldown ${formatDurationSec(cd)}` : ''} · ${String(p['action'] ?? 'hard_block')}`;
    }
    case 'schedule_block': {
      const start = String(p['start_local_time'] ?? '22:00');
      const end = String(p['end_local_time'] ?? '07:00');
      const days = Array.isArray(p['days_of_week']) ? (p['days_of_week'] as number[]).join(',') : '';
      return `${targetStr} · ${start}–${end} (days ${days}) · ${String(p['action'] ?? 'hard_block')}`;
    }
    case 'app_block':
      return `${targetStr} · ${String(p['action'] ?? 'hard_block')}${p['reason'] ? ` (${String(p['reason'])})` : ''}`;
    case 'whitelist':
      return `${targetStr} · Always Allowed`;
    default:
      return targetStr;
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

  // Rule dialog state
  const [ruleDialogOpen, setRuleDialogOpen] = useState(false);
  const [editingRule, setEditingRule] = useState<PolicyRule | null>(null);
  const [ruleType, setRuleType] = useState<AppUsageRuleType>('daily_quota');
  const [targetType, setTargetType] = useState<RuleTargetType>('package');
  const [targetValue, setTargetValue] = useState('com.demo.game');
  const [action, setAction] = useState<'warn' | 'soft_block' | 'hard_block'>('hard_block');
  const [weekdayMin, setWeekdayMin] = useState('60');
  const [weekendMin, setWeekendMin] = useState('90');
  const [warnThreshSec, setWarnThreshSec] = useState('300, 60');
  const [maxSessionMin, setMaxSessionMin] = useState('30');
  const [cooldownMin, setCooldownMin] = useState('10');
  const [scheduleDays, setScheduleDays] = useState<number[]>([1, 2, 3, 4, 5, 6, 7]);
  const [startLocalTime, setStartLocalTime] = useState('22:00');
  const [endLocalTime, setEndLocalTime] = useState('07:00');
  const [ruleLabelOrReason, setRuleLabelOrReason] = useState('');
  const [rulePriority, setRulePriority] = useState('100');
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

  const appUsageRules = policyBundle.rules.filter((r) => r.module_id === 'app_usage');
  const activeGrants = (policyBundle.active_grants ?? []).filter((g) => g.module_id === 'app_usage');

  const openCreateRule = () => {
    setEditingRule(null);
    setRuleType('daily_quota');
    setTargetType('package');
    setTargetValue(apps[0]?.package_id ?? 'com.demo.game');
    setAction('hard_block');
    setWeekdayMin('60');
    setWeekendMin('90');
    setWarnThreshSec('300, 60');
    setMaxSessionMin('30');
    setCooldownMin('10');
    setScheduleDays([1, 2, 3, 4, 5, 6, 7]);
    setStartLocalTime('22:00');
    setEndLocalTime('07:00');
    setRuleLabelOrReason('');
    setRulePriority('100');
    setRuleFormError(null);
    setRuleDialogOpen(true);
  };

  const openEditRule = (rule: PolicyRule) => {
    setEditingRule(rule);
    const rt = (rule.rule_type as AppUsageRuleType) || 'daily_quota';
    setRuleType(rt);
    const parsedTarget = parseRuleTarget(rule.payload);
    setTargetType(parsedTarget?.type ?? 'package');
    setTargetValue(parsedTarget?.value ?? 'com.demo.game');
    const act = String(rule.payload['action'] ?? 'hard_block').toLowerCase();
    setAction(act === 'warn' || act === 'soft_block' ? act : 'hard_block');
    if (typeof rule.payload['weekday_limit_sec'] === 'number') {
      setWeekdayMin(String(Math.round((rule.payload['weekday_limit_sec'] as number) / 60)));
    }
    if (typeof rule.payload['weekend_limit_sec'] === 'number') {
      setWeekendMin(String(Math.round((rule.payload['weekend_limit_sec'] as number) / 60)));
    }
    if (Array.isArray(rule.payload['warn_thresholds_sec'])) {
      setWarnThreshSec((rule.payload['warn_thresholds_sec'] as number[]).join(', '));
    }
    if (typeof rule.payload['max_continuous_sec'] === 'number') {
      setMaxSessionMin(String(Math.round((rule.payload['max_continuous_sec'] as number) / 60)));
    }
    if (typeof rule.payload['cooldown_sec'] === 'number') {
      setCooldownMin(String(Math.round((rule.payload['cooldown_sec'] as number) / 60)));
    }
    if (Array.isArray(rule.payload['days_of_week'])) {
      setScheduleDays(rule.payload['days_of_week'] as number[]);
    }
    if (typeof rule.payload['start_local_time'] === 'string') {
      setStartLocalTime(rule.payload['start_local_time'] as string);
    }
    if (typeof rule.payload['end_local_time'] === 'string') {
      setEndLocalTime(rule.payload['end_local_time'] as string);
    }
    setRuleLabelOrReason(
      String(rule.payload['label'] ?? rule.payload['reason'] ?? ''),
    );
    setRulePriority(String(rule.priority ?? 100));
    setRuleFormError(null);
    setRuleDialogOpen(true);
  };

  const handleRuleTypeChange = (nextType: AppUsageRuleType) => {
    setRuleType(nextType);
    if (nextType === 'whitelist') {
      setTargetType('package');
    } else if (nextType === 'app_block' && targetType === 'global') {
      setTargetType('package');
    }
    if ((nextType === 'schedule_block' || nextType === 'app_block') && action === 'warn') {
      setAction('hard_block');
    }
  };

  const toggleScheduleDay = (iso: number) => {
    setScheduleDays((prev) =>
      prev.includes(iso) ? prev.filter((d) => d !== iso) : [...prev, iso].sort((a, b) => a - b),
    );
  };

  const buildRulePayload = (): Record<string, unknown> | null => {
    const cleanTargetVal = targetType === 'global' ? '*' : targetValue.trim();
    if (targetType !== 'global' && !cleanTargetVal) {
      setRuleFormError('Please specify a target value (package ID, app group ID, or category).');
      return null;
    }
    if (ruleType === 'whitelist' && targetType !== 'package') {
      setRuleFormError('Whitelist rules must target a specific package ID.');
      return null;
    }
    if (ruleType === 'app_block' && targetType === 'global') {
      setRuleFormError('App Block rules cannot use a global target.');
      return null;
    }

    const target = { type: targetType, value: cleanTargetVal };
    const thresholds = warnThreshSec
      .split(',')
      .map((s) => Number(s.trim()))
      .filter((n) => Number.isFinite(n) && n >= 1 && n <= 86400)
      .map((n) => Math.floor(n));

    switch (ruleType) {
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
          target,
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
          target,
          max_continuous_sec: maxSec,
          cooldown_sec: cdSec,
          warn_thresholds_sec: thresholds,
          action,
        };
      }
      case 'schedule_block': {
        if (scheduleDays.length === 0) {
          setRuleFormError('Select at least one day of the week (Mon–Sun).');
          return null;
        }
        if (!/^\d{2}:\d{2}$/.test(startLocalTime) || !/^\d{2}:\d{2}$/.test(endLocalTime)) {
          setRuleFormError('Start and end times must use HH:MM format.');
          return null;
        }
        if (startLocalTime === endLocalTime) {
          setRuleFormError('Start and end times cannot be identical.');
          return null;
        }
        return {
          target,
          days_of_week: scheduleDays,
          start_local_time: startLocalTime,
          end_local_time: endLocalTime,
          action: action === 'warn' ? 'hard_block' : action,
          label: ruleLabelOrReason.trim() || undefined,
        };
      }
      case 'app_block':
        return {
          target,
          action: action === 'warn' ? 'hard_block' : action,
          reason: ruleLabelOrReason.trim() || undefined,
        };
      case 'whitelist':
        return {
          target: { type: 'package', value: cleanTargetVal },
          always_allowed: true,
          reason: ruleLabelOrReason.trim() || undefined,
        };
    }
  };

  const handleSaveRule = async (e: React.FormEvent) => {
    e.preventDefault();
    setRuleFormError(null);
    const payload = buildRulePayload();
    if (!payload) return;

    setSavingRule(true);
    setConflictBanner(null);
    try {
      const priority = Math.max(1, Math.min(1000, Number(rulePriority) || 100));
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

  const handleChangeAppCategory = async (packageId: string, category: string) => {
    try {
      await client.setDeviceAppCategory(deviceId, packageId, category);
      setApps((prev) =>
        prev.map((a) => (a.package_id === packageId ? { ...a, category } : a)),
      );
      showSnackbar({ message: `Updated category for ${packageId} to ${category}.` });
    } catch (err) {
      showSnackbar({
        message: err instanceof Error ? err.message : 'Failed to update app category.',
        tone: 'error',
      });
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
        // CRITICAL: Always pass BOTH name and full packages on PUT!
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
              App Usage Rules (Policy v{policyBundle.policy_version})
            </h3>
            <p className="m3-type-body-small yg-muted">
              Manage daily quotas, session limits, overnight schedules, app blocks, and whitelists.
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

        {appUsageRules.length === 0 ? (
          <p className="m3-type-body-small yg-muted">
            No app usage rules configured yet. Click &ldquo;Add Rule&rdquo; to create a quota, schedule, or block.
          </p>
        ) : (
          <M3List divided ariaLabel="App usage policy rules">
            {appUsageRules.map((rule) => {
              const rid = rule.rule_id || rule.id;
              return (
                <M3ListItem
                  key={rid}
                  overline={rule.rule_type.replace('_', ' ').toUpperCase()}
                  headline={<span className="yg-break">{summarizeRule(rule)}</span>}
                  supportingText={`Priority ${rule.priority} · ID ${rid}`}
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
              const pkg = String(g.payload?.['package_id'] ?? '*');
              return (
                <M3ListItem
                  key={gid}
                  headline={<span className="yg-break">{pkg === '*' ? 'All Apps' : pkg}</span>}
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
            <h3 className="m3-type-title-medium">App Groups</h3>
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
              Group multiple packages (e.g., Games) to share one quota or schedule rule.
            </p>
          ) : (
            <M3List divided ariaLabel="App groups">
              {appGroups.map((ag) => (
                <M3ListItem
                  key={ag.id}
                  headline={<span className="yg-break">{ag.name}</span>}
                  supportingText={
                    <span className="yg-break">
                      {ag.packages.length > 0 ? ag.packages.join(', ') : 'No packages'}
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
          <h3 className="m3-type-title-medium">Installed App Inventory</h3>
          {apps.length === 0 ? (
            <p className="m3-type-body-small yg-muted">
              No apps synced from this device yet. Connect the device to sync installed apps.
            </p>
          ) : (
            <div className="yg-stack-sm">
              {apps.map((app) => (
                <div key={app.package_id} className="yg-inventory-row">
                  <div className="yg-minw0">
                    <div className="m3-type-body-medium yg-break">{app.display_name}</div>
                    <div className="m3-type-body-small yg-muted yg-break">{app.package_id}</div>
                  </div>
                  <div className="yg-category-select">
                    <M3Select
                      label="Category"
                      value={app.category}
                      onChange={(cat) => void handleChangeAppCategory(app.package_id, cat)}
                      options={STANDARD_APP_CATEGORIES.map((c) => ({ value: c, label: c }))}
                    />
                  </div>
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
        title={editingRule ? 'Edit Policy Rule' : 'Create App Usage Rule'}
        icon="tune"
        size="md"
      >
        <form className="yg-stack-md" onSubmit={handleSaveRule}>
          {ruleFormError && <M3Banner tone="error" message={ruleFormError} />}

          <M3Select
            label="Rule Type"
            value={ruleType}
            onChange={(v) => handleRuleTypeChange(v as AppUsageRuleType)}
            disabled={Boolean(editingRule)}
            options={[
              { value: 'daily_quota', label: 'Daily Quota (Weekday / Weekend)' },
              { value: 'session_limit', label: 'Session Limit & Cooldown' },
              { value: 'schedule_block', label: 'Schedule / Bedtime Block' },
              { value: 'app_block', label: 'App Block' },
              { value: 'whitelist', label: 'Whitelist (Always Allowed)' },
            ]}
          />

          <div className="yg-form-grid-2">
            <M3Select
              label="Target Scope"
              value={targetType}
              onChange={(v) => {
                const next = v as RuleTargetType;
                setTargetType(next);
                if (next === 'global') setTargetValue('*');
                else if (next === 'category') setTargetValue('games');
                else if (next === 'app_group') setTargetValue(appGroups[0]?.id ?? '');
                else setTargetValue(apps[0]?.package_id ?? 'com.demo.game');
              }}
              options={[
                { value: 'package', label: 'Package ID' },
                ...(ruleType !== 'whitelist'
                  ? [
                      { value: 'app_group', label: 'App Group' },
                      { value: 'category', label: 'Category' },
                    ]
                  : []),
                ...(ruleType !== 'whitelist' && ruleType !== 'app_block'
                  ? [{ value: 'global', label: 'All Apps (Global)' }]
                  : []),
              ]}
            />
            {targetType === 'category' ? (
              <M3Select
                label="Category"
                value={targetValue}
                onChange={setTargetValue}
                options={STANDARD_APP_CATEGORIES.map((c) => ({ value: c, label: c }))}
              />
            ) : targetType === 'app_group' && appGroups.length > 0 ? (
              <M3Select
                label="App Group"
                value={targetValue}
                onChange={setTargetValue}
                options={appGroups.map((ag) => ({ value: ag.id, label: ag.name }))}
              />
            ) : (
              <M3TextField
                label={targetType === 'global' ? 'Target' : 'Target Value'}
                value={targetType === 'global' ? '*' : targetValue}
                onChange={setTargetValue}
                disabled={targetType === 'global'}
                placeholder="com.demo.game"
                required
              />
            )}
          </div>

          {ruleType === 'daily_quota' && (
            <>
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
              <M3TextField
                label="Warn Thresholds (seconds, comma-separated)"
                value={warnThreshSec}
                onChange={setWarnThreshSec}
                placeholder="300, 60"
              />
            </>
          )}

          {ruleType === 'session_limit' && (
            <>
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
              <M3TextField
                label="Warn Thresholds (seconds, comma-separated)"
                value={warnThreshSec}
                onChange={setWarnThreshSec}
              />
            </>
          )}

          {ruleType === 'schedule_block' && (
            <>
              <div className="yg-stack-xs">
                <span className="m3-type-label-medium">Days of Week (ISO Mon–Sun)</span>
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
                  type="time"
                  value={endLocalTime}
                  onChange={setEndLocalTime}
                  supportingText="Overnight wrap (e.g. 22:00 → 07:00) supported"
                  required
                />
              </div>
            </>
          )}

          {ruleType !== 'whitelist' && (
            <M3Select
              label="Enforcement Action"
              value={action}
              onChange={(v) => setAction(v as 'warn' | 'soft_block' | 'hard_block')}
              options={[
                { value: 'hard_block', label: 'Hard Block (Requires Unlock)' },
                { value: 'soft_block', label: 'Soft Block (Bypass Alerts Guardian)' },
                ...(ruleType === 'daily_quota' || ruleType === 'session_limit'
                  ? [{ value: 'warn', label: 'Warn Only' }]
                  : []),
              ]}
            />
          )}

          <div className="yg-form-grid-2">
            <M3TextField
              label={ruleType === 'schedule_block' ? 'Schedule Label' : 'Reason (optional)'}
              value={ruleLabelOrReason}
              onChange={setRuleLabelOrReason}
              placeholder={ruleType === 'schedule_block' ? 'Bedtime' : 'Study hours'}
            />
            <M3TextField
              label="Priority"
              type="number"
              min={1}
              max={1000}
              value={rulePriority}
              onChange={setRulePriority}
            />
          </div>

          <div className="yg-row-end yg-row-gap yg-wrap-gap">
            <M3Button variant="text" onClick={() => setRuleDialogOpen(false)}>
              Cancel
            </M3Button>
            <M3Button type="submit" variant="filled" loading={savingRule}>
              {editingRule ? 'Save Rule' : 'Create Rule'}
            </M3Button>
          </div>
        </form>
      </M3Dialog>

      {/* App Group Dialog */}
      <M3Dialog
        open={groupDialogOpen}
        onClose={() => setGroupDialogOpen(false)}
        title={editingGroup ? 'Edit App Group' : 'Create App Group'}
        icon="category"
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
            supportingText="Allow access even when an app_block rule is active."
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
