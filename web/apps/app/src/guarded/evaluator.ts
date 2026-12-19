import type { AppGroup, PolicyBundle, PolicyRule, TemporaryGrant } from '@yueguard/api-client';

// Pure-TS 7-Tier `app_usage` Local Policy Evaluator mirroring backend/internal/modules/appusage/eval/{rules,evaluator}.go.

export type EnforcementDecisionKind = 'ALLOW' | 'WARN' | 'SOFT_BLOCK' | 'HARD_BLOCK';

export type RuleTargetType = 'package' | 'packages' | 'app_group' | 'global';

export type QuotaMode = 'shared' | 'per_app';

export type AppUsageRuleType = 'allowlist' | 'blocklist' | 'daily_quota' | 'session_limit';

export interface ParsedRuleTarget {
  type: RuleTargetType;
  value: string;
  packages?: string[];
}

export interface EffectiveDateRange {
  effectiveFrom?: string; // YYYY-MM-DD (inclusive local date)
  effectiveTo?: string; // YYYY-MM-DD (inclusive local date)
}

export interface ParsedTimeWindow {
  daysOfWeek: number[]; // ISO 1=Mon..7=Sun, sorted & deduplicated
  hasTimeWindow: boolean;
  startLocalTime?: string;
  endLocalTime?: string;
  startMin: number;
  endMin: number;
}

export interface EvaluationInput {
  packageId: string;
  nowUtcMs?: number;
  serverSkewMs?: number;
  timezoneOffsetMin: number;
  usedTodayByPackageSec?: Record<string, number>;
  usedTodayTotalSec?: number;
  continuousSessionSec?: number;
  cooldownUntilByRuleMs?: Record<string, number>;
  firedWarnings?: Record<string, boolean>;
  appGroups?: readonly AppGroup[];
  extraLocalGrants?: readonly TemporaryGrant[];
  systemMandatoryWhitelist?: readonly string[];
}

export interface EvaluationResult {
  decision: EnforcementDecisionKind;
  tier: number;
  ruleId: string;
  ruleType: string;
  reason: string;
  remainingSec: number;
  warnThresholdSec: number;
  nextDeadlineSec: number;
  cooldownSec?: number;
  matchedGrantId?: string;
  warningKey?: string;
}

export const DEFAULT_SYSTEM_MANDATORY_WHITELIST: readonly string[] = [
  'com.yueguard.android',
  'com.android.systemui',
  'com.android.emergency',
  'com.android.dialer',
  'com.google.android.dialer',
  'com.android.phone',
  'com.android.launcher',
  'com.android.launcher3',
  'com.google.android.apps.nexuslauncher',
] as const;

const ALL_ISO_WEEKDAYS: readonly number[] = [1, 2, 3, 4, 5, 6, 7];

function decisionRank(d: EnforcementDecisionKind): number {
  switch (d) {
    case 'HARD_BLOCK':
      return 3;
    case 'SOFT_BLOCK':
      return 2;
    case 'WARN':
      return 1;
    default:
      return 0;
  }
}

function scopeRank(t: RuleTargetType): number {
  switch (t) {
    case 'package':
    case 'packages':
      return 3;
    case 'app_group':
      return 2;
    default:
      return 1;
  }
}

function normalizeAction(raw: unknown, fallback: EnforcementDecisionKind = 'HARD_BLOCK'): EnforcementDecisionKind {
  if (typeof raw !== 'string') return fallback;
  const s = raw.trim().toLowerCase();
  if (s === 'hard_block') return 'HARD_BLOCK';
  if (s === 'soft_block') return 'SOFT_BLOCK';
  if (s === 'warn') return 'WARN';
  return fallback;
}

function sanitizePackages(raw: unknown): string[] | null {
  if (!Array.isArray(raw)) return null;
  if (raw.length > 500) return null;
  const out: string[] = [];
  const seen = new Set<string>();
  for (const item of raw) {
    if (typeof item !== 'string') return null;
    const trimmed = item.trim();
    if (!trimmed) continue;
    if (trimmed.length > 255 || /\s/.test(trimmed)) return null;
    if (!seen.has(trimmed)) {
      seen.add(trimmed);
      out.push(trimmed);
    }
  }
  return out;
}

function normalizeCandidateTarget(t: ParsedRuleTarget): ParsedRuleTarget | null {
  const type = t.type;
  const val = t.value.trim();
  if (type === 'global') {
    if (val === '' || val === '*' || val.toLowerCase() === 'global') {
      return { type: 'global', value: '*' };
    }
    return null;
  }
  if (type === 'package') {
    if (!val || val.length > 255 || /\s/.test(val)) return null;
    return { type: 'package', value: val };
  }
  if (type === 'packages') {
    if (!t.packages || t.packages.length === 0) return null;
    return { type: 'packages', value: '', packages: t.packages };
  }
  if (type === 'app_group') {
    if (!val || val.length > 255) return null;
    return { type: 'app_group', value: val, packages: t.packages };
  }
  return null;
}

function targetsEquivalent(a: ParsedRuleTarget, b: ParsedRuleTarget): boolean {
  if (a.type !== b.type || a.value !== b.value) return false;
  if (a.type === 'packages' || (a.type === 'app_group' && (a.packages?.length ?? 0) > 0 && (b.packages?.length ?? 0) > 0)) {
    const pa = [...(a.packages ?? [])].sort();
    const pb = [...(b.packages ?? [])].sort();
    if (pa.length !== pb.length) return false;
    return pa.every((v, idx) => v === pb[idx]);
  }
  return true;
}

export function parseRuleTarget(payload: Record<string, unknown>): ParsedRuleTarget | null {
  const candidates: ParsedRuleTarget[] = [];

  // Category target is explicitly rejected.
  if ('category' in payload && payload['category'] !== null && payload['category'] !== undefined) {
    return null;
  }

  // 1. Nested `target`
  if ('target' in payload && payload['target'] !== null && payload['target'] !== undefined) {
    const rawTarget = payload['target'];
    if (typeof rawTarget === 'string') {
      const v = rawTarget.trim();
      if (!v) return null;
      if (v === '*' || v.toLowerCase() === 'global') {
        candidates.push({ type: 'global', value: '*' });
      } else {
        return null;
      }
    } else if (rawTarget && typeof rawTarget === 'object' && !Array.isArray(rawTarget)) {
      const obj = rawTarget as Record<string, unknown>;
      const rawType = typeof obj['type'] === 'string' ? obj['type'].trim().toLowerCase() : '';
      const rawVal = typeof obj['value'] === 'string' ? obj['value'].trim() : '';
      if (rawType !== 'global' && rawType !== 'package' && rawType !== 'packages' && rawType !== 'app_group') {
        return null;
      }
      let pkgs: string[] | undefined;
      if ('packages' in obj && obj['packages'] !== null && obj['packages'] !== undefined) {
        const clean = sanitizePackages(obj['packages']);
        if (clean === null) return null;
        pkgs = clean;
      }
      if ((!pkgs || pkgs.length === 0) && (rawType === 'packages' || rawType === 'app_group')) {
        if ('packages' in payload && payload['packages'] !== null && payload['packages'] !== undefined) {
          const clean = sanitizePackages(payload['packages']);
          if (clean === null) return null;
          pkgs = clean;
        }
      }
      const parsed = normalizeCandidateTarget({ type: rawType, value: rawVal, packages: pkgs });
      if (!parsed) return null;
      candidates.push(parsed);
    } else {
      return null;
    }
  }

  // 2. Flat `target_type` / `target_value` (or `target_id`)
  const hasFlatType = 'target_type' in payload && payload['target_type'] !== null && payload['target_type'] !== undefined;
  const hasFlatVal =
    ('target_value' in payload && payload['target_value'] !== null && payload['target_value'] !== undefined) ||
    ('target_id' in payload && payload['target_id'] !== null && payload['target_id'] !== undefined);
  if (hasFlatType || hasFlatVal) {
    if (!hasFlatType || typeof payload['target_type'] !== 'string') return null;
    const flatType = payload['target_type'].trim().toLowerCase();
    if (flatType !== 'global' && flatType !== 'package' && flatType !== 'packages' && flatType !== 'app_group') {
      return null;
    }
    const flatVal =
      typeof payload['target_value'] === 'string'
        ? payload['target_value'].trim()
        : typeof payload['target_id'] === 'string'
          ? payload['target_id'].trim()
          : '';
    let pkgs: string[] | undefined;
    if ('packages' in payload && payload['packages'] !== null && payload['packages'] !== undefined) {
      const clean = sanitizePackages(payload['packages']);
      if (clean === null) return null;
      pkgs = clean;
    }
    const parsed = normalizeCandidateTarget({ type: flatType, value: flatVal, packages: pkgs });
    if (!parsed) return null;
    candidates.push(parsed);
  }

  // 3. Shorthand fields (`package_id`, `app_group_id`, or standalone `packages`)
  const shorthandDefs: ReadonlyArray<{ key: string; type: RuleTargetType }> = [
    { key: 'package_id', type: 'package' },
    { key: 'app_group_id', type: 'app_group' },
  ];
  let shorthandCount = 0;
  for (const def of shorthandDefs) {
    if (!(def.key in payload) || payload[def.key] === null || payload[def.key] === undefined) {
      continue;
    }
    const raw = payload[def.key];
    if (typeof raw !== 'string') return null;
    const v = raw.trim();
    if (!v) return null;
    shorthandCount += 1;
    const parsed = normalizeCandidateTarget({ type: def.type, value: v });
    if (!parsed) return null;
    candidates.push(parsed);
  }
  if (candidates.length === 0 && 'packages' in payload && payload['packages'] !== null && payload['packages'] !== undefined) {
    const clean = sanitizePackages(payload['packages']);
    if (clean === null || clean.length === 0) return null;
    shorthandCount += 1;
    candidates.push({ type: 'packages', value: '', packages: clean });
  }
  if (shorthandCount > 1 || candidates.length === 0) {
    return null;
  }

  const normalized: ParsedRuleTarget = { ...candidates[0]! };
  for (let i = 1; i < candidates.length; i++) {
    const other = candidates[i]!;
    if (!targetsEquivalent(normalized, other)) return null;
    if ((!normalized.packages || normalized.packages.length === 0) && other.packages && other.packages.length > 0) {
      normalized.packages = other.packages;
    }
  }

  if (normalized.type === 'app_group' && (!normalized.packages || normalized.packages.length === 0)) {
    if ('packages' in payload && payload['packages'] !== null && payload['packages'] !== undefined) {
      const clean = sanitizePackages(payload['packages']);
      if (clean === null) return null;
      if (clean.length > 0) normalized.packages = clean;
    }
  }
  if (normalized.type !== 'app_group' && normalized.type !== 'packages') {
    if ('packages' in payload && payload['packages'] !== null && payload['packages'] !== undefined) {
      return null;
    }
  }

  return normalized;
}

export function isValidYYYYMMDD(raw: string): boolean {
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(raw);
  if (!m) return false;
  const y = Number(m[1]);
  const mo = Number(m[2]);
  const d = Number(m[3]);
  const dt = new Date(Date.UTC(y, mo - 1, d));
  return dt.getUTCFullYear() === y && dt.getUTCMonth() === mo - 1 && dt.getUTCDate() === d;
}

export function parseEffectiveDateRange(payload: Record<string, unknown>): EffectiveDateRange | null {
  let effectiveFrom: string | undefined;
  let effectiveTo: string | undefined;

  if ('effective_from' in payload && payload['effective_from'] !== null && payload['effective_from'] !== undefined) {
    if (typeof payload['effective_from'] !== 'string') return null;
    const s = payload['effective_from'].trim();
    if (s) {
      if (!isValidYYYYMMDD(s)) return null;
      effectiveFrom = s;
    }
  }
  if ('effective_to' in payload && payload['effective_to'] !== null && payload['effective_to'] !== undefined) {
    if (typeof payload['effective_to'] !== 'string') return null;
    const s = payload['effective_to'].trim();
    if (s) {
      if (!isValidYYYYMMDD(s)) return null;
      effectiveTo = s;
    }
  }
  if (effectiveFrom && effectiveTo && effectiveFrom > effectiveTo) {
    return null;
  }
  return { effectiveFrom, effectiveTo };
}

export function isDateInRange(localDate: string, dr: EffectiveDateRange): boolean {
  if (dr.effectiveFrom && localDate < dr.effectiveFrom) return false;
  if (dr.effectiveTo && localDate > dr.effectiveTo) return false;
  return true;
}

export function getRuleDateStatus(dr: EffectiveDateRange, todayDate: string): 'permanent' | 'active' | 'upcoming' | 'expired' {
  if (!dr.effectiveFrom && !dr.effectiveTo) return 'permanent';
  if (dr.effectiveFrom && todayDate < dr.effectiveFrom) return 'upcoming';
  if (dr.effectiveTo && todayDate > dr.effectiveTo) return 'expired';
  return 'active';
}

function parseOptionalDaysOfWeek(payload: Record<string, unknown>): number[] | null {
  if (!('days_of_week' in payload) || payload['days_of_week'] === null || payload['days_of_week'] === undefined) {
    return [...ALL_ISO_WEEKDAYS];
  }
  const raw = payload['days_of_week'];
  if (!Array.isArray(raw) || raw.length === 0) return null;
  const set = new Set<number>();
  for (const item of raw) {
    if (typeof item !== 'number' || !Number.isInteger(item) || item < 1 || item > 7) return null;
    set.add(item);
  }
  return [...set].sort((a, b) => a - b);
}

function parseHHMM(raw: unknown, allow2400: boolean): number | null {
  if (typeof raw !== 'string') return null;
  const m = /^(\d{2}):(\d{2})$/.exec(raw.trim());
  if (!m) return null;
  const hh = Number(m[1]);
  const mm = Number(m[2]);
  if (allow2400 && hh === 24 && mm === 0) return 1440;
  if (hh < 0 || hh > 23 || mm < 0 || mm > 59) return null;
  return hh * 60 + mm;
}

export function parseTimeWindow(payload: Record<string, unknown>): ParsedTimeWindow | null {
  const days = parseOptionalDaysOfWeek(payload);
  if (!days) return null;

  const rawStart = payload['start_local_time'];
  const rawEnd = payload['end_local_time'];
  const startStr =
    rawStart === undefined || rawStart === null
      ? ''
      : typeof rawStart === 'string'
        ? rawStart.trim()
        : null;
  const endStr =
    rawEnd === undefined || rawEnd === null
      ? ''
      : typeof rawEnd === 'string'
        ? rawEnd.trim()
        : null;

  if (startStr === null || endStr === null) return null;
  if (!startStr && !endStr) {
    return { daysOfWeek: days, hasTimeWindow: false, startMin: 0, endMin: 0 };
  }
  if (!startStr || !endStr) return null;

  const startMin = parseHHMM(startStr, false);
  const endMin = parseHHMM(endStr, true);
  if (startMin === null || endMin === null || startMin === endMin) return null;

  return {
    daysOfWeek: days,
    hasTimeWindow: true,
    startLocalTime: startStr,
    endLocalTime: endStr,
    startMin,
    endMin,
  };
}

function parseQuotaMode(raw: unknown): QuotaMode | null {
  if (raw === undefined || raw === null) return 'shared';
  if (typeof raw !== 'string') return null;
  const s = raw.trim().toLowerCase();
  if (s === '' || s === 'shared') return 'shared';
  if (s === 'per_app') return 'per_app';
  return null;
}

export function resolveDailyQuotaLimits(payload: Record<string, unknown>): { weekdaySec: number; weekendSec: number } | null {
  const weekday = toNumber(payload['weekday_limit_sec']);
  const weekend = toNumber(payload['weekend_limit_sec']);
  const fallbackLimit = toNumber(payload['daily_limit_sec']) ?? toNumber(payload['limit_sec']);
  const effWeekday = weekday ?? weekend ?? fallbackLimit;
  const effWeekend = weekend ?? weekday ?? fallbackLimit;
  if (effWeekday === null || effWeekend === null) return null;
  if (effWeekday < 0 || effWeekday > 86400 || effWeekend < 0 || effWeekend > 86400) return null;
  if (effWeekday === 0 && effWeekend === 0) return null;
  return { weekdaySec: effWeekday, weekendSec: effWeekend };
}

export function buildAppGroupMap(
  appGroups: readonly AppGroup[] | undefined,
  bundle: PolicyBundle | null | undefined,
): Map<string, Set<string>> {
  const map = new Map<string, Set<string>>();
  const addGroup = (key: string, pkgs: readonly string[]) => {
    if (!key) return;
    const set = map.get(key) ?? new Set<string>();
    for (const p of pkgs) {
      if (p.trim()) set.add(p.trim());
    }
    map.set(key, set);
  };

  if (appGroups) {
    for (const ag of appGroups) {
      addGroup(ag.id, ag.packages);
      if (ag.name) addGroup(ag.name, ag.packages);
    }
  }

  const extAppUsage = bundle?.extension_configs?.['app_usage'];
  if (extAppUsage && typeof extAppUsage === 'object') {
    const rawGroups = extAppUsage['app_groups'];
    if (Array.isArray(rawGroups)) {
      for (const item of rawGroups) {
        if (!item || typeof item !== 'object') continue;
        const g = item as Record<string, unknown>;
        const pkgs = Array.isArray(g['packages'])
          ? g['packages'].filter((x): x is string => typeof x === 'string')
          : [];
        if (typeof g['id'] === 'string') addGroup(g['id'], pkgs);
        if (typeof g['name'] === 'string') addGroup(g['name'], pkgs);
      }
    } else if (rawGroups && typeof rawGroups === 'object') {
      for (const [k, v] of Object.entries(rawGroups as Record<string, unknown>)) {
        if (Array.isArray(v)) {
          addGroup(
            k,
            v.filter((x): x is string => typeof x === 'string'),
          );
        }
      }
    }
  }

  return map;
}

export function targetMatchesApp(
  target: ParsedRuleTarget,
  packageId: string,
  groupMap: Map<string, Set<string>>,
): boolean {
  switch (target.type) {
    case 'global':
      return true;
    case 'package':
      return Boolean(packageId) && target.value === packageId;
    case 'packages':
      return Boolean(packageId) && Boolean(target.packages?.includes(packageId));
    case 'app_group': {
      if (!packageId) return false;
      if (target.packages && target.packages.includes(packageId)) return true;
      const members = groupMap.get(target.value);
      return Boolean(members?.has(packageId));
    }
  }
}

function grantMatchesApp(
  grant: TemporaryGrant,
  packageId: string,
  groupMap: Map<string, Set<string>>,
): boolean {
  if (grant.module_id !== 'app_usage') return false;
  const payload = grant.payload ?? {};
  if (Object.keys(payload).length === 0) return true;
  if ('category' in payload && payload['category'] !== null && payload['category'] !== undefined) {
    return false;
  }

  const hasStructuredTarget =
    ('target' in payload && payload['target'] !== null && payload['target'] !== undefined) ||
    ('target_type' in payload && payload['target_type'] !== null && payload['target_type'] !== undefined);
  if (hasStructuredTarget) {
    const parsed = parseRuleTarget(payload);
    if (!parsed) return false;
    return targetMatchesApp(parsed, packageId, groupMap);
  }
  if (
    ('target_value' in payload && payload['target_value'] !== null && payload['target_value'] !== undefined) ||
    ('target_id' in payload && payload['target_id'] !== null && payload['target_id'] !== undefined)
  ) {
    return false;
  }

  const rawPkg = payload['package_id'];
  const rawGrp = payload['app_group_id'];
  const rawPkgs = payload['packages'];
  const hasPackagesKey = 'packages' in payload && rawPkgs !== undefined && rawPkgs !== null;
  if (
    (rawPkg !== undefined && rawPkg !== null && typeof rawPkg !== 'string') ||
    (rawGrp !== undefined && rawGrp !== null && typeof rawGrp !== 'string') ||
    (hasPackagesKey && !Array.isArray(rawPkgs))
  ) {
    return false;
  }
  const pPkg = typeof rawPkg === 'string' ? rawPkg.trim() : '';
  const pGrp = typeof rawGrp === 'string' ? rawGrp.trim() : '';
  const pPkgs = hasPackagesKey ? sanitizePackages(rawPkgs) : null;
  if (hasPackagesKey && pPkgs === null) return false;

  if (!pPkg && !pGrp && !hasPackagesKey) return true;
  if (pPkg === '*') return true;
  if (pPkg) return pPkg === packageId;
  if (pGrp) {
    return targetMatchesApp({ type: 'app_group', value: pGrp, packages: pPkgs ?? undefined }, packageId, groupMap);
  }
  if (hasPackagesKey) {
    if (!pPkgs || pPkgs.length === 0) return false;
    return pPkgs.includes(packageId);
  }
  return false;
}

function toNumber(raw: unknown): number | null {
  if (typeof raw === 'number' && Number.isFinite(raw)) return raw;
  return null;
}

function parseThresholds(raw: unknown): number[] | null {
  if (raw === undefined || raw === null) return [];
  if (!Array.isArray(raw) || raw.length > 10) return null;
  const out: number[] = [];
  for (const v of raw) {
    if (typeof v !== 'number' || !Number.isFinite(v) || !Number.isInteger(v) || v < 1 || v > 86400) {
      return null;
    }
    out.push(v);
  }
  return out.sort((a, b) => a - b);
}

export function computeUsedTodayForTarget(
  target: ParsedRuleTarget,
  quotaMode: QuotaMode,
  packageId: string,
  usedByPkg: Record<string, number>,
  usedTotalSec: number,
  groupMap: Map<string, Set<string>>,
): number {
  const pkgUsed = usedByPkg[packageId] ?? 0;
  if (quotaMode === 'per_app' || target.type === 'package') {
    return pkgUsed;
  }

  switch (target.type) {
    case 'global': {
      let sum = 0;
      for (const v of Object.values(usedByPkg)) sum += v;
      return Math.max(sum, usedTotalSec, pkgUsed);
    }
    case 'packages': {
      const members = new Set<string>(target.packages ?? []);
      if (packageId) members.add(packageId);
      let sum = 0;
      for (const p of members) {
        sum += usedByPkg[p] ?? 0;
      }
      return sum;
    }
    case 'app_group': {
      const members = new Set<string>(target.packages ?? []);
      const groupMembers = groupMap.get(target.value);
      if (groupMembers) {
        for (const p of groupMembers) members.add(p);
      }
      if (packageId) members.add(packageId);
      let sum = 0;
      for (const p of members) {
        sum += usedByPkg[p] ?? 0;
      }
      return sum;
    }
  }
}

interface AccessCandidate {
  isBlock: boolean;
  bypassQuotas: boolean;
  decision: EnforcementDecisionKind;
  priority: number;
  scope: RuleTargetType;
  ruleId: string;
  ruleType: string;
  reason: string;
  endSec: number;
}

interface InactiveAccessWindow {
  isBlock: boolean;
  bypassQuotas: boolean;
  priority: number;
  nextStartSec: number;
}

interface Candidate {
  decision: EnforcementDecisionKind;
  scope: RuleTargetType;
  priority: number;
  ruleId: string;
  ruleType: string;
  reason: string;
  remainingSec: number;
  warnThresholdSec: number;
  cooldownSec?: number;
  warningKey?: string;
}

function compareRuleId(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function isBetterAccessCandidate(a: AccessCandidate, b: AccessCandidate): boolean {
  if (a.priority !== b.priority) return a.priority > b.priority;
  if (a.isBlock !== b.isBlock) return a.isBlock;
  if (a.isBlock) {
    const dr = decisionRank(a.decision) - decisionRank(b.decision);
    if (dr !== 0) return dr > 0;
  } else if (a.bypassQuotas !== b.bypassQuotas) {
    return a.bypassQuotas;
  }
  const sr = scopeRank(a.scope) - scopeRank(b.scope);
  if (sr !== 0) return sr > 0;
  return compareRuleId(a.ruleId, b.ruleId) < 0;
}

function pickBestAccessCandidate(candidates: readonly AccessCandidate[]): AccessCandidate | null {
  if (candidates.length === 0) return null;
  let best = candidates[0]!;
  for (let i = 1; i < candidates.length; i++) {
    if (isBetterAccessCandidate(candidates[i]!, best)) {
      best = candidates[i]!;
    }
  }
  return best;
}

function pickBestCandidate(candidates: readonly Candidate[]): Candidate | null {
  if (candidates.length === 0) return null;
  const sorted = [...candidates].sort((a, b) => {
    const dr = decisionRank(b.decision) - decisionRank(a.decision);
    if (dr !== 0) return dr;
    if (a.priority !== b.priority) return b.priority - a.priority;
    const sr = scopeRank(b.scope) - scopeRank(a.scope);
    if (sr !== 0) return sr;
    return compareRuleId(a.ruleId, b.ruleId);
  });
  return sorted[0] ?? null;
}

function foldMinPositive(cur: number, next: number): number {
  if (next <= 0) return cur;
  if (cur <= 0) return next;
  return Math.min(cur, next);
}

// --- Local Calendar Date Helpers (deterministic on UTC-shifted Date) ---

function formatDateUTC(dt: Date): string {
  const y = dt.getUTCFullYear();
  const m = String(dt.getUTCMonth() + 1).padStart(2, '0');
  const d = String(dt.getUTCDate()).padStart(2, '0');
  return `${y}-${m}-${d}`;
}

function parseDateUTC(ymd: string): number {
  const [y, m, d] = ymd.split('-').map(Number);
  return Date.UTC(y!, m! - 1, d!);
}

function isoWeekdayUTC(dt: Date): number {
  const raw = dt.getUTCDay();
  return raw === 0 ? 7 : raw;
}

const MS_PER_DAY = 86_400_000;

function secondsUntilAllDayInactive(
  dr: EffectiveDateRange,
  days: readonly number[],
  todayFloorMs: number,
  nowSecOfDay: number,
): number {
  for (let offset = 1; offset <= 7; offset++) {
    const cand = new Date(todayFloorMs + offset * MS_PER_DAY);
    const candDate = formatDateUTC(cand);
    const candISO = isoWeekdayUTC(cand);
    if (!isDateInRange(candDate, dr) || !days.includes(candISO)) {
      return Math.max(1, offset * 86400 - nowSecOfDay);
    }
  }
  if (dr.effectiveTo) {
    const afterEndMs = parseDateUTC(dr.effectiveTo) + MS_PER_DAY;
    const daysDiff = Math.round((afterEndMs - todayFloorMs) / MS_PER_DAY);
    if (daysDiff > 0) {
      const rem = daysDiff * 86400 - nowSecOfDay;
      if (rem > 0) return rem;
    }
  }
  return -1;
}

function secondsUntilNextDayActive(
  dr: EffectiveDateRange,
  days: readonly number[],
  todayFloorMs: number,
  todayDate: string,
  nowSecOfDay: number,
): number {
  if (dr.effectiveTo && todayDate >= dr.effectiveTo) return -1;
  let searchStartMs = todayFloorMs + MS_PER_DAY;
  if (dr.effectiveFrom) {
    const fromMs = parseDateUTC(dr.effectiveFrom);
    if (fromMs > searchStartMs) searchStartMs = fromMs;
  }
  for (let offset = 0; offset < 7; offset++) {
    const candMs = searchStartMs + offset * MS_PER_DAY;
    const cand = new Date(candMs);
    const candDate = formatDateUTC(cand);
    if (dr.effectiveTo && candDate > dr.effectiveTo) return -1;
    if (isDateInRange(candDate, dr) && days.includes(isoWeekdayUTC(cand))) {
      const daysDiff = Math.round((candMs - todayFloorMs) / MS_PER_DAY);
      const delta = daysDiff * 86400 - nowSecOfDay;
      if (delta > 0) return delta;
    }
  }
  return -1;
}

function secondsUntilNextTimedStart(
  dr: EffectiveDateRange,
  days: readonly number[],
  startMin: number,
  todayFloorMs: number,
  todayDate: string,
  todayISO: number,
  nowSecOfDay: number,
): number {
  const startSec = startMin * 60;
  if (dr.effectiveTo && todayDate > dr.effectiveTo) return -1;

  if (startSec > nowSecOfDay && isDateInRange(todayDate, dr) && days.includes(todayISO)) {
    return startSec - nowSecOfDay;
  }

  let searchStartMs = todayFloorMs + MS_PER_DAY;
  if (dr.effectiveFrom) {
    const fromMs = parseDateUTC(dr.effectiveFrom);
    if (fromMs > searchStartMs) searchStartMs = fromMs;
  }
  for (let offset = 0; offset < 7; offset++) {
    const candMs = searchStartMs + offset * MS_PER_DAY;
    const cand = new Date(candMs);
    const candDate = formatDateUTC(cand);
    if (dr.effectiveTo && candDate > dr.effectiveTo) return -1;
    if (isDateInRange(candDate, dr) && days.includes(isoWeekdayUTC(cand))) {
      const daysDiff = Math.round((candMs - todayFloorMs) / MS_PER_DAY);
      const delta = daysDiff * 86400 + startSec - nowSecOfDay;
      if (delta > 0) return delta;
    }
  }
  return -1;
}

export function evaluateScheduleWindow(
  sched: ParsedTimeWindow,
  dr: EffectiveDateRange,
  todayFloorMs: number,
  todayDate: string,
  prevDate: string,
  todayISO: number,
  prevISO: number,
  nowMin: number,
  nowSecOfDay: number,
): { active: boolean; endSec: number; nextStartSec: number } {
  if (!sched.hasTimeWindow) {
    if (isDateInRange(todayDate, dr) && sched.daysOfWeek.includes(todayISO)) {
      return {
        active: true,
        endSec: secondsUntilAllDayInactive(dr, sched.daysOfWeek, todayFloorMs, nowSecOfDay),
        nextStartSec: -1,
      };
    }
    return {
      active: false,
      endSec: -1,
      nextStartSec: secondsUntilNextDayActive(dr, sched.daysOfWeek, todayFloorMs, todayDate, nowSecOfDay),
    };
  }

  if (sched.startMin < sched.endMin) {
    if (isDateInRange(todayDate, dr) && sched.daysOfWeek.includes(todayISO) && nowMin >= sched.startMin && nowMin < sched.endMin) {
      return {
        active: true,
        endSec: Math.max(1, sched.endMin * 60 - nowSecOfDay),
        nextStartSec: -1,
      };
    }
    return {
      active: false,
      endSec: -1,
      nextStartSec: secondsUntilNextTimedStart(dr, sched.daysOfWeek, sched.startMin, todayFloorMs, todayDate, todayISO, nowSecOfDay),
    };
  }

  // Overnight wrap
  if (nowMin >= sched.startMin && isDateInRange(todayDate, dr) && sched.daysOfWeek.includes(todayISO)) {
    return {
      active: true,
      endSec: Math.max(1, 86400 - nowSecOfDay + sched.endMin * 60),
      nextStartSec: -1,
    };
  }
  if (nowMin < sched.endMin && isDateInRange(prevDate, dr) && sched.daysOfWeek.includes(prevISO)) {
    return {
      active: true,
      endSec: Math.max(1, sched.endMin * 60 - nowSecOfDay),
      nextStartSec: -1,
    };
  }
  return {
    active: false,
    endSec: -1,
    nextStartSec: secondsUntilNextTimedStart(dr, sched.daysOfWeek, sched.startMin, todayFloorMs, todayDate, todayISO, nowSecOfDay),
  };
}

/**
 * Evaluates a foreground app against the active PolicyBundle using exact 7-tier precedence.
 */
export function evaluateAppUsagePolicy(
  bundle: PolicyBundle | null | undefined,
  input: EvaluationInput,
): EvaluationResult {
  const pkg = input.packageId.trim();
  const nowUtcMs = input.nowUtcMs ?? Date.now();
  const serverSkewMs = input.serverSkewMs ?? 0;
  const adjustedUtcMs = nowUtcMs - serverSkewMs;

  // Local time components computed via timezone offset shift on UTC methods (deterministic across host TZs).
  const shifted = new Date(adjustedUtcMs + input.timezoneOffsetMin * 60_000);
  const localHour = shifted.getUTCHours();
  const localMin = shifted.getUTCMinutes();
  const localSec = shifted.getUTCSeconds();
  const nowMin = localHour * 60 + localMin;
  const nowSecOfDay = nowMin * 60 + localSec;
  const todayISO = isoWeekdayUTC(shifted);
  const prevISO = ((todayISO + 5) % 7) + 1;
  const isWeekend = todayISO === 6 || todayISO === 7;
  const todayFloorMs = Date.UTC(shifted.getUTCFullYear(), shifted.getUTCMonth(), shifted.getUTCDate());
  const todayDate = formatDateUTC(shifted);
  const prevDate = formatDateUTC(new Date(todayFloorMs - MS_PER_DAY));
  const secUntilMidnight = Math.max(1, 86400 - nowSecOfDay);

  // Tier 1: System Mandatory Whitelist.
  const sysWhitelist = input.systemMandatoryWhitelist ?? DEFAULT_SYSTEM_MANDATORY_WHITELIST;
  if (sysWhitelist.includes(pkg)) {
    return {
      decision: 'ALLOW',
      tier: 1,
      ruleId: '',
      ruleType: 'system_whitelist',
      reason: 'system_mandatory_whitelist',
      remainingSec: -1,
      warnThresholdSec: 0,
      nextDeadlineSec: -1,
    };
  }

  const groupMap = buildAppGroupMap(input.appGroups, bundle);
  const rules: readonly PolicyRule[] = (bundle?.rules ?? []).filter(
    (r) => r.enabled && r.module_id === 'app_usage',
  );

  // Pre-evaluate Tier 3 access rules (allowlist & blocklist) for Tier 2 grant interaction.
  const activeAccess: AccessCandidate[] = [];
  const inactiveAccess: InactiveAccessWindow[] = [];

  for (const r of rules) {
    if (r.rule_type !== 'allowlist' && r.rule_type !== 'blocklist') continue;
    const target = parseRuleTarget(r.payload);
    if (!target || !targetMatchesApp(target, pkg, groupMap)) continue;
    const sched = parseTimeWindow(r.payload);
    const dr = parseEffectiveDateRange(r.payload);
    if (!sched || !dr) continue;

    const { active, endSec, nextStartSec } = evaluateScheduleWindow(
      sched,
      dr,
      todayFloorMs,
      todayDate,
      prevDate,
      todayISO,
      prevISO,
      nowMin,
      nowSecOfDay,
    );
    const ruleId = r.rule_id || r.id;
    const labelStr =
      (typeof r.payload['label'] === 'string' && r.payload['label'].trim()) ||
      (typeof r.payload['reason'] === 'string' && r.payload['reason'].trim()) ||
      '';

    if (r.rule_type === 'allowlist') {
      if (active) {
        activeAccess.push({
          isBlock: false,
          bypassQuotas: r.payload['bypass_quotas'] !== false,
          decision: 'ALLOW',
          priority: r.priority,
          scope: target.type,
          ruleId,
          ruleType: 'allowlist',
          reason: labelStr || 'allowlisted',
          endSec,
        });
      } else if (nextStartSec > 0) {
        inactiveAccess.push({
          isBlock: false,
          bypassQuotas: r.payload['bypass_quotas'] !== false,
          priority: r.priority,
          nextStartSec,
        });
      }
    } else {
      const action = normalizeAction(r.payload['action'], 'HARD_BLOCK');
      const decision: EnforcementDecisionKind = action === 'SOFT_BLOCK' ? 'SOFT_BLOCK' : 'HARD_BLOCK';
      if (active) {
        activeAccess.push({
          isBlock: true,
          bypassQuotas: false,
          decision,
          priority: r.priority,
          scope: target.type,
          ruleId,
          ruleType: 'blocklist',
          reason: labelStr || 'blocklisted',
          endSec,
        });
      } else if (nextStartSec > 0) {
        inactiveAccess.push({ isBlock: true, bypassQuotas: false, priority: r.priority, nextStartSec });
      }
    }
  }

  const accessWinner = pickBestAccessCandidate(activeAccess);
  const hasWinningHardBlock = Boolean(accessWinner && accessWinner.isBlock && accessWinner.decision === 'HARD_BLOCK');

  // Tier 2: Active TemporaryGrant (server grants + local offline unlock grants).
  const allGrants: TemporaryGrant[] = [
    ...(bundle?.active_grants ?? []),
    ...(input.extraLocalGrants ?? []),
  ];
  let bestOverrideGrant: { grant: TemporaryGrant; remSec: number } | null = null;
  let bestNormalGrant: { grant: TemporaryGrant; remSec: number } | null = null;

  for (const g of allGrants) {
    const expMs = Date.parse(g.expires_at);
    if (Number.isNaN(expMs) || expMs <= adjustedUtcMs) continue;
    if (!grantMatchesApp(g, pkg, groupMap)) continue;
    const remSec = Math.max(1, Math.ceil((expMs - adjustedUtcMs) / 1000));
    if (g.override_hard_block) {
      if (!bestOverrideGrant || remSec > bestOverrideGrant.remSec) {
        bestOverrideGrant = { grant: g, remSec };
      }
    } else if (!bestNormalGrant || remSec > bestNormalGrant.remSec) {
      bestNormalGrant = { grant: g, remSec };
    }
  }

  if (bestOverrideGrant) {
    return {
      decision: 'ALLOW',
      tier: 2,
      ruleId: '',
      ruleType: 'temporary_grant',
      reason: 'temporary_grant_override',
      remainingSec: bestOverrideGrant.remSec,
      warnThresholdSec: 0,
      nextDeadlineSec: bestOverrideGrant.remSec,
      matchedGrantId: bestOverrideGrant.grant.grant_id || bestOverrideGrant.grant.id,
    };
  }
  if (bestNormalGrant && !hasWinningHardBlock) {
    return {
      decision: 'ALLOW',
      tier: 2,
      ruleId: '',
      ruleType: 'temporary_grant',
      reason: 'temporary_grant',
      remainingSec: bestNormalGrant.remSec,
      warnThresholdSec: 0,
      nextDeadlineSec: bestNormalGrant.remSec,
      matchedGrantId: bestNormalGrant.grant.grant_id || bestNormalGrant.grant.id,
    };
  }

  let minNextDeadlineSec = -1;

  // Tier 3: Winning Allowlist / Blocklist (higher priority wins; equal priority favors blocklist).
  if (accessWinner) {
    if (accessWinner.isBlock) {
      let blockDeadline = accessWinner.endSec;
      for (const inact of inactiveAccess) {
        if (!inact.isBlock && inact.priority > accessWinner.priority) {
          blockDeadline = foldMinPositive(blockDeadline, inact.nextStartSec);
        }
      }
      return {
        decision: accessWinner.decision,
        tier: 3,
        ruleId: accessWinner.ruleId,
        ruleType: 'blocklist',
        reason: accessWinner.reason,
        remainingSec: 0,
        warnThresholdSec: 0,
        nextDeadlineSec: blockDeadline,
      };
    }

    let allowDeadline = accessWinner.endSec;
    for (const inact of inactiveAccess) {
      if (inact.isBlock && inact.priority >= accessWinner.priority) {
        allowDeadline = foldMinPositive(allowDeadline, inact.nextStartSec);
      }
    }
    if (accessWinner.bypassQuotas) {
      return {
        decision: 'ALLOW',
        tier: 3,
        ruleId: accessWinner.ruleId,
        ruleType: 'allowlist',
        reason: accessWinner.reason,
        remainingSec: -1,
        warnThresholdSec: 0,
        nextDeadlineSec: allowDeadline,
      };
    }
    minNextDeadlineSec = foldMinPositive(minNextDeadlineSec, allowDeadline);
  } else {
    for (const inact of inactiveAccess) {
      if (inact.isBlock) {
        minNextDeadlineSec = foldMinPositive(minNextDeadlineSec, inact.nextStartSec);
      }
    }
  }

  // Tier 4 & Tier 5 & Tier 6: daily_quota, session_limit (+ cooldown), and warn thresholds.
  const usedByPkg = input.usedTodayByPackageSec ?? {};
  const usedTotal = input.usedTodayTotalSec ?? 0;
  const continuousSec = input.continuousSessionSec ?? 0;
  const cooldowns = input.cooldownUntilByRuleMs ?? {};
  const firedWarnings = input.firedWarnings ?? {};

  const dailyBlockCandidates: Candidate[] = [];
  const dailyWarnCandidates: Candidate[] = [];
  const sessionBlockCandidates: Candidate[] = [];
  const sessionWarnCandidates: Candidate[] = [];
  const tier6Candidates: Candidate[] = [];
  let minRemainingSec = -1;

  for (const r of rules) {
    if (r.rule_type === 'daily_quota') {
      const target = parseRuleTarget(r.payload);
      if (!target || !targetMatchesApp(target, pkg, groupMap)) continue;
      const quotaMode = parseQuotaMode(r.payload['quota_mode']);
      const days = parseOptionalDaysOfWeek(r.payload);
      const dr = parseEffectiveDateRange(r.payload);
      if (!quotaMode || !days || !dr) continue;

      if (!isDateInRange(todayDate, dr) || !days.includes(todayISO)) {
        minNextDeadlineSec = foldMinPositive(
          minNextDeadlineSec,
          secondsUntilNextDayActive(dr, days, todayFloorMs, todayDate, nowSecOfDay),
        );
        continue;
      }

      const limits = resolveDailyQuotaLimits(r.payload);
      if (!limits) continue;
      const thresholds = parseThresholds(r.payload['warn_thresholds_sec']);
      if (thresholds === null) continue;
      const limitSec = isWeekend ? limits.weekendSec : limits.weekdaySec;

      const usedSec = computeUsedTodayForTarget(target, quotaMode, pkg, usedByPkg, usedTotal, groupMap);
      const remSec = Math.max(0, Math.floor(limitSec - usedSec));
      const ruleId = r.rule_id || r.id;
      const action = normalizeAction(r.payload['action'], 'HARD_BLOCK');

      if (remSec <= 0) {
        const cand: Candidate = {
          decision: action,
          scope: target.type,
          priority: r.priority,
          ruleId,
          ruleType: 'daily_quota',
          reason: 'daily_quota_exhausted',
          remainingSec: 0,
          warnThresholdSec: 0,
        };
        if (action === 'WARN') dailyWarnCandidates.push(cand);
        else dailyBlockCandidates.push(cand);
      } else {
        minRemainingSec = foldMinPositive(minRemainingSec, remSec);
        minNextDeadlineSec = foldMinPositive(minNextDeadlineSec, remSec);

        for (const w of thresholds) {
          if (remSec <= w) {
            const key = `${ruleId}:${w}`;
            if (!firedWarnings[key]) {
              tier6Candidates.push({
                decision: 'WARN',
                scope: target.type,
                priority: r.priority,
                ruleId,
                ruleType: 'daily_quota',
                reason: 'daily_quota_warning',
                remainingSec: remSec,
                warnThresholdSec: w,
                warningKey: key,
              });
            }
            break;
          } else {
            minNextDeadlineSec = foldMinPositive(minNextDeadlineSec, remSec - w);
          }
        }
      }
    } else if (r.rule_type === 'session_limit') {
      const target = parseRuleTarget(r.payload);
      if (!target || !targetMatchesApp(target, pkg, groupMap)) continue;
      const days = parseOptionalDaysOfWeek(r.payload);
      const dr = parseEffectiveDateRange(r.payload);
      if (!days || !dr) continue;

      if (!isDateInRange(todayDate, dr) || !days.includes(todayISO)) {
        minNextDeadlineSec = foldMinPositive(
          minNextDeadlineSec,
          secondsUntilNextDayActive(dr, days, todayFloorMs, todayDate, nowSecOfDay),
        );
        continue;
      }

      const maxCont = toNumber(r.payload['max_continuous_sec']);
      if (maxCont === null || maxCont <= 0 || maxCont > 86400) continue;
      const rawCooldown = r.payload['cooldown_sec'];
      const cooldownSec = rawCooldown === undefined || rawCooldown === null ? 0 : toNumber(rawCooldown);
      if (cooldownSec === null || cooldownSec < 0 || cooldownSec > 86400) continue;
      const thresholds = parseThresholds(r.payload['warn_thresholds_sec']);
      if (thresholds === null) continue;
      const ruleId = r.rule_id || r.id;
      const action = normalizeAction(r.payload['action'], 'HARD_BLOCK');

      const cooldownUntil = cooldowns[ruleId] ?? 0;
      if (cooldownUntil > adjustedUtcMs) {
        const cooldownRem = Math.ceil((cooldownUntil - adjustedUtcMs) / 1000);
        const cand: Candidate = {
          decision: action,
          scope: target.type,
          priority: r.priority,
          ruleId,
          ruleType: 'session_limit',
          reason: 'session_cooldown',
          remainingSec: 0,
          warnThresholdSec: 0,
          cooldownSec: cooldownRem,
        };
        minNextDeadlineSec = foldMinPositive(minNextDeadlineSec, cooldownRem);
        if (action === 'WARN') sessionWarnCandidates.push(cand);
        else sessionBlockCandidates.push(cand);
        continue;
      }

      const remSec = Math.max(0, Math.floor(maxCont - continuousSec));
      if (remSec <= 0) {
        const cand: Candidate = {
          decision: action,
          scope: target.type,
          priority: r.priority,
          ruleId,
          ruleType: 'session_limit',
          reason: 'session_limit_exhausted',
          remainingSec: 0,
          warnThresholdSec: 0,
          cooldownSec: Math.floor(cooldownSec),
        };
        if (action === 'WARN') sessionWarnCandidates.push(cand);
        else sessionBlockCandidates.push(cand);
      } else {
        minRemainingSec = foldMinPositive(minRemainingSec, remSec);
        minNextDeadlineSec = foldMinPositive(minNextDeadlineSec, remSec);

        for (const w of thresholds) {
          if (remSec <= w) {
            const key = `${ruleId}:${w}`;
            if (!firedWarnings[key]) {
              tier6Candidates.push({
                decision: 'WARN',
                scope: target.type,
                priority: r.priority,
                ruleId,
                ruleType: 'session_limit',
                reason: 'session_limit_warning',
                remainingSec: remSec,
                warnThresholdSec: w,
                warningKey: key,
              });
            }
            break;
          } else {
            minNextDeadlineSec = foldMinPositive(minNextDeadlineSec, remSec - w);
          }
        }
      }
    }
  }

  const foldUpcomingBypassAllow = (curDeadline: number): number => {
    let next = curDeadline;
    for (const inact of inactiveAccess) {
      if (!inact.isBlock && inact.bypassQuotas && (!accessWinner || inact.priority > accessWinner.priority)) {
        next = foldMinPositive(next, inact.nextStartSec);
      }
    }
    return next;
  };

  const bestDailyBlock = pickBestCandidate(dailyBlockCandidates);
  if (bestDailyBlock) {
    return {
      decision: bestDailyBlock.decision,
      tier: 4,
      ruleId: bestDailyBlock.ruleId,
      ruleType: 'daily_quota',
      reason: bestDailyBlock.reason,
      remainingSec: 0,
      warnThresholdSec: 0,
      nextDeadlineSec: foldUpcomingBypassAllow(secUntilMidnight),
    };
  }

  const bestSessionBlock = pickBestCandidate(sessionBlockCandidates);
  if (bestSessionBlock) {
    const cd = bestSessionBlock.cooldownSec ?? 0;
    const baseDeadline = cd > 0 ? cd : minNextDeadlineSec;
    return {
      decision: bestSessionBlock.decision,
      tier: 5,
      ruleId: bestSessionBlock.ruleId,
      ruleType: 'session_limit',
      reason: bestSessionBlock.reason,
      remainingSec: 0,
      warnThresholdSec: 0,
      nextDeadlineSec: foldUpcomingBypassAllow(baseDeadline),
      cooldownSec: cd,
    };
  }

  const bestDailyWarn = pickBestCandidate(dailyWarnCandidates);
  if (bestDailyWarn) {
    return {
      decision: 'WARN',
      tier: 4,
      ruleId: bestDailyWarn.ruleId,
      ruleType: 'daily_quota',
      reason: bestDailyWarn.reason,
      remainingSec: 0,
      warnThresholdSec: 0,
      nextDeadlineSec: foldMinPositive(secUntilMidnight, minNextDeadlineSec),
    };
  }

  const bestSessionWarn = pickBestCandidate(sessionWarnCandidates);
  if (bestSessionWarn) {
    const cd = bestSessionWarn.cooldownSec ?? 0;
    return {
      decision: 'WARN',
      tier: 5,
      ruleId: bestSessionWarn.ruleId,
      ruleType: 'session_limit',
      reason: bestSessionWarn.reason,
      remainingSec: 0,
      warnThresholdSec: 0,
      nextDeadlineSec: foldMinPositive(minNextDeadlineSec, cd),
      cooldownSec: cd,
    };
  }

  if (tier6Candidates.length > 0) {
    const sorted = [...tier6Candidates].sort((a, b) => {
      if (a.warnThresholdSec !== b.warnThresholdSec) return a.warnThresholdSec - b.warnThresholdSec;
      if (a.remainingSec !== b.remainingSec) return a.remainingSec - b.remainingSec;
      return compareRuleId(a.ruleId, b.ruleId);
    });
    const w = sorted[0]!;
    return {
      decision: 'WARN',
      tier: 6,
      ruleId: w.ruleId,
      ruleType: w.ruleType,
      reason: w.reason,
      remainingSec: minRemainingSec,
      warnThresholdSec: w.warnThresholdSec,
      nextDeadlineSec: minNextDeadlineSec,
      warningKey: w.warningKey,
    };
  }

  // Tier 7: Default ALLOW
  return {
    decision: 'ALLOW',
    tier: 7,
    ruleId: '',
    ruleType: '',
    reason: 'allowed',
    remainingSec: minRemainingSec,
    warnThresholdSec: 0,
    nextDeadlineSec: minNextDeadlineSec,
  };
}
