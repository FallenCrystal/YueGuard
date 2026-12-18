import type { AppGroup, PolicyBundle, PolicyRule, TemporaryGrant } from '@yueguard/api-client';

// Pure-TS 9-Tier `app_usage` Local Policy Evaluator mirroring backend/internal/modules/appusage/eval/evaluator.go.

export type EnforcementDecisionKind = 'ALLOW' | 'WARN' | 'SOFT_BLOCK' | 'HARD_BLOCK';

export type RuleTargetType = 'package' | 'app_group' | 'category' | 'global';

export interface ParsedRuleTarget {
  type: RuleTargetType;
  value: string;
  packages?: string[];
}

export interface EvaluationInput {
  packageId: string;
  category?: string;
  nowUtcMs?: number;
  serverSkewMs?: number;
  timezoneOffsetMin: number;
  usedTodayByPackageSec?: Record<string, number>;
  usedTodayTotalSec?: number;
  continuousSessionSec?: number;
  cooldownUntilByRuleMs?: Record<string, number>;
  firedWarnings?: Record<string, boolean>;
  appGroups?: readonly AppGroup[];
  appCategoryByPackage?: Record<string, string>;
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

export const STANDARD_APP_CATEGORIES = [
  'games',
  'social',
  'video',
  'education',
  'productivity',
  'communication',
  'browser',
  'system',
  'other',
] as const;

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
      return 4;
    case 'app_group':
      return 3;
    case 'category':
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

function sanitizePackages(raw: unknown): string[] | undefined {
  if (!Array.isArray(raw)) return undefined;
  const out: string[] = [];
  const seen = new Set<string>();
  for (const item of raw) {
    if (typeof item !== 'string') continue;
    const trimmed = item.trim();
    if (trimmed && !seen.has(trimmed)) {
      seen.add(trimmed);
      out.push(trimmed);
    }
  }
  return out.length > 0 ? out : undefined;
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
    if (!val || /\s/.test(val)) return null;
    if (val === '*') return { type: 'global', value: '*' };
    return { type: 'package', value: val };
  }
  if (type === 'app_group') {
    if (!val) return null;
    return { type: 'app_group', value: val, packages: t.packages };
  }
  if (type === 'category') {
    if (!val) return null;
    return { type: 'category', value: val.toLowerCase() };
  }
  return null;
}

export function parseRuleTarget(payload: Record<string, unknown>): ParsedRuleTarget | null {
  const candidates: ParsedRuleTarget[] = [];

  // 1. Nested `target`
  if ('target' in payload && payload['target'] !== null && payload['target'] !== undefined) {
    const rawTarget = payload['target'];
    if (typeof rawTarget === 'string') {
      const v = rawTarget.trim();
      if (!v) return null;
      if (v === '*' || v.toLowerCase() === 'global') {
        candidates.push({ type: 'global', value: '*' });
      } else {
        candidates.push({ type: 'package', value: v });
      }
    } else if (rawTarget && typeof rawTarget === 'object' && !Array.isArray(rawTarget)) {
      const obj = rawTarget as Record<string, unknown>;
      const rawType = typeof obj['type'] === 'string' ? obj['type'].trim().toLowerCase() : '';
      const rawVal = typeof obj['value'] === 'string' ? obj['value'].trim() : '';
      if (rawType !== 'global' && rawType !== 'package' && rawType !== 'app_group' && rawType !== 'category') {
        return null;
      }
      if ('packages' in obj && obj['packages'] !== null && obj['packages'] !== undefined && !Array.isArray(obj['packages'])) {
        return null;
      }
      const pkgs = sanitizePackages(obj['packages']);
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
    if (flatType !== 'global' && flatType !== 'package' && flatType !== 'app_group' && flatType !== 'category') {
      return null;
    }
    const flatVal =
      typeof payload['target_value'] === 'string'
        ? payload['target_value'].trim()
        : typeof payload['target_id'] === 'string'
          ? payload['target_id'].trim()
          : '';
    const parsed = normalizeCandidateTarget({ type: flatType, value: flatVal });
    if (!parsed) return null;
    candidates.push(parsed);
  }

  // 3. Shorthand fields (`package_id`, `app_group_id`, `category`) — at most one allowed.
  const shorthandDefs: ReadonlyArray<{ key: string; type: RuleTargetType }> = [
    { key: 'package_id', type: 'package' },
    { key: 'app_group_id', type: 'app_group' },
    { key: 'category', type: 'category' },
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
  if (shorthandCount > 1 || candidates.length === 0) {
    return null;
  }

  // Reject conflicting target representations (matches Go rules.go:244-255 & Kotlin PolicyEvaluator.kt:406-408).
  const normalized: ParsedRuleTarget = { ...candidates[0]! };
  for (let i = 1; i < candidates.length; i++) {
    const other = candidates[i]!;
    if (other.type !== normalized.type || other.value !== normalized.value) {
      return null;
    }
    if ((!normalized.packages || normalized.packages.length === 0) && other.packages && other.packages.length > 0) {
      normalized.packages = other.packages;
    }
  }

  // Top-level `packages` fallback for app_group targets (matches Go rules.go:258-266 & Kotlin PolicyEvaluator.kt:411-416).
  if (normalized.type === 'app_group' && (!normalized.packages || normalized.packages.length === 0)) {
    if ('packages' in payload && payload['packages'] !== null && payload['packages'] !== undefined) {
      if (!Array.isArray(payload['packages'])) return null;
      const pkgs = sanitizePackages(payload['packages']);
      if (pkgs) normalized.packages = pkgs;
    }
  }

  return normalized;
}

function buildAppGroupMap(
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

function targetMatchesApp(
  target: ParsedRuleTarget,
  packageId: string,
  category: string,
  groupMap: Map<string, Set<string>>,
): boolean {
  switch (target.type) {
    case 'global':
      return true;
    case 'package':
      return target.value === packageId;
    case 'category':
      return Boolean(category) && target.value.toLowerCase() === category.toLowerCase();
    case 'app_group': {
      if (target.packages && target.packages.includes(packageId)) return true;
      const members = groupMap.get(target.value);
      return Boolean(members?.has(packageId));
    }
  }
}

function grantMatchesApp(
  grant: TemporaryGrant,
  packageId: string,
  category: string,
  groupMap: Map<string, Set<string>>,
): boolean {
  if (grant.module_id !== 'app_usage') return false;
  const payload = grant.payload ?? {};
  if (Object.keys(payload).length === 0) return true;

  // Structured nested `target` or flat `target_type` MUST validate cleanly via parseRuleTarget
  // (rejects conflicting `{ target, package_id }` fail-closed, matching Go & Kotlin).
  const hasStructuredTarget =
    ('target' in payload && payload['target'] !== null && payload['target'] !== undefined) ||
    ('target_type' in payload && payload['target_type'] !== null && payload['target_type'] !== undefined);
  if (hasStructuredTarget) {
    const parsed = parseRuleTarget(payload);
    if (!parsed) return false;
    return targetMatchesApp(parsed, packageId, category, groupMap);
  }

  // Shorthand grant fields (mirrors Go evaluator.go:765-792 & Kotlin PolicyEvaluator.kt:770-790):
  // Empty shorthand strings (e.g. `{ package_id: "", extra_sec: 900 }`) act as global wildcard.
  const rawPkg = payload['package_id'];
  const rawGrp = payload['app_group_id'];
  const rawCat = payload['category'];
  if (
    (rawPkg !== undefined && rawPkg !== null && typeof rawPkg !== 'string') ||
    (rawGrp !== undefined && rawGrp !== null && typeof rawGrp !== 'string') ||
    (rawCat !== undefined && rawCat !== null && typeof rawCat !== 'string')
  ) {
    return false;
  }
  const pPkg = typeof rawPkg === 'string' ? rawPkg.trim() : '';
  const pGrp = typeof rawGrp === 'string' ? rawGrp.trim() : '';
  const pCat = typeof rawCat === 'string' ? rawCat.trim().toLowerCase() : '';

  if (!pPkg && !pGrp && !pCat) return true;
  if (pPkg === '*') return true;
  if (pPkg) return pPkg === packageId;
  if (pGrp) {
    const inlinePkgs = sanitizePackages(payload['packages']);
    return targetMatchesApp({ type: 'app_group', value: pGrp, packages: inlinePkgs }, packageId, category, groupMap);
  }
  if (pCat) return Boolean(category) && pCat === category.toLowerCase();
  return false;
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

function toNumber(raw: unknown): number | null {
  if (typeof raw === 'number' && Number.isFinite(raw)) return raw;
  return null;
}

function parseThresholds(raw: unknown): number[] {
  if (!Array.isArray(raw)) return [];
  return raw
    .filter((v): v is number => typeof v === 'number' && Number.isFinite(v) && v >= 1 && v <= 86400)
    .map((v) => Math.floor(v))
    .sort((a, b) => a - b);
}

function computeUsedTodayForTarget(
  target: ParsedRuleTarget,
  packageId: string,
  usedByPkg: Record<string, number>,
  usedTotalSec: number,
  appCatByPkg: Record<string, string>,
  groupMap: Map<string, Set<string>>,
): number {
  switch (target.type) {
    case 'package':
      return usedByPkg[packageId] ?? 0;
    case 'global': {
      let sum = 0;
      for (const v of Object.values(usedByPkg)) sum += v;
      return Math.max(sum, usedTotalSec);
    }
    case 'app_group': {
      const members = new Set<string>(target.packages ?? []);
      const groupMembers = groupMap.get(target.value);
      if (groupMembers) {
        for (const p of groupMembers) members.add(p);
      }
      members.add(packageId);
      let sum = 0;
      for (const p of members) {
        sum += usedByPkg[p] ?? 0;
      }
      return sum;
    }
    case 'category': {
      let sum = 0;
      const want = target.value.toLowerCase();
      for (const [pkg, sec] of Object.entries(usedByPkg)) {
        const cat = (appCatByPkg[pkg] ?? '').toLowerCase();
        if (cat === want || pkg === packageId) {
          sum += sec;
        }
      }
      return sum;
    }
  }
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
  warningKey?: string;
}

function pickBestCandidate(candidates: readonly Candidate[]): Candidate | null {
  if (candidates.length === 0) return null;
  const sorted = [...candidates].sort((a, b) => {
    const dr = decisionRank(b.decision) - decisionRank(a.decision);
    if (dr !== 0) return dr;
    const sr = scopeRank(b.scope) - scopeRank(a.scope);
    if (sr !== 0) return sr;
    if (a.priority !== b.priority) return a.priority - b.priority;
    return a.ruleId.localeCompare(b.ruleId);
  });
  return sorted[0] ?? null;
}

function foldMinPositive(cur: number, next: number): number {
  if (next <= 0) return cur;
  if (cur <= 0) return next;
  return Math.min(cur, next);
}

function secondsUntilNextScheduleStart(
  days: readonly number[],
  startMin: number,
  todayISO: number,
  nowSecOfDay: number,
): number {
  if (days.length === 0) return -1;
  const startSec = startMin * 60;
  let best = -1;
  for (let deltaDay = 0; deltaDay <= 7; deltaDay++) {
    const iso = ((todayISO - 1 + deltaDay) % 7) + 1;
    if (!days.includes(iso)) continue;
    const diff = deltaDay * 86400 + startSec - nowSecOfDay;
    if (diff > 0) {
      best = foldMinPositive(best, diff);
      break;
    }
  }
  return best;
}

/**
 * Evaluates a foreground app against the active PolicyBundle using exact 9-tier precedence.
 */
export function evaluateAppUsagePolicy(
  bundle: PolicyBundle | null | undefined,
  input: EvaluationInput,
): EvaluationResult {
  const pkg = input.packageId.trim();
  const category = (input.category ?? input.appCategoryByPackage?.[pkg] ?? '').toLowerCase();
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
  const rawDay = shifted.getUTCDay(); // 0=Sun..6=Sat
  const todayISO = rawDay === 0 ? 7 : rawDay; // 1=Mon..7=Sun
  const prevISO = ((todayISO + 5) % 7) + 1;
  const isWeekend = todayISO === 6 || todayISO === 7;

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

  // Collect matching Tier 3 (explicit whitelist) and Tier 4 (app_block) up front for Tier 2 interaction.
  let matchingWhitelistRule: PolicyRule | null = null;
  const appBlockCandidates: Candidate[] = [];

  for (const r of rules) {
    const target = parseRuleTarget(r.payload);
    if (!target || !targetMatchesApp(target, pkg, category, groupMap)) continue;
    const ruleId = r.rule_id || r.id;
    if (r.rule_type === 'whitelist' && target.type === 'package' && r.payload['always_allowed'] !== false) {
      if (!matchingWhitelistRule || r.priority < matchingWhitelistRule.priority) {
        matchingWhitelistRule = r;
      }
    } else if (r.rule_type === 'app_block' && target.type !== 'global') {
      const action = normalizeAction(r.payload['action'], 'HARD_BLOCK');
      const decision: EnforcementDecisionKind = action === 'SOFT_BLOCK' ? 'SOFT_BLOCK' : 'HARD_BLOCK';
      appBlockCandidates.push({
        decision,
        scope: target.type,
        priority: r.priority,
        ruleId,
        ruleType: 'app_block',
        reason: typeof r.payload['reason'] === 'string' && r.payload['reason'].trim() ? r.payload['reason'].trim() : 'app_blocked',
        remainingSec: 0,
        warnThresholdSec: 0,
      });
    }
  }
  const bestAppBlock = pickBestCandidate(appBlockCandidates);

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
    if (!grantMatchesApp(g, pkg, category, groupMap)) continue;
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
  if (bestNormalGrant && (!bestAppBlock || matchingWhitelistRule)) {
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

  // Tier 3: Explicit package whitelist rule.
  if (matchingWhitelistRule) {
    return {
      decision: 'ALLOW',
      tier: 3,
      ruleId: matchingWhitelistRule.rule_id || matchingWhitelistRule.id,
      ruleType: 'whitelist',
      reason: 'whitelisted',
      remainingSec: -1,
      warnThresholdSec: 0,
      nextDeadlineSec: -1,
    };
  }

  // Tier 4: Explicit app_block rule.
  if (bestAppBlock) {
    return {
      decision: bestAppBlock.decision,
      tier: 4,
      ruleId: bestAppBlock.ruleId,
      ruleType: 'app_block',
      reason: bestAppBlock.reason,
      remainingSec: 0,
      warnThresholdSec: 0,
      nextDeadlineSec: -1,
    };
  }

  // Tier 5: Active schedule_block (supports overnight wrap e.g. 22:00-07:00).
  let minNextDeadlineSec = -1;
  const scheduleCandidates: Candidate[] = [];
  for (const r of rules) {
    if (r.rule_type !== 'schedule_block') continue;
    const target = parseRuleTarget(r.payload);
    if (!target || !targetMatchesApp(target, pkg, category, groupMap)) continue;
    const daysRaw = r.payload['days_of_week'];
    if (!Array.isArray(daysRaw)) continue;
    const days = daysRaw.filter((d): d is number => typeof d === 'number' && d >= 1 && d <= 7);
    const startMin = parseHHMM(r.payload['start_local_time'], false);
    const endMin = parseHHMM(r.payload['end_local_time'], true);
    if (startMin === null || endMin === null || startMin === endMin) continue;

    let active = false;
    if (startMin < endMin) {
      active = days.includes(todayISO) && nowMin >= startMin && nowMin < endMin;
    } else {
      // Overnight wrap: active after startMin on todayISO OR before endMin carried over from prevISO.
      active =
        (nowMin >= startMin && days.includes(todayISO)) ||
        (nowMin < endMin && days.includes(prevISO));
    }

    if (active) {
      const action = normalizeAction(r.payload['action'], 'HARD_BLOCK');
      const decision: EnforcementDecisionKind = action === 'SOFT_BLOCK' ? 'SOFT_BLOCK' : 'HARD_BLOCK';
      const label = typeof r.payload['label'] === 'string' && r.payload['label'].trim() ? r.payload['label'].trim() : 'schedule_block_active';
      scheduleCandidates.push({
        decision,
        scope: target.type,
        priority: r.priority,
        ruleId: r.rule_id || r.id,
        ruleType: 'schedule_block',
        reason: label,
        remainingSec: 0,
        warnThresholdSec: 0,
      });
    } else {
      const secsToStart = secondsUntilNextScheduleStart(days, startMin, todayISO, nowSecOfDay);
      minNextDeadlineSec = foldMinPositive(minNextDeadlineSec, secsToStart);
    }
  }
  const bestSchedule = pickBestCandidate(scheduleCandidates);
  if (bestSchedule) {
    return {
      decision: bestSchedule.decision,
      tier: 5,
      ruleId: bestSchedule.ruleId,
      ruleType: 'schedule_block',
      reason: bestSchedule.reason,
      remainingSec: 0,
      warnThresholdSec: 0,
      nextDeadlineSec: -1,
    };
  }

  // Tier 6 & Tier 7 & Tier 8: daily_quota, session_limit (+ cooldown), and warn thresholds.
  const usedByPkg = input.usedTodayByPackageSec ?? {};
  const usedTotal = input.usedTodayTotalSec ?? 0;
  const appCatByPkg = input.appCategoryByPackage ?? {};
  const continuousSec = input.continuousSessionSec ?? 0;
  const cooldowns = input.cooldownUntilByRuleMs ?? {};
  const firedWarnings = input.firedWarnings ?? {};

  const dailyBlockCandidates: Candidate[] = [];
  const dailyWarnCandidates: Candidate[] = [];
  const sessionBlockCandidates: Candidate[] = [];
  const sessionWarnCandidates: Candidate[] = [];
  const tier8Candidates: Candidate[] = [];
  let minRemainingSec = -1;

  for (const r of rules) {
    if (r.rule_type === 'daily_quota') {
      const target = parseRuleTarget(r.payload);
      if (!target || !targetMatchesApp(target, pkg, category, groupMap)) continue;
      const weekday = toNumber(r.payload['weekday_limit_sec']);
      const weekend = toNumber(r.payload['weekend_limit_sec']);
      const fallbackLimit = toNumber(r.payload['daily_limit_sec']) ?? toNumber(r.payload['limit_sec']);
      const effWeekday = weekday ?? weekend ?? fallbackLimit;
      const effWeekend = weekend ?? weekday ?? fallbackLimit;
      if (effWeekday === null || effWeekend === null) continue;
      if (effWeekday < 0 || effWeekday > 86400 || effWeekend < 0 || effWeekend > 86400) continue;
      if (effWeekday === 0 && effWeekend === 0) continue;
      const limitSec = isWeekend ? effWeekend : effWeekday;

      const usedSec = computeUsedTodayForTarget(target, pkg, usedByPkg, usedTotal, appCatByPkg, groupMap);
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

        // Tier 8 thresholds (sorted ascending; tightest crossed threshold only; never fire backward).
        const thresholds = parseThresholds(r.payload['warn_thresholds_sec']);
        for (const w of thresholds) {
          if (remSec <= w) {
            const key = `${ruleId}:${w}`;
            if (!firedWarnings[key]) {
              tier8Candidates.push({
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
      if (!target || !targetMatchesApp(target, pkg, category, groupMap)) continue;
      const maxCont = toNumber(r.payload['max_continuous_sec']);
      if (maxCont === null || maxCont <= 0) continue;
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
        };
        if (action === 'WARN') sessionWarnCandidates.push(cand);
        else sessionBlockCandidates.push(cand);
      } else {
        minRemainingSec = foldMinPositive(minRemainingSec, remSec);
        minNextDeadlineSec = foldMinPositive(minNextDeadlineSec, remSec);
        const thresholds = parseThresholds(r.payload['warn_thresholds_sec']);
        for (const w of thresholds) {
          if (remSec <= w) {
            const key = `${ruleId}:${w}`;
            if (!firedWarnings[key]) {
              tier8Candidates.push({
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

  // Tier 6 blocks win over Tier 7.
  const bestDailyBlock = pickBestCandidate(dailyBlockCandidates);
  if (bestDailyBlock) {
    return {
      decision: bestDailyBlock.decision,
      tier: 6,
      ruleId: bestDailyBlock.ruleId,
      ruleType: 'daily_quota',
      reason: bestDailyBlock.reason,
      remainingSec: 0,
      warnThresholdSec: 0,
      nextDeadlineSec: -1,
    };
  }

  // Tier 7 blocks win over Tier 6 warn-only.
  const bestSessionBlock = pickBestCandidate(sessionBlockCandidates);
  if (bestSessionBlock) {
    return {
      decision: bestSessionBlock.decision,
      tier: 7,
      ruleId: bestSessionBlock.ruleId,
      ruleType: 'session_limit',
      reason: bestSessionBlock.reason,
      remainingSec: 0,
      warnThresholdSec: 0,
      nextDeadlineSec: minNextDeadlineSec,
    };
  }

  // Warn-only exhausted daily_quota / session_limit: preserve tighter minNextDeadlineSec (BE-02 parity).
  const secUntilMidnight = Math.max(1, 86400 - nowSecOfDay);
  const bestDailyWarn = pickBestCandidate(dailyWarnCandidates);
  if (bestDailyWarn) {
    const nextDl =
      minNextDeadlineSec > 0 && minNextDeadlineSec < secUntilMidnight
        ? minNextDeadlineSec
        : secUntilMidnight;
    return {
      decision: 'WARN',
      tier: 6,
      ruleId: bestDailyWarn.ruleId,
      ruleType: 'daily_quota',
      reason: bestDailyWarn.reason,
      remainingSec: 0,
      warnThresholdSec: 0,
      nextDeadlineSec: nextDl,
    };
  }
  const bestSessionWarn = pickBestCandidate(sessionWarnCandidates);
  if (bestSessionWarn) {
    return {
      decision: 'WARN',
      tier: 7,
      ruleId: bestSessionWarn.ruleId,
      ruleType: 'session_limit',
      reason: bestSessionWarn.reason,
      remainingSec: 0,
      warnThresholdSec: 0,
      nextDeadlineSec: minNextDeadlineSec,
    };
  }

  // Tier 8: Warning threshold crossed — smallest warnThresholdSec, then smallest remainingSec, then ruleId
  // (exact 3-way parity with Go evaluator.go:523-534 & Kotlin PolicyEvaluator.kt:1189-1200).
  let bestTier8: Candidate | null = null;
  for (const cand of tier8Candidates) {
    if (
      !bestTier8 ||
      cand.warnThresholdSec < bestTier8.warnThresholdSec ||
      (cand.warnThresholdSec === bestTier8.warnThresholdSec && cand.remainingSec < bestTier8.remainingSec) ||
      (cand.warnThresholdSec === bestTier8.warnThresholdSec &&
        cand.remainingSec === bestTier8.remainingSec &&
        cand.ruleId < bestTier8.ruleId)
    ) {
      bestTier8 = cand;
    }
  }
  if (bestTier8) {
    return {
      decision: 'WARN',
      tier: 8,
      ruleId: bestTier8.ruleId,
      ruleType: bestTier8.ruleType,
      reason: bestTier8.reason,
      remainingSec: bestTier8.remainingSec,
      warnThresholdSec: bestTier8.warnThresholdSec,
      nextDeadlineSec: minNextDeadlineSec,
      warningKey: bestTier8.warningKey,
    };
  }

  // Tier 9: Default ALLOW.
  return {
    decision: 'ALLOW',
    tier: 9,
    ruleId: '',
    ruleType: '',
    reason: 'allowed',
    remainingSec: minRemainingSec,
    warnThresholdSec: 0,
    nextDeadlineSec: minNextDeadlineSec,
  };
}
