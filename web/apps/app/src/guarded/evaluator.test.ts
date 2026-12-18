import { describe, expect, it } from 'vitest';
import type { PolicyBundle, PolicyRule, TemporaryGrant } from '@yueguard/api-client';
import { evaluateAppUsagePolicy } from './evaluator.ts';

function makeBundle(
  rules: PolicyRule[],
  grants: TemporaryGrant[] = [],
): PolicyBundle {
  return {
    device_id: 'dev_1',
    policy_version: 1,
    policy_hash: 'sha256:test',
    updated_at: '2026-12-18T00:00:00Z',
    rules,
    active_grants: grants,
    extension_configs: {},
  };
}

function makeRule(
  id: string,
  ruleType: string,
  payload: Record<string, unknown>,
  priority = 100,
): PolicyRule {
  return {
    id,
    rule_id: id,
    module_id: 'app_usage',
    rule_type: ruleType,
    schema_version: 1,
    enabled: true,
    priority,
    payload,
  };
}

describe('Local 9-Tier app_usage Policy Evaluator', () => {
  it('Tier 1 System Mandatory Whitelist always allows even if app_block exists', () => {
    const bundle = makeBundle([
      makeRule('r_blk', 'app_block', {
        target: { type: 'package', value: 'com.yueguard.android' },
        action: 'hard_block',
      }),
    ]);
    const res = evaluateAppUsagePolicy(bundle, {
      packageId: 'com.yueguard.android',
      timezoneOffsetMin: 0,
    });
    expect(res.decision).toBe('ALLOW');
    expect(res.tier).toBe(1);
  });

  it('Tier 2 TemporaryGrant respects override_hard_block false vs true against Tier 4 app_block', () => {
    const nowMs = Date.parse('2026-12-18T12:00:00Z');
    const appBlock = makeRule('r_blk', 'app_block', {
      target: { type: 'package', value: 'com.demo.game' },
      action: 'hard_block',
      reason: 'blocked',
    });

    const normalGrant: TemporaryGrant = {
      id: 'g1',
      grant_id: 'g1',
      module_id: 'app_usage',
      grant_type: 'extra_time',
      override_hard_block: false,
      expires_at: '2026-12-18T12:30:00Z',
      payload: { package_id: 'com.demo.game' },
    };
    const resNoOverride = evaluateAppUsagePolicy(makeBundle([appBlock], [normalGrant]), {
      packageId: 'com.demo.game',
      nowUtcMs: nowMs,
      timezoneOffsetMin: 0,
    });
    expect(resNoOverride.decision).toBe('HARD_BLOCK');
    expect(resNoOverride.tier).toBe(4);

    const overrideGrant: TemporaryGrant = { ...normalGrant, id: 'g2', grant_id: 'g2', override_hard_block: true };
    const resOverride = evaluateAppUsagePolicy(makeBundle([appBlock], [overrideGrant]), {
      packageId: 'com.demo.game',
      nowUtcMs: nowMs,
      timezoneOffsetMin: 0,
    });
    expect(resOverride.decision).toBe('ALLOW');
    expect(resOverride.tier).toBe(2);
    expect(resOverride.remainingSec).toBe(1800);
  });

  it('Tier 3 explicit whitelist beats Tier 5 schedule_block and Tier 6 daily_quota', () => {
    const bundle = makeBundle([
      makeRule('r_wl', 'whitelist', {
        target: { type: 'package', value: 'com.demo.study' },
        always_allowed: true,
      }),
      makeRule('r_q', 'daily_quota', {
        target: { type: 'global', value: '*' },
        weekday_limit_sec: 60,
        weekend_limit_sec: 60,
        action: 'hard_block',
      }),
    ]);
    const res = evaluateAppUsagePolicy(bundle, {
      packageId: 'com.demo.study',
      usedTodayByPackageSec: { 'com.demo.study': 3600 },
      usedTodayTotalSec: 3600,
      timezoneOffsetMin: 0,
    });
    expect(res.decision).toBe('ALLOW');
    expect(res.tier).toBe(3);
  });

  it('Tier 5 overnight schedule_block (22:00-07:00) enforces ISO weekday carryover in skew-adjusted local time', () => {
    // Schedule active ONLY on Friday (ISO 5) 22:00 -> Saturday 07:00
    const bundle = makeBundle([
      makeRule('r_bed', 'schedule_block', {
        target: { type: 'global', value: '*' },
        days_of_week: [5],
        start_local_time: '22:00',
        end_local_time: '07:00',
        action: 'hard_block',
        label: 'Friday bedtime',
      }),
    ]);

    // 2026-12-19 is Saturday; at 02:30 UTC+8 (= 2026-12-18T18:30:00Z), prevISO is Friday (5) -> BLOCKED!
    const satEarlyMorningUtc = Date.parse('2026-12-18T18:30:00Z');
    const blocked = evaluateAppUsagePolicy(bundle, {
      packageId: 'com.demo.game',
      nowUtcMs: satEarlyMorningUtc,
      timezoneOffsetMin: 480,
    });
    expect(blocked.decision).toBe('HARD_BLOCK');
    expect(blocked.tier).toBe(5);
    expect(blocked.reason).toBe('Friday bedtime');

    // At 08:00 UTC+8 Saturday (= 2026-12-19T00:00:00Z) -> ALLOWED!
    const satMorningUtc = Date.parse('2026-12-19T00:00:00Z');
    const allowed = evaluateAppUsagePolicy(bundle, {
      packageId: 'com.demo.game',
      nowUtcMs: satMorningUtc,
      timezoneOffsetMin: 480,
    });
    expect(allowed.decision).toBe('ALLOW');
    expect(allowed.tier).toBe(9);
  });

  it('Tier 6 daily_quota distinguishes weekday vs weekend and aggregates app_group usage', () => {
    const bundle = makeBundle([
      makeRule('r_dq', 'daily_quota', {
        target: { type: 'app_group', value: 'ag_games' },
        weekday_limit_sec: 1800,
        weekend_limit_sec: 3600,
        action: 'soft_block',
      }),
    ]);
    const appGroups = [{ id: 'ag_games', name: 'Games', packages: ['com.demo.game', 'com.demo.arcade'] }];

    // Friday 2026-12-18 12:00 UTC (weekday): 1000 + 900 = 1900 >= 1800 -> SOFT_BLOCK
    const weekdayRes = evaluateAppUsagePolicy(bundle, {
      packageId: 'com.demo.game',
      nowUtcMs: Date.parse('2026-12-18T12:00:00Z'),
      timezoneOffsetMin: 0,
      usedTodayByPackageSec: { 'com.demo.game': 1000, 'com.demo.arcade': 900 },
      appGroups,
    });
    expect(weekdayRes.decision).toBe('SOFT_BLOCK');
    expect(weekdayRes.tier).toBe(6);

    // Saturday 2026-12-19 12:00 UTC (weekend): 1900 < 3600 -> ALLOW with 1700s left
    const weekendRes = evaluateAppUsagePolicy(bundle, {
      packageId: 'com.demo.game',
      nowUtcMs: Date.parse('2026-12-19T12:00:00Z'),
      timezoneOffsetMin: 0,
      usedTodayByPackageSec: { 'com.demo.game': 1000, 'com.demo.arcade': 900 },
      appGroups,
    });
    expect(weekendRes.decision).toBe('ALLOW');
    expect(weekendRes.remainingSec).toBe(1700);
  });

  it('Tier 7 session_limit enforces continuous duration and active cooldown, and Tier 8 WARN avoids backward threshold fire', () => {
    const nowMs = Date.parse('2026-12-18T12:00:00Z');
    const bundle = makeBundle([
      makeRule('r_sess', 'session_limit', {
        target: { type: 'package', value: 'com.demo.video' },
        max_continuous_sec: 600,
        cooldown_sec: 300,
        warn_thresholds_sec: [300, 60],
        action: 'hard_block',
      }),
    ]);

    // 550s used -> 50s remaining -> tightest crossed threshold is 60s -> WARN
    const warn60 = evaluateAppUsagePolicy(bundle, {
      packageId: 'com.demo.video',
      nowUtcMs: nowMs,
      timezoneOffsetMin: 0,
      continuousSessionSec: 550,
      firedWarnings: {},
    });
    expect(warn60.decision).toBe('WARN');
    expect(warn60.tier).toBe(8);
    expect(warn60.warnThresholdSec).toBe(60);

    // Once r_sess:60 is fired, must NOT retroactively fire looser 300s threshold!
    const noBackwardWarn = evaluateAppUsagePolicy(bundle, {
      packageId: 'com.demo.video',
      nowUtcMs: nowMs,
      timezoneOffsetMin: 0,
      continuousSessionSec: 550,
      firedWarnings: { 'r_sess:60': true },
    });
    expect(noBackwardWarn.decision).toBe('ALLOW');
    expect(noBackwardWarn.tier).toBe(9);

    // Cooldown active -> HARD_BLOCK session_cooldown
    const inCooldown = evaluateAppUsagePolicy(bundle, {
      packageId: 'com.demo.video',
      nowUtcMs: nowMs,
      timezoneOffsetMin: 0,
      continuousSessionSec: 0,
      cooldownUntilByRuleMs: { r_sess: nowMs + 120_000 },
    });
    expect(inCooldown.decision).toBe('HARD_BLOCK');
    expect(inCooldown.tier).toBe(7);
    expect(inCooldown.reason).toBe('session_cooldown');
  });

  it('[G2-6 Vector 1] Tier 8 multi-rule warning picks smallest warnThresholdSec across rules regardless of target scope', () => {
    const nowMs = Date.parse('2026-12-18T12:00:00Z');
    const bundle = makeBundle([
      makeRule('r_pkg', 'daily_quota', {
        target: { type: 'package', value: 'com.demo.game' },
        weekday_limit_sec: 1000,
        weekend_limit_sec: 1000,
        warn_thresholds_sec: [300],
        action: 'hard_block',
      }),
      makeRule('r_cat', 'daily_quota', {
        target: { type: 'category', value: 'games' },
        weekday_limit_sec: 770,
        weekend_limit_sec: 770,
        warn_thresholds_sec: [60],
        action: 'hard_block',
      }),
    ]);

    // 720s used -> r_pkg has 280s rem (threshold 300s), r_cat has 50s rem (threshold 60s) -> r_cat MUST win!
    const res = evaluateAppUsagePolicy(bundle, {
      packageId: 'com.demo.game',
      category: 'games',
      nowUtcMs: nowMs,
      timezoneOffsetMin: 0,
      usedTodayByPackageSec: { 'com.demo.game': 720 },
      appCategoryByPackage: { 'com.demo.game': 'games' },
    });
    expect(res.decision).toBe('WARN');
    expect(res.tier).toBe(8);
    expect(res.ruleId).toBe('r_cat');
    expect(res.warnThresholdSec).toBe(60);
    expect(res.remainingSec).toBe(50);
  });

  it('[G2-6 Vector 2] flat target_type=app_group and shorthand app_group_id inspect top-level payload.packages', () => {
    const flatBundle = makeBundle([
      makeRule('r_grp_flat', 'app_block', {
        target_type: 'app_group',
        target_value: 'ag_inline',
        packages: ['com.demo.game'],
        action: 'hard_block',
      }),
    ]);
    const resFlat = evaluateAppUsagePolicy(flatBundle, {
      packageId: 'com.demo.game',
      timezoneOffsetMin: 0,
    });
    expect(resFlat.decision).toBe('HARD_BLOCK');
    expect(resFlat.tier).toBe(4);
    expect(resFlat.ruleId).toBe('r_grp_flat');

    const shortBundle = makeBundle([
      makeRule('r_grp_short', 'app_block', {
        app_group_id: 'ag_inline_2',
        packages: ['com.demo.game'],
        action: 'hard_block',
      }),
    ]);
    const resShort = evaluateAppUsagePolicy(shortBundle, {
      packageId: 'com.demo.game',
      timezoneOffsetMin: 0,
    });
    expect(resShort.decision).toBe('HARD_BLOCK');
    expect(resShort.tier).toBe(4);
    expect(resShort.ruleId).toBe('r_grp_short');
  });

  it('[G2-6 Vector 3] ignores invalid daily_quota with weekday_limit_sec=0 and weekend_limit_sec=0 (Tier 9 ALLOW)', () => {
    const bundle = makeBundle([
      makeRule('r_zero', 'daily_quota', {
        package_id: 'com.demo.game',
        weekday_limit_sec: 0,
        weekend_limit_sec: 0,
        action: 'hard_block',
      }),
    ]);
    const res = evaluateAppUsagePolicy(bundle, {
      packageId: 'com.demo.game',
      nowUtcMs: Date.parse('2026-12-18T12:00:00Z'),
      timezoneOffsetMin: 0,
    });
    expect(res.decision).toBe('ALLOW');
    expect(res.tier).toBe(9);
  });

  it('[G2-6 Vectors 4a & 4b] Tier 2 grant treats empty shorthand as wildcard and rejects conflicting target fail-closed', () => {
    const nowMs = Date.parse('2026-12-18T12:00:00Z');
    const blockRule = makeRule('r_blk', 'app_block', {
      package_id: 'com.demo.game',
      action: 'hard_block',
    });

    // Vector 4a: empty shorthand { package_id: "", extra_sec: 900 } -> wildcard ALLOW
    const emptyGrant: TemporaryGrant = {
      id: 'g_empty',
      grant_id: 'g_empty',
      module_id: 'app_usage',
      grant_type: 'extra_time',
      override_hard_block: true,
      expires_at: '2026-12-18T12:15:00Z',
      payload: { package_id: '', extra_sec: 900 },
    };
    const resEmpty = evaluateAppUsagePolicy(makeBundle([blockRule], [emptyGrant]), {
      packageId: 'com.demo.game',
      nowUtcMs: nowMs,
      timezoneOffsetMin: 0,
    });
    expect(resEmpty.decision).toBe('ALLOW');
    expect(resEmpty.tier).toBe(2);

    // Vector 4b: conflicting { target: { type: "package", value: "com.demo.game" }, package_id: "com.other" } -> fail-closed HARD_BLOCK
    const conflictGrant: TemporaryGrant = {
      id: 'g_conflict',
      grant_id: 'g_conflict',
      module_id: 'app_usage',
      grant_type: 'extra_time',
      override_hard_block: true,
      expires_at: '2026-12-18T12:15:00Z',
      payload: {
        target: { type: 'package', value: 'com.demo.game' },
        package_id: 'com.other',
      },
    };
    const resConflict = evaluateAppUsagePolicy(makeBundle([blockRule], [conflictGrant]), {
      packageId: 'com.demo.game',
      nowUtcMs: nowMs,
      timezoneOffsetMin: 0,
    });
    expect(resConflict.decision).toBe('HARD_BLOCK');
    expect(resConflict.tier).toBe(4);
  });

  it('[BE-02 3-way parity] Tier 6/7 warn exhaustion preserves tighter upcoming hard_block/schedule_block nextDeadlineSec', () => {
    const nowMs = Date.parse('2026-12-14T06:00:00Z'); // Monday 14:00 UTC+8
    const t7Bundle = makeBundle([
      makeRule('r_sess_warn', 'session_limit', {
        package_id: 'com.warnclobber.app',
        max_continuous_sec: 1,
        cooldown_sec: 0,
        action: 'warn',
      }),
      makeRule('r_dq_hard', 'daily_quota', {
        package_id: 'com.warnclobber.app',
        weekday_limit_sec: 3,
        weekend_limit_sec: 3,
        action: 'hard_block',
      }),
    ]);
    const res7 = evaluateAppUsagePolicy(t7Bundle, {
      packageId: 'com.warnclobber.app',
      nowUtcMs: nowMs,
      timezoneOffsetMin: 480,
      usedTodayByPackageSec: { 'com.warnclobber.app': 1 },
      continuousSessionSec: 1,
    });
    expect(res7.decision).toBe('WARN');
    expect(res7.tier).toBe(7);
    expect(res7.nextDeadlineSec).toBe(2);

    const t6Bundle = makeBundle([
      makeRule('r_dq_warn', 'daily_quota', {
        package_id: 'com.warnclobber.t6',
        weekday_limit_sec: 10,
        weekend_limit_sec: 10,
        action: 'warn',
      }),
      makeRule('r_sched', 'schedule_block', {
        package_id: 'com.warnclobber.t6',
        days_of_week: [1],
        start_local_time: '14:05',
        end_local_time: '15:00',
        action: 'hard_block',
      }),
    ]);
    const res6 = evaluateAppUsagePolicy(t6Bundle, {
      packageId: 'com.warnclobber.t6',
      nowUtcMs: nowMs,
      timezoneOffsetMin: 480,
      usedTodayByPackageSec: { 'com.warnclobber.t6': 10 },
    });
    expect(res6.decision).toBe('WARN');
    expect(res6.tier).toBe(6);
    expect(res6.nextDeadlineSec).toBe(300);
  });
});

