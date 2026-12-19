import { describe, expect, it } from 'vitest';
import type { PolicyBundle, PolicyRule, TemporaryGrant } from '@yueguard/api-client';
import { evaluateAppUsagePolicy, parseRuleTarget } from './evaluator.ts';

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

describe('Local Flexible app_usage Policy Evaluator', () => {
  it('Rejects legacy category targets cleanly', () => {
    expect(parseRuleTarget({ target: { type: 'category', value: 'games' } })).toBeNull();
    expect(parseRuleTarget({ category: 'games' })).toBeNull();
    expect(parseRuleTarget({ target: { type: 'packages', packages: ['com.a', 'com.b'] } })).toEqual({
      type: 'packages',
      value: '',
      packages: ['com.a', 'com.b'],
    });
  });

  it('Tier 1 System Mandatory Whitelist always allows even if high-priority blocklist exists', () => {
    const bundle = makeBundle([
      makeRule(
        'r_blk',
        'blocklist',
        { target: { type: 'global', value: '*' }, action: 'hard_block' },
        999,
      ),
    ]);
    const res = evaluateAppUsagePolicy(bundle, {
      packageId: 'com.yueguard.android',
      timezoneOffsetMin: 0,
    });
    expect(res.decision).toBe('ALLOW');
    expect(res.tier).toBe(1);
  });

  it('Tier 2 TemporaryGrant respects override_hard_block false vs true against Tier 3 hard_block blocklist', () => {
    const nowMs = Date.parse('2026-12-18T12:00:00Z');
    const blockRule = makeRule('r_blk', 'blocklist', {
      target: { type: 'packages', packages: ['com.demo.game'] },
      action: 'hard_block',
      label: 'blocked',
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
    const resNoOverride = evaluateAppUsagePolicy(makeBundle([blockRule], [normalGrant]), {
      packageId: 'com.demo.game',
      nowUtcMs: nowMs,
      timezoneOffsetMin: 0,
    });
    expect(resNoOverride.decision).toBe('HARD_BLOCK');
    expect(resNoOverride.tier).toBe(3);

    const overrideGrant: TemporaryGrant = { ...normalGrant, id: 'g2', grant_id: 'g2', override_hard_block: true };
    const resOverride = evaluateAppUsagePolicy(makeBundle([blockRule], [overrideGrant]), {
      packageId: 'com.demo.game',
      nowUtcMs: nowMs,
      timezoneOffsetMin: 0,
    });
    expect(resOverride.decision).toBe('ALLOW');
    expect(resOverride.tier).toBe(2);
    expect(resOverride.remainingSec).toBe(1800);
  });

  it('Tier 3 priority allowlist vs blocklist: higher priority wins, tie favors blocklist', () => {
    const nowMs = Date.parse('2026-12-18T12:00:00Z');
    const allowHigh = makeRule(
      'r_alw',
      'allowlist',
      { target: { type: 'packages', packages: ['com.demo.study', 'com.demo.dict'] }, bypass_quotas: true },
      200,
    );
    const blockGlobal = makeRule(
      'r_blk',
      'blocklist',
      { target: { type: 'global', value: '*' }, action: 'hard_block' },
      100,
    );
    const quota = makeRule('r_q', 'daily_quota', {
      target: { type: 'global', value: '*' },
      weekday_limit_sec: 60,
      weekend_limit_sec: 60,
      action: 'hard_block',
    });

    // Allowlist (200) > Blocklist (100) -> ALLOW and bypasses quota!
    const resAllow = evaluateAppUsagePolicy(makeBundle([blockGlobal, allowHigh, quota]), {
      packageId: 'com.demo.study',
      nowUtcMs: nowMs,
      usedTodayByPackageSec: { 'com.demo.study': 3600 },
      usedTodayTotalSec: 3600,
      timezoneOffsetMin: 0,
    });
    expect(resAllow.decision).toBe('ALLOW');
    expect(resAllow.tier).toBe(3);
    expect(resAllow.ruleId).toBe('r_alw');

    // Equal priority (100 == 100) -> Blocklist wins!
    const allowTie = makeRule('r_alw_tie', 'allowlist', { package_id: 'com.demo.study' }, 100);
    const resTie = evaluateAppUsagePolicy(makeBundle([blockGlobal, allowTie]), {
      packageId: 'com.demo.study',
      nowUtcMs: nowMs,
      timezoneOffsetMin: 0,
    });
    expect(resTie.decision).toBe('HARD_BLOCK');
    expect(resTie.tier).toBe(3);
    expect(resTie.ruleId).toBe('r_blk');
  });

  it('Tier 3 overnight blocklist (22:00-07:00) enforces ISO weekday carryover and effective dates', () => {
    const bundle = makeBundle([
      makeRule('r_bed', 'blocklist', {
        target: { type: 'global', value: '*' },
        days_of_week: [5],
        start_local_time: '22:00',
        end_local_time: '07:00',
        effective_from: '2026-12-18',
        effective_to: '2026-12-18',
        action: 'hard_block',
        label: 'Friday exam bedtime',
      }),
    ]);

    // 2026-12-19 02:30 UTC+8 (= 2026-12-18T18:30:00Z): prevDate is Fri 2026-12-18 -> BLOCKED!
    const satEarlyMorningUtc = Date.parse('2026-12-18T18:30:00Z');
    const blocked = evaluateAppUsagePolicy(bundle, {
      packageId: 'com.demo.game',
      nowUtcMs: satEarlyMorningUtc,
      timezoneOffsetMin: 480,
    });
    expect(blocked.decision).toBe('HARD_BLOCK');
    expect(blocked.tier).toBe(3);
    expect(blocked.reason).toBe('Friday exam bedtime');

    // 2026-12-26 02:30 UTC+8 (next Friday night carryover): outside effective_to -> ALLOWED!
    const nextWeekSatEarlyUtc = Date.parse('2026-12-25T18:30:00Z');
    const expired = evaluateAppUsagePolicy(bundle, {
      packageId: 'com.demo.game',
      nowUtcMs: nextWeekSatEarlyUtc,
      timezoneOffsetMin: 480,
    });
    expect(expired.decision).toBe('ALLOW');
    expect(expired.tier).toBe(7);
  });

  it('Tier 4 daily_quota supports per_app vs shared mode and blocks when ANY quota is exhausted', () => {
    const nowMs = Date.parse('2026-12-18T12:00:00Z'); // Friday
    const bundle = makeBundle([
      makeRule('r_per_app', 'daily_quota', {
        target: { type: 'packages', packages: ['com.demo.game', 'com.demo.arcade'] },
        quota_mode: 'per_app',
        weekday_limit_sec: 1800,
        weekend_limit_sec: 1800,
        action: 'hard_block',
      }),
      makeRule('r_shared', 'daily_quota', {
        target: { type: 'packages', packages: ['com.demo.game', 'com.demo.arcade'] },
        quota_mode: 'shared',
        weekday_limit_sec: 2400,
        weekend_limit_sec: 2400,
        action: 'hard_block',
      }),
    ]);

    // game=1800, arcade=0 -> per_app blocks game, arcade still allowed with min(1800, 600)=600s
    const gameBlocked = evaluateAppUsagePolicy(bundle, {
      packageId: 'com.demo.game',
      nowUtcMs: nowMs,
      timezoneOffsetMin: 0,
      usedTodayByPackageSec: { 'com.demo.game': 1800, 'com.demo.arcade': 0 },
    });
    expect(gameBlocked.decision).toBe('HARD_BLOCK');
    expect(gameBlocked.tier).toBe(4);
    expect(gameBlocked.ruleId).toBe('r_per_app');

    const arcadeAllowed = evaluateAppUsagePolicy(bundle, {
      packageId: 'com.demo.arcade',
      nowUtcMs: nowMs,
      timezoneOffsetMin: 0,
      usedTodayByPackageSec: { 'com.demo.game': 1800, 'com.demo.arcade': 0 },
    });
    expect(arcadeAllowed.decision).toBe('ALLOW');
    expect(arcadeAllowed.remainingSec).toBe(600);

    // game=1200, arcade=1200 -> shared pool 2400 exhausted -> BOTH blocked!
    const sharedBlocked = evaluateAppUsagePolicy(bundle, {
      packageId: 'com.demo.arcade',
      nowUtcMs: nowMs,
      timezoneOffsetMin: 0,
      usedTodayByPackageSec: { 'com.demo.game': 1200, 'com.demo.arcade': 1200 },
    });
    expect(sharedBlocked.decision).toBe('HARD_BLOCK');
    expect(sharedBlocked.tier).toBe(4);
    expect(sharedBlocked.ruleId).toBe('r_shared');
  });

  it('Tier 5 session_limit enforces continuous duration and active cooldown, and Tier 6 WARN avoids backward threshold fire', () => {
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

    const warn60 = evaluateAppUsagePolicy(bundle, {
      packageId: 'com.demo.video',
      nowUtcMs: nowMs,
      timezoneOffsetMin: 0,
      continuousSessionSec: 550,
      firedWarnings: {},
    });
    expect(warn60.decision).toBe('WARN');
    expect(warn60.tier).toBe(6);
    expect(warn60.warnThresholdSec).toBe(60);

    const noBackwardWarn = evaluateAppUsagePolicy(bundle, {
      packageId: 'com.demo.video',
      nowUtcMs: nowMs,
      timezoneOffsetMin: 0,
      continuousSessionSec: 550,
      firedWarnings: { 'r_sess:60': true },
    });
    expect(noBackwardWarn.decision).toBe('ALLOW');
    expect(noBackwardWarn.tier).toBe(7);

    const inCooldown = evaluateAppUsagePolicy(bundle, {
      packageId: 'com.demo.video',
      nowUtcMs: nowMs,
      timezoneOffsetMin: 0,
      continuousSessionSec: 0,
      cooldownUntilByRuleMs: { r_sess: nowMs + 120_000 },
    });
    expect(inCooldown.decision).toBe('HARD_BLOCK');
    expect(inCooldown.tier).toBe(5);
    expect(inCooldown.reason).toBe('session_cooldown');
  });

  it('Tier 4/5 warn exhaustion preserves tighter upcoming blocklist and daily_quota nextDeadlineSec', () => {
    const nowMs = Date.parse('2026-12-14T06:00:00Z'); // Monday 14:00 UTC+8
    const t5Bundle = makeBundle([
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
    const res5 = evaluateAppUsagePolicy(t5Bundle, {
      packageId: 'com.warnclobber.app',
      nowUtcMs: nowMs,
      timezoneOffsetMin: 480,
      usedTodayByPackageSec: { 'com.warnclobber.app': 1 },
      continuousSessionSec: 1,
    });
    expect(res5.decision).toBe('WARN');
    expect(res5.tier).toBe(5);
    expect(res5.nextDeadlineSec).toBe(2);

    const t4Bundle = makeBundle([
      makeRule('r_dq_warn', 'daily_quota', {
        package_id: 'com.warnclobber.t6',
        weekday_limit_sec: 10,
        weekend_limit_sec: 10,
        action: 'warn',
      }),
      makeRule('r_blk', 'blocklist', {
        package_id: 'com.warnclobber.t6',
        days_of_week: [1],
        start_local_time: '14:05',
        end_local_time: '15:00',
        action: 'hard_block',
      }),
    ]);
    const res4 = evaluateAppUsagePolicy(t4Bundle, {
      packageId: 'com.warnclobber.t6',
      nowUtcMs: nowMs,
      timezoneOffsetMin: 480,
      usedTodayByPackageSec: { 'com.warnclobber.t6': 10 },
    });
    expect(res4.decision).toBe('WARN');
    expect(res4.tier).toBe(4);
    expect(res4.nextDeadlineSec).toBe(300);
  });

  it('enforces H1/H4/M6/M7 review regressions', () => {
    const nowMs = Date.parse('2026-12-14T06:00:00Z'); // Mon 14:00 UTC+8

    // H1: fail-closed grant matching for empty/blank packages and missing target_type
    for (const payload of [
      { packages: [] },
      { packages: [''] },
      { packages: ['   '] },
      { target_value: 'com.game.a' },
      { target_id: 'grp_1' },
    ]) {
      const bundle = makeBundle(
        [makeRule('r_blk', 'blocklist', { target: { type: 'packages', packages: ['com.game.a'] }, action: 'soft_block' })],
        [
          {
            id: 'g1',
            grant_id: 'g1',
            device_id: 'dev',
            module_id: 'app_usage',
            grant_type: 'offline_unlock',
            override_hard_block: false,
            payload,
            expires_at: new Date(nowMs + 3_600_000).toISOString(),
            created_at: new Date(nowMs).toISOString(),
          },
        ],
      );
      const res = evaluateAppUsagePolicy(bundle, {
        packageId: 'com.game.a',
        nowUtcMs: nowMs,
        timezoneOffsetMin: 480,
      });
      expect(res.decision).toBe('SOFT_BLOCK');
      expect(res.tier).toBe(3);
    }

    // H4 + M6: session_limit returns cooldownSec and folds upcoming bypass allowlist into nextDeadlineSec
    const sessionBundle = makeBundle([
      makeRule('r_sess', 'session_limit', {
        package_id: 'com.game.a',
        max_continuous_sec: 60,
        cooldown_sec: 900,
        action: 'hard_block',
      }),
      makeRule(
        'r_allow',
        'allowlist',
        {
          package_id: 'com.game.a',
          days_of_week: [1],
          start_local_time: '14:05',
          end_local_time: '15:00',
          bypass_quotas: true,
        },
        200,
      ),
    ]);
    const resSess = evaluateAppUsagePolicy(sessionBundle, {
      packageId: 'com.game.a',
      nowUtcMs: nowMs,
      timezoneOffsetMin: 480,
      continuousSessionSec: 60,
    });
    expect(resSess.decision).toBe('HARD_BLOCK');
    expect(resSess.tier).toBe(5);
    expect(resSess.cooldownSec).toBe(900);
    expect(resSess.nextDeadlineSec).toBe(300);

    // M7: package:"*" is NOT rewritten to global
    const starPkg = makeBundle([
      makeRule('r_star', 'blocklist', { target: { type: 'package', value: '*' }, action: 'hard_block' }),
    ]);
    const resStar = evaluateAppUsagePolicy(starPkg, {
      packageId: 'com.game.a',
      nowUtcMs: nowMs,
      timezoneOffsetMin: 480,
    });
    expect(resStar.decision).toBe('ALLOW');

    // M7: invalid warn_thresholds_sec rejects rule cleanly
    const badThresh = makeBundle([
      makeRule('r_bad', 'daily_quota', {
        package_id: 'com.game.a',
        weekday_limit_sec: 60,
        weekend_limit_sec: 60,
        warn_thresholds_sec: [1.5],
        action: 'hard_block',
      }),
    ]);
    const resBad = evaluateAppUsagePolicy(badThresh, {
      packageId: 'com.game.a',
      nowUtcMs: nowMs,
      timezoneOffsetMin: 480,
      usedTodayByPackageSec: { 'com.game.a': 120 },
    });
    expect(resBad.decision).toBe('ALLOW');
  });
});
