package eval

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/fallencrystal/yueguard/internal/protocol"
)

func mustRule(id, ruleType string, priority int, enabled bool, payload string) protocol.PolicyRule {
	return protocol.PolicyRule{
		ID:            id,
		RuleID:        id,
		ModuleID:      ModuleID,
		RuleType:      ruleType,
		SchemaVersion: 1,
		Enabled:       enabled,
		Priority:      priority,
		Payload:       json.RawMessage(payload),
	}
}

func TestValidateRulePayloadAndConflict(t *testing.T) {
	validCases := []struct {
		name     string
		ruleType string
		payload  string
	}{
		{"daily_quota canonical", RuleTypeDailyQuota, `{"target":{"type":"package","value":"com.game.a"},"weekday_limit_sec":3600,"weekend_limit_sec":7200,"warn_thresholds_sec":[300,60],"action":"hard_block"}`},
		{"daily_quota shorthand", RuleTypeDailyQuota, `{"package_id":"com.game.a","daily_limit_sec":1800,"action":"soft_block"}`},
		{"daily_quota global wildcard", RuleTypeDailyQuota, `{"target":"*","weekday_limit_sec":7200}`},
		{"daily_quota weekday zero weekend positive", RuleTypeDailyQuota, `{"package_id":"com.game.a","weekday_limit_sec":0,"weekend_limit_sec":3600}`},
		{"daily_quota weekday positive weekend zero", RuleTypeDailyQuota, `{"package_id":"com.game.a","weekday_limit_sec":3600,"weekend_limit_sec":0}`},
		{"session_limit", RuleTypeSessionLimit, `{"target":{"type":"category","value":"games"},"max_continuous_sec":1800,"cooldown_sec":600,"warn_thresholds_sec":[120],"action":"soft_block"}`},
		{"schedule_block overnight", RuleTypeScheduleBlock, `{"target":{"type":"global","value":"*"},"days_of_week":[1,2,3,4,5],"start_local_time":"22:00","end_local_time":"07:00","action":"hard_block","label":"Bedtime"}`},
		{"schedule_block 24:00 end", RuleTypeScheduleBlock, `{"target":"global","days_of_week":[6,7],"start_local_time":"20:00","end_local_time":"24:00","action":"soft_block"}`},
		{"app_block category", RuleTypeAppBlock, `{"target":{"type":"category","value":"games"},"action":"hard_block","reason":"No games during exams"}`},
		{"whitelist package", RuleTypeWhitelist, `{"package_id":"com.edu.math","always_allowed":true}`},
	}
	for _, tc := range validCases {
		t.Run("valid/"+tc.name, func(t *testing.T) {
			if err := ValidateRulePayload(tc.ruleType, 1, json.RawMessage(tc.payload)); err != nil {
				t.Fatalf("expected valid payload, got error: %v", err)
			}
		})
	}

	invalidCases := []struct {
		name          string
		ruleType      string
		schemaVersion int
		payload       string
	}{
		{"wrong schema version", RuleTypeDailyQuota, 2, `{"package_id":"com.a","weekday_limit_sec":60}`},
		{"unknown rule type", "bogus_rule", 1, `{"package_id":"com.a"}`},
		{"missing target", RuleTypeDailyQuota, 1, `{"weekday_limit_sec":60}`},
		{"conflicting shorthand targets", RuleTypeDailyQuota, 1, `{"package_id":"com.a","category":"games","weekday_limit_sec":60}`},
		{"daily_quota negative limit", RuleTypeDailyQuota, 1, `{"package_id":"com.a","weekday_limit_sec":-1}`},
		{"daily_quota exceeds 86400", RuleTypeDailyQuota, 1, `{"package_id":"com.a","weekday_limit_sec":86401}`},
		{"daily_quota both zero", RuleTypeDailyQuota, 1, `{"package_id":"com.a","weekday_limit_sec":0,"weekend_limit_sec":0}`},
		{"daily_quota shorthand zero", RuleTypeDailyQuota, 1, `{"package_id":"com.a","daily_limit_sec":0}`},
		{"daily_quota single omitted zero", RuleTypeDailyQuota, 1, `{"package_id":"com.a","weekday_limit_sec":0}`},
		{"session_limit zero max", RuleTypeSessionLimit, 1, `{"package_id":"com.a","max_continuous_sec":0}`},
		{"schedule_block empty days", RuleTypeScheduleBlock, 1, `{"target":"*","days_of_week":[],"start_local_time":"22:00","end_local_time":"07:00"}`},
		{"schedule_block day 0", RuleTypeScheduleBlock, 1, `{"target":"*","days_of_week":[0],"start_local_time":"22:00","end_local_time":"07:00"}`},
		{"schedule_block equal start/end", RuleTypeScheduleBlock, 1, `{"target":"*","days_of_week":[1],"start_local_time":"22:00","end_local_time":"22:00"}`},
		{"schedule_block warn action rejected", RuleTypeScheduleBlock, 1, `{"target":"*","days_of_week":[1],"start_local_time":"22:00","end_local_time":"23:00","action":"warn"}`},
		{"app_block global rejected", RuleTypeAppBlock, 1, `{"target":"*","action":"hard_block"}`},
		{"app_block warn rejected", RuleTypeAppBlock, 1, `{"package_id":"com.a","action":"warn"}`},
		{"whitelist non-package rejected", RuleTypeWhitelist, 1, `{"category":"games"}`},
		{"whitelist always_allowed false", RuleTypeWhitelist, 1, `{"package_id":"com.a","always_allowed":false}`},
	}
	for _, tc := range invalidCases {
		t.Run("invalid/"+tc.name, func(t *testing.T) {
			if err := ValidateRulePayload(tc.ruleType, tc.schemaVersion, json.RawMessage(tc.payload)); err == nil {
				t.Fatalf("expected error for invalid payload, got nil")
			}
		})
	}

	t.Run("conflict detection pure in-memory", func(t *testing.T) {
		existing := []protocol.PolicyRule{
			mustRule("r1", RuleTypeAppBlock, 100, true, `{"package_id":"com.game.x","action":"hard_block"}`),
			mustRule("r2", RuleTypeWhitelist, 100, false, `{"package_id":"com.game.disabled"}`),
			{ID: "r3", ModuleID: "other_mod", RuleType: RuleTypeAppBlock, Enabled: true, Payload: json.RawMessage(`{"package_id":"com.other"}`)},
		}

		// Same package whitelist conflicts with enabled app_block -> 409
		candConflict := mustRule("r4", RuleTypeWhitelist, 100, true, `{"target":{"type":"package","value":"com.game.x"}}`)
		if err := CheckRuleConflict(candConflict, existing); err == nil {
			t.Fatalf("expected 409 conflict for same-package whitelist vs app_block")
		}

		// Disabled candidate does not conflict
		candDisabled := mustRule("r4", RuleTypeWhitelist, 100, false, `{"package_id":"com.game.x"}`)
		if err := CheckRuleConflict(candDisabled, existing); err != nil {
			t.Fatalf("disabled candidate should not conflict, got: %v", err)
		}

		// Disabled existing rule does not conflict
		candOnDisabled := mustRule("r5", RuleTypeAppBlock, 100, true, `{"package_id":"com.game.disabled"}`)
		if err := CheckRuleConflict(candOnDisabled, existing); err != nil {
			t.Fatalf("disabled existing rule should not conflict, got: %v", err)
		}

		// Other module rule does not conflict
		candOtherMod := mustRule("r6", RuleTypeWhitelist, 100, true, `{"package_id":"com.other"}`)
		if err := CheckRuleConflict(candOtherMod, existing); err != nil {
			t.Fatalf("other module rule should not conflict, got: %v", err)
		}

		// Updating self does not conflict
		if err := CheckRuleConflict(existing[0], existing); err != nil {
			t.Fatalf("updating self should not conflict, got: %v", err)
		}
	})
}

func TestEvaluate9TierPrecedence(t *testing.T) {
	// Mon 2026-06-15 14:00:00 UTC+8 (06:00:00 UTC)
	baseMonUTC := time.Date(2026, 6, 15, 6, 0, 0, 0, time.UTC)

	t.Run("Tier 1 system mandatory whitelist beats app_block and schedule_block", func(t *testing.T) {
		bundle := protocol.PolicyBundle{
			Rules: []protocol.PolicyRule{
				mustRule("r_block", RuleTypeAppBlock, 1, true, `{"package_id":"com.yueguard.android","action":"hard_block"}`),
				mustRule("r_sched", RuleTypeScheduleBlock, 1, true, `{"target":"*","days_of_week":[1,2,3,4,5,6,7],"start_local_time":"00:00","end_local_time":"24:00","action":"hard_block"}`),
			},
		}
		res := Evaluate(EvalInput{
			PackageID:         "com.yueguard.android",
			NowUTC:            baseMonUTC,
			TimezoneOffsetMin: 480,
		}, bundle)
		if res.Decision != DecisionAllow || res.Tier != 1 {
			t.Fatalf("expected Tier 1 ALLOW, got %+v", res)
		}
	})

	t.Run("Tier 2 grant override_hard_block false vs true against Tier 4 app_block", func(t *testing.T) {
		bundle := protocol.PolicyBundle{
			Rules: []protocol.PolicyRule{
				mustRule("r_block", RuleTypeAppBlock, 10, true, `{"package_id":"com.game.a","action":"hard_block","reason":"Blocked"}`),
			},
			ActiveGrants: []protocol.TemporaryGrant{
				{
					ID:                "grt_normal",
					ModuleID:          ModuleID,
					GrantType:         "extra_time",
					OverrideHardBlock: false,
					ExpiresAt:         baseMonUTC.Add(10 * time.Minute),
					Payload:           json.RawMessage(`{"package_id":"com.game.a"}`),
				},
			},
		}

		// override_hard_block=false MUST NOT bypass app_block
		res := Evaluate(EvalInput{PackageID: "com.game.a", NowUTC: baseMonUTC, TimezoneOffsetMin: 480}, bundle)
		if res.Decision != DecisionHardBlock || res.Tier != 4 || res.RuleID != "r_block" {
			t.Fatalf("expected Tier 4 HARD_BLOCK when override_hard_block=false, got %+v", res)
		}

		// override_hard_block=true DOES bypass app_block at Tier 2
		bundle.ActiveGrants[0].OverrideHardBlock = true
		res = Evaluate(EvalInput{PackageID: "com.game.a", NowUTC: baseMonUTC, TimezoneOffsetMin: 480}, bundle)
		if res.Decision != DecisionAllow || res.Tier != 2 || res.GrantID != "grt_normal" || res.RemainingSec != 600 || res.NextDeadlineSec != 600 {
			t.Fatalf("expected Tier 2 ALLOW with 600s remaining, got %+v", res)
		}
	})

	t.Run("Tier 2 normal grant overrides schedule_block, daily_quota, session_limit", func(t *testing.T) {
		bundle := protocol.PolicyBundle{
			Rules: []protocol.PolicyRule{
				mustRule("r_quota", RuleTypeDailyQuota, 10, true, `{"package_id":"com.game.a","weekday_limit_sec":600,"action":"hard_block"}`),
				mustRule("r_sched", RuleTypeScheduleBlock, 10, true, `{"target":"*","days_of_week":[1],"start_local_time":"13:00","end_local_time":"15:00","action":"hard_block"}`),
			},
			ActiveGrants: []protocol.TemporaryGrant{
				{
					ID:                "grt_bonus",
					ModuleID:          ModuleID,
					OverrideHardBlock: false,
					ExpiresAt:         baseMonUTC.Add(5 * time.Minute),
					Payload:           json.RawMessage(`{"package_id":"com.game.a"}`),
				},
			},
		}
		res := Evaluate(EvalInput{
			PackageID:           "com.game.a",
			NowUTC:              baseMonUTC,
			TimezoneOffsetMin:   480,
			PackageUsedTodaySec: 9999,
		}, bundle)
		if res.Decision != DecisionAllow || res.Tier != 2 || res.GrantID != "grt_bonus" {
			t.Fatalf("expected Tier 2 ALLOW overriding schedule & quota, got %+v", res)
		}
	})

	t.Run("Tier 3 package whitelist beats category app_block and schedules", func(t *testing.T) {
		bundle := protocol.PolicyBundle{
			Rules: []protocol.PolicyRule{
				mustRule("r_catblock", RuleTypeAppBlock, 10, true, `{"category":"games","action":"hard_block"}`),
				mustRule("r_wl", RuleTypeWhitelist, 50, true, `{"package_id":"com.game.chess"}`),
			},
		}
		res := Evaluate(EvalInput{
			PackageID:         "com.game.chess",
			Category:          "games",
			NowUTC:            baseMonUTC,
			TimezoneOffsetMin: 480,
		}, bundle)
		if res.Decision != DecisionAllow || res.Tier != 3 || res.RuleID != "r_wl" || res.RemainingSec != -1 {
			t.Fatalf("expected Tier 3 ALLOW, got %+v", res)
		}
	})

	t.Run("Tier 5 overnight schedule_block 22:00-07:00 days 1..5 + skew rollback immunity", func(t *testing.T) {
		bundle := protocol.PolicyBundle{
			Rules: []protocol.PolicyRule{
				mustRule("r_bed", RuleTypeScheduleBlock, 10, true, `{"target":"*","days_of_week":[1,2,3,4,5],"start_local_time":"22:00","end_local_time":"07:00","action":"hard_block","label":"Bedtime"}`),
			},
		}
		loc := time.FixedZone("UTC+8", 480*60)
		cases := []struct {
			name     string
			local    time.Time
			skewMs   int64
			wantDec  Decision
			wantTier int
		}{
			{"Mon 22:30 blocked", time.Date(2026, 6, 15, 22, 30, 0, 0, loc), 0, DecisionHardBlock, 5},
			{"Tue 06:30 blocked (Mon carryover)", time.Date(2026, 6, 16, 6, 30, 0, 0, loc), 0, DecisionHardBlock, 5},
			{"Sat 06:30 blocked (Fri carryover)", time.Date(2026, 6, 20, 6, 30, 0, 0, loc), 0, DecisionHardBlock, 5},
			{"Mon 06:30 allowed (Sun not in days)", time.Date(2026, 6, 15, 6, 30, 0, 0, loc), 0, DecisionAllow, 9},
			{"Sat 22:30 allowed", time.Date(2026, 6, 20, 22, 30, 0, 0, loc), 0, DecisionAllow, 9},
			// User rolled back device clock by -2h (20:30 local while true server time is 22:30 local -> clock_skew_ms = -7200000)
			// Evaluator computes adjustedUTC = NowUTC - (-7200s) = 22:30 local -> STILL BLOCKED!
			{"Mon 20:30 device clock with -2h skew blocked", time.Date(2026, 6, 15, 20, 30, 0, 0, loc), -7200_000, DecisionHardBlock, 5},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				res := Evaluate(EvalInput{
					PackageID:         "com.game.a",
					NowUTC:            tc.local.UTC(),
					ServerSkewMs:      tc.skewMs,
					TimezoneOffsetMin: 480,
				}, bundle)
				if res.Decision != tc.wantDec || res.Tier != tc.wantTier {
					t.Fatalf("got decision=%s tier=%d, want %s tier=%d (res=%+v)", res.Decision, res.Tier, tc.wantDec, tc.wantTier, res)
				}
			})
		}
	})

	t.Run("Tier 6 daily_quota weekday vs weekend and app_group matching", func(t *testing.T) {
		bundle := protocol.PolicyBundle{
			Rules: []protocol.PolicyRule{
				mustRule("r_grp", RuleTypeDailyQuota, 10, true, `{"target":{"type":"app_group","value":"ag_games"},"weekday_limit_sec":1800,"weekend_limit_sec":3600,"action":"hard_block"}`),
			},
		}
		// Monday with 2000s used -> blocked (exceeds 1800)
		resMon := Evaluate(EvalInput{
			PackageID:         "com.game.a",
			NowUTC:            baseMonUTC,
			TimezoneOffsetMin: 480,
			GroupUsedTodaySec: map[string]int64{"ag_games": 2000},
			AppGroups:         map[string][]string{"ag_games": {"com.game.a", "com.game.b"}},
		}, bundle)
		if resMon.Decision != DecisionHardBlock || resMon.Tier != 6 {
			t.Fatalf("expected Tier 6 HARD_BLOCK on weekday, got %+v", resMon)
		}

		// Saturday 2026-06-20 14:00 UTC+8 with 2000s used -> allowed (1600s left of 3600)
		satUTC := time.Date(2026, 6, 20, 6, 0, 0, 0, time.UTC)
		resSat := Evaluate(EvalInput{
			PackageID:         "com.game.a",
			NowUTC:            satUTC,
			TimezoneOffsetMin: 480,
			GroupUsedTodaySec: map[string]int64{"ag_games": 2000},
			AppGroups:         map[string][]string{"ag_games": {"com.game.a", "com.game.b"}},
		}, bundle)
		if resSat.Decision != DecisionAllow || resSat.Tier != 9 || resSat.RemainingSec != 1600 || resSat.NextDeadlineSec != 1600 {
			t.Fatalf("expected Tier 9 ALLOW with 1600s left on weekend, got %+v", resSat)
		}
	})

	t.Run("Tier 7 session_limit continuous exhaustion and active cooldown", func(t *testing.T) {
		bundle := protocol.PolicyBundle{
			Rules: []protocol.PolicyRule{
				mustRule("r_sess", RuleTypeSessionLimit, 10, true, `{"package_id":"com.video.a","max_continuous_sec":1200,"cooldown_sec":300,"action":"soft_block"}`),
			},
		}
		// Exhausted continuous session
		res := Evaluate(EvalInput{
			PackageID:            "com.video.a",
			NowUTC:               baseMonUTC,
			TimezoneOffsetMin:    480,
			ContinuousSessionSec: 1200,
		}, bundle)
		if res.Decision != DecisionSoftBlock || res.Tier != 7 || res.Reason != "session_limit_exhausted" || res.CooldownSec != 300 {
			t.Fatalf("expected Tier 7 SOFT_BLOCK session exhausted, got %+v", res)
		}

		// Active cooldown even with ContinuousSessionSec == 0
		resCD := Evaluate(EvalInput{
			PackageID:            "com.video.a",
			NowUTC:               baseMonUTC,
			TimezoneOffsetMin:    480,
			ContinuousSessionSec: 0,
			CooldownUntilByRule:  map[string]time.Time{"r_sess": baseMonUTC.Add(180 * time.Second)},
		}, bundle)
		if resCD.Decision != DecisionSoftBlock || resCD.Tier != 7 || resCD.Reason != "session_cooldown" || resCD.CooldownSec != 180 || resCD.NextDeadlineSec != 180 {
			t.Fatalf("expected Tier 7 SOFT_BLOCK active cooldown 180s, got %+v", resCD)
		}
	})

	t.Run("Tier 8 warning once-per-threshold and exact single-timer NextDeadlineSec", func(t *testing.T) {
		bundle := protocol.PolicyBundle{
			Rules: []protocol.PolicyRule{
				mustRule("r_dq", RuleTypeDailyQuota, 10, true, `{"package_id":"com.game.a","weekday_limit_sec":1000,"warn_thresholds_sec":[300,60],"action":"hard_block"}`),
			},
		}

		// 400s remaining: neither 300 nor 60 crossed -> ALLOW, NextDeadlineSec == 100 (400-300)!
		res1 := Evaluate(EvalInput{
			PackageID:           "com.game.a",
			NowUTC:              baseMonUTC,
			TimezoneOffsetMin:   480,
			PackageUsedTodaySec: 600,
		}, bundle)
		if res1.Decision != DecisionAllow || res1.Tier != 9 || res1.RemainingSec != 400 || res1.NextDeadlineSec != 100 {
			t.Fatalf("expected Tier 9 ALLOW with NextDeadlineSec=100, got %+v", res1)
		}

		// 290s remaining: 300 threshold crossed -> WARN once! NextDeadlineSec == 230 (290-60)!
		fired := map[string]bool{}
		res2 := Evaluate(EvalInput{
			PackageID:           "com.game.a",
			NowUTC:              baseMonUTC,
			TimezoneOffsetMin:   480,
			PackageUsedTodaySec: 710,
			FiredWarnings:       fired,
		}, bundle)
		if res2.Decision != DecisionWarn || res2.Tier != 8 || res2.WarnThresholdSec != 300 || res2.NextDeadlineSec != 230 {
			t.Fatalf("expected Tier 8 WARN at 300s threshold with NextDeadlineSec=230, got %+v", res2)
		}

		// Mark 300 fired -> next eval at 280s returns ALLOW (not duplicate WARN!) with NextDeadlineSec=220
		fired[res2.WarnKey] = true
		res3 := Evaluate(EvalInput{
			PackageID:           "com.game.a",
			NowUTC:              baseMonUTC,
			TimezoneOffsetMin:   480,
			PackageUsedTodaySec: 720,
			FiredWarnings:       fired,
		}, bundle)
		if res3.Decision != DecisionAllow || res3.Tier != 9 || res3.NextDeadlineSec != 220 {
			t.Fatalf("expected Tier 9 ALLOW after 300s warn fired, got %+v", res3)
		}

		// 50s remaining -> 60s threshold fires! NextDeadlineSec=50 (exhaustion)
		res4 := Evaluate(EvalInput{
			PackageID:           "com.game.a",
			NowUTC:              baseMonUTC,
			TimezoneOffsetMin:   480,
			PackageUsedTodaySec: 950,
			FiredWarnings:       fired,
		}, bundle)
		if res4.Decision != DecisionWarn || res4.Tier != 8 || res4.WarnThresholdSec != 60 || res4.NextDeadlineSec != 50 {
			t.Fatalf("expected Tier 8 WARN at 60s threshold with NextDeadlineSec=50, got %+v", res4)
		}
	})

	t.Run("Tier 8 WARN never fires superseded looser thresholds backwards after jump", func(t *testing.T) {
		bundle := protocol.PolicyBundle{
			Rules: []protocol.PolicyRule{
				mustRule("r_jump", RuleTypeDailyQuota, 10, true, `{"package_id":"com.game.jump","weekday_limit_sec":1000,"warn_thresholds_sec":[300,60,30],"action":"hard_block"}`),
			},
		}
		fired := map[string]bool{}

		// Jump straight from 0s used to 950s used (50s remaining — crossing BOTH 300 and 60 simultaneously!).
		res1 := Evaluate(EvalInput{
			PackageID:           "com.game.jump",
			NowUTC:              baseMonUTC,
			TimezoneOffsetMin:   480,
			PackageUsedTodaySec: 950,
			FiredWarnings:       fired,
		}, bundle)
		if res1.Decision != DecisionWarn || res1.Tier != 8 || res1.WarnThresholdSec != 60 {
			t.Fatalf("expected tightest crossed WARN 60s on jump, got %+v", res1)
		}
		fired[res1.WarnKey] = true

		// Subsequent evaluation at 40s remaining MUST return ALLOW (NextDeadlineSec=10 for 30s threshold),
		// NEVER retroactively firing superseded looser threshold 300s!
		res2 := Evaluate(EvalInput{
			PackageID:           "com.game.jump",
			NowUTC:              baseMonUTC,
			TimezoneOffsetMin:   480,
			PackageUsedTodaySec: 960,
			FiredWarnings:       fired,
		}, bundle)
		if res2.Decision != DecisionAllow || res2.Tier != 9 || res2.NextDeadlineSec != 10 {
			t.Fatalf("expected ALLOW (NextDeadlineSec=10) without backward 300s WARN, got %+v", res2)
		}

		// Crossing tighter threshold 30s at 20s remaining MUST still fire 30s WARN once.
		res3 := Evaluate(EvalInput{
			PackageID:           "com.game.jump",
			NowUTC:              baseMonUTC,
			TimezoneOffsetMin:   480,
			PackageUsedTodaySec: 980,
			FiredWarnings:       fired,
		}, bundle)
		if res3.Decision != DecisionWarn || res3.Tier != 8 || res3.WarnThresholdSec != 30 {
			t.Fatalf("expected WARN 30s at rem=20s, got %+v", res3)
		}
		fired[res3.WarnKey] = true

		// Subsequent tick at 15s remaining MUST return ALLOW (never 60s or 300s backwards!).
		res4 := Evaluate(EvalInput{
			PackageID:           "com.game.jump",
			NowUTC:              baseMonUTC,
			TimezoneOffsetMin:   480,
			PackageUsedTodaySec: 985,
			FiredWarnings:       fired,
		}, bundle)
		if res4.Decision != DecisionAllow || res4.Tier != 9 || res4.NextDeadlineSec != 15 {
			t.Fatalf("expected ALLOW (NextDeadlineSec=15) after 30s WARN fired, got %+v", res4)
		}
	})

	t.Run("Grant payload nested target never acts as global wildcard", func(t *testing.T) {
		bundle := protocol.PolicyBundle{
			Rules: []protocol.PolicyRule{
				mustRule("r_blk_a", RuleTypeAppBlock, 10, true, `{"package_id":"com.game.a","action":"hard_block"}`),
				mustRule("r_blk_b", RuleTypeAppBlock, 10, true, `{"package_id":"com.game.b","action":"hard_block"}`),
			},
			ActiveGrants: []protocol.TemporaryGrant{
				{
					ID:                "grt_nested_pkg",
					ModuleID:          ModuleID,
					OverrideHardBlock: true,
					ExpiresAt:         baseMonUTC.Add(15 * time.Minute),
					Payload:           json.RawMessage(`{"target":{"type":"package","value":"com.game.a"}}`),
				},
				{
					ID:                "grt_invalid_target",
					ModuleID:          ModuleID,
					OverrideHardBlock: true,
					ExpiresAt:         baseMonUTC.Add(15 * time.Minute),
					Payload:           json.RawMessage(`{"target":{"type":"bogus","value":"x"}}`),
				},
			},
		}
		resA := Evaluate(EvalInput{PackageID: "com.game.a", NowUTC: baseMonUTC}, bundle)
		if resA.Decision != DecisionAllow || resA.Tier != 2 || resA.GrantID != "grt_nested_pkg" {
			t.Fatalf("expected nested target grant to allow com.game.a, got %+v", resA)
		}
		resB := Evaluate(EvalInput{PackageID: "com.game.b", NowUTC: baseMonUTC}, bundle)
		if resB.Decision != DecisionHardBlock || resB.Tier != 4 {
			t.Fatalf("nested target grant for com.game.a MUST NOT unlock com.game.b, got %+v", resB)
		}

		// Flat target_type/target_value app_group grant
		bundleGrp := protocol.PolicyBundle{
			Rules: []protocol.PolicyRule{
				mustRule("r_blk_a", RuleTypeAppBlock, 10, true, `{"package_id":"com.game.a","action":"hard_block"}`),
				mustRule("r_blk_b", RuleTypeAppBlock, 10, true, `{"package_id":"com.game.b","action":"hard_block"}`),
			},
			ActiveGrants: []protocol.TemporaryGrant{
				{
					ID:                "grt_flat_ag",
					ModuleID:          ModuleID,
					OverrideHardBlock: true,
					ExpiresAt:         baseMonUTC.Add(15 * time.Minute),
					Payload:           json.RawMessage(`{"target_type":"app_group","target_value":"ag_1"}`),
				},
			},
		}
		groups := map[string][]string{"ag_1": {"com.game.a"}}
		if res := Evaluate(EvalInput{PackageID: "com.game.a", NowUTC: baseMonUTC, AppGroups: groups}, bundleGrp); res.Decision != DecisionAllow || res.Tier != 2 {
			t.Fatalf("expected flat app_group grant to allow com.game.a, got %+v", res)
		}
		if res := Evaluate(EvalInput{PackageID: "com.game.b", NowUTC: baseMonUTC, AppGroups: groups}, bundleGrp); res.Decision != DecisionHardBlock {
			t.Fatalf("expected flat app_group grant NOT to unlock com.game.b, got %+v", res)
		}
	})

	t.Run("parseHHMM rejects sign-prefixed non-digit strings", func(t *testing.T) {
		badPayloads := []string{
			`{"target":{"type":"global","value":"*"},"days_of_week":[1],"start_local_time":"+1:00","end_local_time":"07:00","action":"hard_block"}`,
			`{"target":{"type":"global","value":"*"},"days_of_week":[1],"start_local_time":"01:00","end_local_time":"01:+5","action":"hard_block"}`,
			`{"target":{"type":"global","value":"*"},"days_of_week":[1],"start_local_time":"-1:00","end_local_time":"07:00","action":"hard_block"}`,
		}
		for _, p := range badPayloads {
			if err := ValidateRulePayload(RuleTypeScheduleBlock, 1, json.RawMessage(p)); err == nil {
				t.Fatalf("expected schedule_block validation error for %s", p)
			}
		}
	})

	t.Run("BE-02 Tier 7 warn exhaustion with cooldown=0 preserves tighter daily_quota hard_block NextDeadlineSec", func(t *testing.T) {
		bundle := protocol.PolicyBundle{
			Rules: []protocol.PolicyRule{
				mustRule("r_sess_warn", RuleTypeSessionLimit, 10, true, `{"package_id":"com.warnclobber.app","max_continuous_sec":1,"cooldown_sec":0,"action":"warn"}`),
				mustRule("r_dq_hard", RuleTypeDailyQuota, 10, true, `{"package_id":"com.warnclobber.app","weekday_limit_sec":3,"weekend_limit_sec":3,"action":"hard_block"}`),
			},
		}
		res := Evaluate(EvalInput{
			PackageID:            "com.warnclobber.app",
			NowUTC:               baseMonUTC,
			TimezoneOffsetMin:    480,
			PackageUsedTodaySec:  1,
			ContinuousSessionSec: 1,
		}, bundle)
		if res.Decision != DecisionWarn || res.Tier != 7 || res.RuleID != "r_sess_warn" {
			t.Fatalf("expected Tier 7 WARN from r_sess_warn, got %+v", res)
		}
		if res.NextDeadlineSec != 2 {
			t.Fatalf("expected NextDeadlineSec=2 folded from concurrent daily_quota hard_block, got %d (%+v)", res.NextDeadlineSec, res)
		}
	})

	t.Run("BE-02 Tier 6 warn exhaustion preserves tighter upcoming schedule_block and session_limit NextDeadlineSec", func(t *testing.T) {
		// baseMonUTC is 2026-12-14 06:00:00 UTC == 14:00:00 UTC+8 (Monday).
		// Schedule starts at 14:05 (300s away); session_limit hard_block has 45s left -> NextDeadlineSec MUST be 45!
		bundle := protocol.PolicyBundle{
			Rules: []protocol.PolicyRule{
				mustRule("r_dq_warn", RuleTypeDailyQuota, 10, true, `{"package_id":"com.warnclobber.t6","weekday_limit_sec":10,"weekend_limit_sec":10,"action":"warn"}`),
				mustRule("r_sched_upcoming", RuleTypeScheduleBlock, 10, true, `{"package_id":"com.warnclobber.t6","days_of_week":[1],"start_local_time":"14:05","end_local_time":"15:00","action":"hard_block"}`),
				mustRule("r_sess_hard", RuleTypeSessionLimit, 10, true, `{"package_id":"com.warnclobber.t6","max_continuous_sec":60,"cooldown_sec":120,"action":"hard_block"}`),
			},
		}
		res := Evaluate(EvalInput{
			PackageID:            "com.warnclobber.t6",
			NowUTC:               baseMonUTC,
			TimezoneOffsetMin:    480,
			PackageUsedTodaySec:  10,
			ContinuousSessionSec: 15,
		}, bundle)
		if res.Decision != DecisionWarn || res.Tier != 6 || res.RuleID != "r_dq_warn" {
			t.Fatalf("expected Tier 6 WARN from r_dq_warn, got %+v", res)
		}
		if res.NextDeadlineSec != 45 {
			t.Fatalf("expected NextDeadlineSec=45 folded from session_limit hard_block, got %d (%+v)", res.NextDeadlineSec, res)
		}

		// Without session_limit, upcoming schedule_block (300s away) must still win over secUntilMidnight (36000s)!
		bundleSchedOnly := protocol.PolicyBundle{
			Rules: []protocol.PolicyRule{
				mustRule("r_dq_warn", RuleTypeDailyQuota, 10, true, `{"package_id":"com.warnclobber.t6","weekday_limit_sec":10,"weekend_limit_sec":10,"action":"warn"}`),
				mustRule("r_sched_upcoming", RuleTypeScheduleBlock, 10, true, `{"package_id":"com.warnclobber.t6","days_of_week":[1],"start_local_time":"14:05","end_local_time":"15:00","action":"hard_block"}`),
			},
		}
		resSched := Evaluate(EvalInput{
			PackageID:           "com.warnclobber.t6",
			NowUTC:              baseMonUTC,
			TimezoneOffsetMin:   480,
			PackageUsedTodaySec: 10,
		}, bundleSchedOnly)
		if resSched.Decision != DecisionWarn || resSched.Tier != 6 || resSched.NextDeadlineSec != 300 {
			t.Fatalf("expected Tier 6 WARN with NextDeadlineSec=300 (upcoming schedule), got %+v", resSched)
		}
	})
}


