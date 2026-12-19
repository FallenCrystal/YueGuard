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

func TestValidateRulePayloadAndNoConflict(t *testing.T) {
	validCases := []struct {
		name     string
		ruleType string
		payload  string
	}{
		{"daily_quota canonical package", RuleTypeDailyQuota, `{"target":{"type":"package","value":"com.game.a"},"weekday_limit_sec":3600,"weekend_limit_sec":7200,"warn_thresholds_sec":[300,60],"action":"hard_block"}`},
		{"daily_quota multi-packages shared", RuleTypeDailyQuota, `{"target":{"type":"packages","packages":["com.game.a","com.game.b"]},"quota_mode":"shared","weekday_limit_sec":3600,"weekend_limit_sec":7200,"action":"hard_block"}`},
		{"daily_quota multi-packages per_app temporary", RuleTypeDailyQuota, `{"target":{"type":"packages","packages":["com.game.a","com.game.b"]},"quota_mode":"per_app","effective_from":"2026-06-15","effective_to":"2026-06-20","days_of_week":[1,2,3,4,5],"weekday_limit_sec":1800,"weekend_limit_sec":3600,"label":"Exam quota"}`},
		{"daily_quota shorthand", RuleTypeDailyQuota, `{"package_id":"com.game.a","daily_limit_sec":1800,"action":"soft_block"}`},
		{"daily_quota global wildcard", RuleTypeDailyQuota, `{"target":"*","weekday_limit_sec":7200}`},
		{"daily_quota weekday zero weekend positive", RuleTypeDailyQuota, `{"package_id":"com.game.a","weekday_limit_sec":0,"weekend_limit_sec":3600}`},
		{"daily_quota weekday positive weekend zero", RuleTypeDailyQuota, `{"package_id":"com.game.a","weekday_limit_sec":3600,"weekend_limit_sec":0}`},
		{"session_limit packages", RuleTypeSessionLimit, `{"target":{"type":"packages","packages":["com.video.a","com.video.b"]},"max_continuous_sec":1800,"cooldown_sec":600,"warn_thresholds_sec":[120],"action":"soft_block"}`},
		{"blocklist global overnight", RuleTypeBlocklist, `{"target":{"type":"global","value":"*"},"days_of_week":[1,2,3,4,5],"start_local_time":"22:00","end_local_time":"07:00","action":"hard_block","label":"Bedtime"}`},
		{"blocklist 24:00 end", RuleTypeBlocklist, `{"target":"global","days_of_week":[6,7],"start_local_time":"20:00","end_local_time":"24:00","action":"soft_block"}`},
		{"blocklist all-day multi-packages temporary", RuleTypeBlocklist, `{"target":{"type":"packages","packages":["com.game.a","com.game.b"]},"effective_from":"2026-06-15","effective_to":"2026-06-15","action":"hard_block","label":"Exam day"}`},
		{"allowlist global all-day", RuleTypeAllowlist, `{"target":"*","bypass_quotas":true,"label":"Holiday"}`},
		{"allowlist multi-packages scheduled without quota bypass", RuleTypeAllowlist, `{"target":{"type":"packages","packages":["com.edu.math","com.edu.dict"]},"days_of_week":[1,2,3,4,5],"start_local_time":"19:00","end_local_time":"21:00","bypass_quotas":false,"label":"Homework window"}`},
		{"allowlist single-bound effective_to", RuleTypeAllowlist, `{"packages":["com.edu.math"],"effective_to":"2026-12-31"}`},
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
		{"removed app_block rejected", "app_block", 1, `{"package_id":"com.a","action":"hard_block"}`},
		{"removed schedule_block rejected", "schedule_block", 1, `{"target":"*","days_of_week":[1],"start_local_time":"22:00","end_local_time":"07:00"}`},
		{"removed whitelist rejected", "whitelist", 1, `{"package_id":"com.a"}`},
		{"category target object rejected", RuleTypeBlocklist, 1, `{"target":{"type":"category","value":"games"},"action":"hard_block"}`},
		{"category shorthand rejected", RuleTypeDailyQuota, 1, `{"category":"games","weekday_limit_sec":60}`},
		{"missing target", RuleTypeDailyQuota, 1, `{"weekday_limit_sec":60}`},
		{"empty packages target rejected", RuleTypeBlocklist, 1, `{"target":{"type":"packages","packages":[]},"action":"hard_block"}`},
		{"invalid quota_mode", RuleTypeDailyQuota, 1, `{"package_id":"com.a","quota_mode":"invalid","weekday_limit_sec":60}`},
		{"daily_quota negative limit", RuleTypeDailyQuota, 1, `{"package_id":"com.a","weekday_limit_sec":-1}`},
		{"daily_quota exceeds 86400", RuleTypeDailyQuota, 1, `{"package_id":"com.a","weekday_limit_sec":86401}`},
		{"daily_quota both zero", RuleTypeDailyQuota, 1, `{"package_id":"com.a","weekday_limit_sec":0,"weekend_limit_sec":0}`},
		{"daily_quota shorthand zero", RuleTypeDailyQuota, 1, `{"package_id":"com.a","daily_limit_sec":0}`},
		{"daily_quota single omitted zero", RuleTypeDailyQuota, 1, `{"package_id":"com.a","weekday_limit_sec":0}`},
		{"session_limit zero max", RuleTypeSessionLimit, 1, `{"package_id":"com.a","max_continuous_sec":0}`},
		{"blocklist empty days", RuleTypeBlocklist, 1, `{"target":"*","days_of_week":[]}`},
		{"blocklist day 0", RuleTypeBlocklist, 1, `{"target":"*","days_of_week":[0]}`},
		{"blocklist equal start/end", RuleTypeBlocklist, 1, `{"target":"*","start_local_time":"22:00","end_local_time":"22:00"}`},
		{"blocklist only start_local_time", RuleTypeBlocklist, 1, `{"target":"*","start_local_time":"22:00"}`},
		{"blocklist warn action rejected", RuleTypeBlocklist, 1, `{"target":"*","action":"warn"}`},
		{"invalid effective_from format", RuleTypeAllowlist, 1, `{"target":"*","effective_from":"2026/06/15"}`},
		{"effective_from after effective_to", RuleTypeAllowlist, 1, `{"target":"*","effective_from":"2026-06-20","effective_to":"2026-06-15"}`},
		{"sign-prefixed start time", RuleTypeBlocklist, 1, `{"target":"*","start_local_time":"+1:00","end_local_time":"07:00"}`},
		{"sign-prefixed end time", RuleTypeBlocklist, 1, `{"target":"*","start_local_time":"01:00","end_local_time":"01:+5"}`},
	}
	for _, tc := range invalidCases {
		t.Run("invalid/"+tc.name, func(t *testing.T) {
			if err := ValidateRulePayload(tc.ruleType, tc.schemaVersion, json.RawMessage(tc.payload)); err == nil {
				t.Fatalf("expected error for invalid payload, got nil")
			}
		})
	}

	t.Run("allowlist and blocklist coexist without conflict", func(t *testing.T) {
		existing := []protocol.PolicyRule{
			mustRule("r1", RuleTypeBlocklist, 100, true, `{"target":{"type":"packages","packages":["com.game.x"]},"action":"hard_block"}`),
		}
		cand := mustRule("r2", RuleTypeAllowlist, 200, true, `{"target":{"type":"packages","packages":["com.game.x"]}}`)
		if err := CheckRuleConflict(cand, existing); err != nil {
			t.Fatalf("allowlist and blocklist should coexist via priority, got error: %v", err)
		}
	})
}

func TestEvaluateFlexiblePrecedence(t *testing.T) {
	// Mon 2026-06-15 14:00:00 UTC+8 (06:00:00 UTC)
	baseMonUTC := time.Date(2026, 6, 15, 6, 0, 0, 0, time.UTC)
	loc := time.FixedZone("UTC+8", 480*60)

	t.Run("Tier 1 system mandatory whitelist beats high-priority blocklist", func(t *testing.T) {
		bundle := protocol.PolicyBundle{
			Rules: []protocol.PolicyRule{
				mustRule("r_block", RuleTypeBlocklist, 1000, true, `{"target":"*","action":"hard_block"}`),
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

	t.Run("Tier 2 grant override_hard_block false vs true against Tier 3 hard_block blocklist", func(t *testing.T) {
		bundle := protocol.PolicyBundle{
			Rules: []protocol.PolicyRule{
				mustRule("r_block", RuleTypeBlocklist, 100, true, `{"package_id":"com.game.a","action":"hard_block","label":"Blocked"}`),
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

		// override_hard_block=false MUST NOT bypass HARD_BLOCK blocklist
		res := Evaluate(EvalInput{PackageID: "com.game.a", NowUTC: baseMonUTC, TimezoneOffsetMin: 480}, bundle)
		if res.Decision != DecisionHardBlock || res.Tier != 3 || res.RuleID != "r_block" {
			t.Fatalf("expected Tier 3 HARD_BLOCK when override_hard_block=false, got %+v", res)
		}

		// override_hard_block=true DOES bypass blocklist at Tier 2
		bundle.ActiveGrants[0].OverrideHardBlock = true
		res = Evaluate(EvalInput{PackageID: "com.game.a", NowUTC: baseMonUTC, TimezoneOffsetMin: 480}, bundle)
		if res.Decision != DecisionAllow || res.Tier != 2 || res.GrantID != "grt_normal" || res.RemainingSec != 600 || res.NextDeadlineSec != 600 {
			t.Fatalf("expected Tier 2 ALLOW with 600s remaining, got %+v", res)
		}
	})

	t.Run("Tier 2 normal grant overrides soft_block blocklist, daily_quota, session_limit", func(t *testing.T) {
		bundle := protocol.PolicyBundle{
			Rules: []protocol.PolicyRule{
				mustRule("r_quota", RuleTypeDailyQuota, 100, true, `{"package_id":"com.game.a","weekday_limit_sec":600,"action":"hard_block"}`),
				mustRule("r_soft", RuleTypeBlocklist, 100, true, `{"target":"*","days_of_week":[1],"start_local_time":"13:00","end_local_time":"15:00","action":"soft_block"}`),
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
			t.Fatalf("expected Tier 2 ALLOW overriding soft_block & quota, got %+v", res)
		}
	})

	t.Run("Tier 3 priority allowlist vs blocklist: higher priority wins, equal priority favors blocklist", func(t *testing.T) {
		// Allowlist priority 200 > Blocklist priority 100 => ALLOW!
		bundleAllowWins := protocol.PolicyBundle{
			Rules: []protocol.PolicyRule{
				mustRule("r_blk", RuleTypeBlocklist, 100, true, `{"target":"*","action":"hard_block","label":"Default block"}`),
				mustRule("r_alw", RuleTypeAllowlist, 200, true, `{"target":{"type":"packages","packages":["com.edu.dict","com.tencent.mm"]},"label":"Allowed study/chat"}`),
			},
		}
		resDict := Evaluate(EvalInput{PackageID: "com.edu.dict", NowUTC: baseMonUTC, TimezoneOffsetMin: 480}, bundleAllowWins)
		if resDict.Decision != DecisionAllow || resDict.Tier != 3 || resDict.RuleID != "r_alw" || resDict.RuleType != RuleTypeAllowlist {
			t.Fatalf("expected Tier 3 ALLOW when allowlist priority (200) > blocklist (100), got %+v", resDict)
		}
		resGame := Evaluate(EvalInput{PackageID: "com.game.a", NowUTC: baseMonUTC, TimezoneOffsetMin: 480}, bundleAllowWins)
		if resGame.Decision != DecisionHardBlock || resGame.Tier != 3 || resGame.RuleID != "r_blk" {
			t.Fatalf("expected Tier 3 HARD_BLOCK for non-allowlisted app, got %+v", resGame)
		}

		// Equal priority (100 == 100) => blocklist wins (fail-closed)
		bundleTie := protocol.PolicyBundle{
			Rules: []protocol.PolicyRule{
				mustRule("r_blk", RuleTypeBlocklist, 100, true, `{"package_id":"com.game.a","action":"hard_block"}`),
				mustRule("r_alw", RuleTypeAllowlist, 100, true, `{"package_id":"com.game.a"}`),
			},
		}
		resTie := Evaluate(EvalInput{PackageID: "com.game.a", NowUTC: baseMonUTC, TimezoneOffsetMin: 480}, bundleTie)
		if resTie.Decision != DecisionHardBlock || resTie.Tier != 3 || resTie.RuleID != "r_blk" {
			t.Fatalf("expected Tier 3 HARD_BLOCK on equal priority tie, got %+v", resTie)
		}

		// Blocklist priority 300 > Allowlist priority 200 => HARD_BLOCK!
		bundleBlockWins := protocol.PolicyBundle{
			Rules: []protocol.PolicyRule{
				mustRule("r_alw", RuleTypeAllowlist, 200, true, `{"package_id":"com.game.a"}`),
				mustRule("r_blk_high", RuleTypeBlocklist, 300, true, `{"package_id":"com.game.a","days_of_week":[1],"start_local_time":"14:00","end_local_time":"15:00","action":"hard_block","label":"Class time"}`),
			},
		}
		resBlock := Evaluate(EvalInput{PackageID: "com.game.a", NowUTC: baseMonUTC, TimezoneOffsetMin: 480}, bundleBlockWins)
		if resBlock.Decision != DecisionHardBlock || resBlock.Tier != 3 || resBlock.RuleID != "r_blk_high" || resBlock.NextDeadlineSec != 3600 {
			t.Fatalf("expected Tier 3 HARD_BLOCK with 3600s deadline, got %+v", resBlock)
		}
	})

	t.Run("Tier 3 scheduled allowlist with bypass_quotas=false overrides blocklist but respects daily_quota", func(t *testing.T) {
		bundle := protocol.PolicyBundle{
			Rules: []protocol.PolicyRule{
				mustRule("r_blk", RuleTypeBlocklist, 100, true, `{"target":"*","action":"hard_block"}`),
				mustRule("r_alw", RuleTypeAllowlist, 200, true, `{"target":{"type":"packages","packages":["com.game.a"]},"days_of_week":[1],"start_local_time":"13:30","end_local_time":"14:30","bypass_quotas":false}`),
				mustRule("r_dq", RuleTypeDailyQuota, 100, true, `{"package_id":"com.game.a","weekday_limit_sec":1800,"action":"hard_block"}`),
			},
		}
		// At 14:00 with 1200s used -> 600s quota remaining (< 1800s until 14:30) -> ALLOW with rem=600, nextDeadline=600
		resOK := Evaluate(EvalInput{PackageID: "com.game.a", NowUTC: baseMonUTC, TimezoneOffsetMin: 480, PackageUsedTodaySec: 1200}, bundle)
		if resOK.Decision != DecisionAllow || resOK.Tier != 7 || resOK.RemainingSec != 600 || resOK.NextDeadlineSec != 600 {
			t.Fatalf("expected ALLOW with 600s remaining, got %+v", resOK)
		}
		// At 14:00 with 1800s used -> daily_quota exhausted -> HARD_BLOCK!
		resExhaust := Evaluate(EvalInput{PackageID: "com.game.a", NowUTC: baseMonUTC, TimezoneOffsetMin: 480, PackageUsedTodaySec: 1800}, bundle)
		if resExhaust.Decision != DecisionHardBlock || resExhaust.Tier != 4 || resExhaust.RuleID != "r_dq" {
			t.Fatalf("expected Tier 4 HARD_BLOCK when quota exhausted under bypass_quotas=false, got %+v", resExhaust)
		}
	})

	t.Run("Tier 3 overnight blocklist 22:00-07:00 days 1..5 + skew rollback immunity", func(t *testing.T) {
		bundle := protocol.PolicyBundle{
			Rules: []protocol.PolicyRule{
				mustRule("r_bed", RuleTypeBlocklist, 100, true, `{"target":"*","days_of_week":[1,2,3,4,5],"start_local_time":"22:00","end_local_time":"07:00","action":"hard_block","label":"Bedtime"}`),
			},
		}
		cases := []struct {
			name     string
			local    time.Time
			skewMs   int64
			wantDec  Decision
			wantTier int
		}{
			{"Mon 22:30 blocked", time.Date(2026, 6, 15, 22, 30, 0, 0, loc), 0, DecisionHardBlock, 3},
			{"Tue 06:30 blocked (Mon carryover)", time.Date(2026, 6, 16, 6, 30, 0, 0, loc), 0, DecisionHardBlock, 3},
			{"Sat 06:30 blocked (Fri carryover)", time.Date(2026, 6, 20, 6, 30, 0, 0, loc), 0, DecisionHardBlock, 3},
			{"Mon 06:30 allowed (Sun not in days)", time.Date(2026, 6, 15, 6, 30, 0, 0, loc), 0, DecisionAllow, 7},
			{"Sat 22:30 allowed", time.Date(2026, 6, 20, 22, 30, 0, 0, loc), 0, DecisionAllow, 7},
			{"Mon 20:30 device clock with -2h skew blocked", time.Date(2026, 6, 15, 20, 30, 0, 0, loc), -7200_000, DecisionHardBlock, 3},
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

	t.Run("Temporary rules with effective_from and effective_to (incl. overnight carryover)", func(t *testing.T) {
		bundle := protocol.PolicyBundle{
			Rules: []protocol.PolicyRule{
				mustRule("r_temp_blk", RuleTypeBlocklist, 300, true, `{
					"target":{"type":"packages","packages":["com.game.a"]},
					"effective_from":"2026-06-16",
					"effective_to":"2026-06-17",
					"start_local_time":"22:00",
					"end_local_time":"07:00",
					"action":"hard_block",
					"label":"Exam nights"
				}`),
			},
		}
		// Before effective_from (Jun 15 23:00) -> ALLOW
		resBefore := Evaluate(EvalInput{PackageID: "com.game.a", NowUTC: time.Date(2026, 6, 15, 23, 0, 0, 0, loc).UTC(), TimezoneOffsetMin: 480}, bundle)
		if resBefore.Decision != DecisionAllow || resBefore.NextDeadlineSec != 23*3600 {
			t.Fatalf("expected ALLOW before effective_from with 23h nextDeadline, got %+v", resBefore)
		}
		// On effective_from morning (Jun 16 06:00) -> prevDate is Jun 15 (outside range!) -> ALLOW
		resEarlyMorning := Evaluate(EvalInput{PackageID: "com.game.a", NowUTC: time.Date(2026, 6, 16, 6, 0, 0, 0, loc).UTC(), TimezoneOffsetMin: 480}, bundle)
		if resEarlyMorning.Decision != DecisionAllow {
			t.Fatalf("expected ALLOW on Jun 16 06:00 (prevDate Jun 15 outside range), got %+v", resEarlyMorning)
		}
		// On effective_from evening (Jun 16 22:30) -> HARD_BLOCK
		resActive := Evaluate(EvalInput{PackageID: "com.game.a", NowUTC: time.Date(2026, 6, 16, 22, 30, 0, 0, loc).UTC(), TimezoneOffsetMin: 480}, bundle)
		if resActive.Decision != DecisionHardBlock || resActive.Tier != 3 {
			t.Fatalf("expected HARD_BLOCK on Jun 16 22:30, got %+v", resActive)
		}
		// Morning after effective_to (Jun 18 06:30) -> prevDate is Jun 17 (in range!) -> HARD_BLOCK until 07:00
		resCarryover := Evaluate(EvalInput{PackageID: "com.game.a", NowUTC: time.Date(2026, 6, 18, 6, 30, 0, 0, loc).UTC(), TimezoneOffsetMin: 480}, bundle)
		if resCarryover.Decision != DecisionHardBlock || resCarryover.NextDeadlineSec != 1800 {
			t.Fatalf("expected HARD_BLOCK on Jun 18 06:30 carryover with 1800s left, got %+v", resCarryover)
		}
		// After effective_to evening (Jun 18 22:30) -> ALLOW forever (NextDeadlineSec == 0)
		resExpired := Evaluate(EvalInput{PackageID: "com.game.a", NowUTC: time.Date(2026, 6, 18, 22, 30, 0, 0, loc).UTC(), TimezoneOffsetMin: 480}, bundle)
		if resExpired.Decision != DecisionAllow || resExpired.NextDeadlineSec != 0 {
			t.Fatalf("expected ALLOW with NextDeadlineSec=0 after expiry, got %+v", resExpired)
		}
	})

	t.Run("Tier 4 daily_quota per_app vs shared mode and ANY exhausted blocks", func(t *testing.T) {
		bundle := protocol.PolicyBundle{
			Rules: []protocol.PolicyRule{
				mustRule("r_per_app", RuleTypeDailyQuota, 100, true, `{
					"target":{"type":"packages","packages":["com.game.a","com.game.b"]},
					"quota_mode":"per_app",
					"weekday_limit_sec":1800,
					"weekend_limit_sec":1800,
					"action":"hard_block"
				}`),
				mustRule("r_shared", RuleTypeDailyQuota, 100, true, `{
					"target":{"type":"packages","packages":["com.game.a","com.game.b"]},
					"quota_mode":"shared",
					"weekday_limit_sec":2700,
					"weekend_limit_sec":2700,
					"action":"hard_block"
				}`),
			},
		}

		// Case 1: game.a=1800s, game.b=0s -> per_app blocks game.a, while game.b is ALLOWED (min(1800, 900) = 900s left!)
		used1 := map[string]int64{"com.game.a": 1800, "com.game.b": 0}
		resA1 := Evaluate(EvalInput{
			PackageID: "com.game.a", NowUTC: baseMonUTC, TimezoneOffsetMin: 480,
			PackageUsedTodaySec: 1800, UsedTodayByPackageSec: used1,
		}, bundle)
		if resA1.Decision != DecisionHardBlock || resA1.Tier != 4 || resA1.RuleID != "r_per_app" {
			t.Fatalf("expected r_per_app to block com.game.a, got %+v", resA1)
		}
		resB1 := Evaluate(EvalInput{
			PackageID: "com.game.b", NowUTC: baseMonUTC, TimezoneOffsetMin: 480,
			PackageUsedTodaySec: 0, UsedTodayByPackageSec: used1,
		}, bundle)
		if resB1.Decision != DecisionAllow || resB1.RemainingSec != 900 || resB1.NextDeadlineSec != 900 {
			t.Fatalf("expected com.game.b ALLOW with 900s remaining (from shared pool), got %+v", resB1)
		}

		// Case 2: game.a=1200s, game.b=1500s -> neither hit 1800s per_app, BUT shared sum=2700s exhausted -> BOTH blocked!
		used2 := map[string]int64{"com.game.a": 1200, "com.game.b": 1500}
		for _, pkg := range []string{"com.game.a", "com.game.b"} {
			res := Evaluate(EvalInput{
				PackageID: pkg, NowUTC: baseMonUTC, TimezoneOffsetMin: 480,
				PackageUsedTodaySec: used2[pkg], UsedTodayByPackageSec: used2,
			}, bundle)
			if res.Decision != DecisionHardBlock || res.Tier != 4 || res.RuleID != "r_shared" {
				t.Fatalf("expected r_shared to block %s when shared pool exhausted, got %+v", pkg, res)
			}
		}
	})

	t.Run("Tier 4 daily_quota weekday vs weekend and app_group matching", func(t *testing.T) {
		bundle := protocol.PolicyBundle{
			Rules: []protocol.PolicyRule{
				mustRule("r_grp", RuleTypeDailyQuota, 100, true, `{"target":{"type":"app_group","value":"ag_games"},"quota_mode":"shared","weekday_limit_sec":1800,"weekend_limit_sec":3600,"action":"hard_block"}`),
			},
		}
		resMon := Evaluate(EvalInput{
			PackageID:         "com.game.a",
			NowUTC:            baseMonUTC,
			TimezoneOffsetMin: 480,
			GroupUsedTodaySec: map[string]int64{"ag_games": 2000},
			AppGroups:         map[string][]string{"ag_games": {"com.game.a", "com.game.b"}},
		}, bundle)
		if resMon.Decision != DecisionHardBlock || resMon.Tier != 4 {
			t.Fatalf("expected Tier 4 HARD_BLOCK on weekday, got %+v", resMon)
		}

		satUTC := time.Date(2026, 6, 20, 6, 0, 0, 0, time.UTC)
		resSat := Evaluate(EvalInput{
			PackageID:         "com.game.a",
			NowUTC:            satUTC,
			TimezoneOffsetMin: 480,
			GroupUsedTodaySec: map[string]int64{"ag_games": 2000},
			AppGroups:         map[string][]string{"ag_games": {"com.game.a", "com.game.b"}},
		}, bundle)
		if resSat.Decision != DecisionAllow || resSat.Tier != 7 || resSat.RemainingSec != 1600 || resSat.NextDeadlineSec != 1600 {
			t.Fatalf("expected Tier 7 ALLOW with 1600s left on weekend, got %+v", resSat)
		}
	})

	t.Run("Tier 5 session_limit continuous exhaustion and active cooldown", func(t *testing.T) {
		bundle := protocol.PolicyBundle{
			Rules: []protocol.PolicyRule{
				mustRule("r_sess", RuleTypeSessionLimit, 100, true, `{"package_id":"com.video.a","max_continuous_sec":1200,"cooldown_sec":300,"action":"soft_block"}`),
			},
		}
		res := Evaluate(EvalInput{
			PackageID:            "com.video.a",
			NowUTC:               baseMonUTC,
			TimezoneOffsetMin:    480,
			ContinuousSessionSec: 1200,
		}, bundle)
		if res.Decision != DecisionSoftBlock || res.Tier != 5 || res.Reason != "session_limit_exhausted" || res.CooldownSec != 300 {
			t.Fatalf("expected Tier 5 SOFT_BLOCK session exhausted, got %+v", res)
		}

		resCD := Evaluate(EvalInput{
			PackageID:            "com.video.a",
			NowUTC:               baseMonUTC,
			TimezoneOffsetMin:    480,
			ContinuousSessionSec: 0,
			CooldownUntilByRule:  map[string]time.Time{"r_sess": baseMonUTC.Add(180 * time.Second)},
		}, bundle)
		if resCD.Decision != DecisionSoftBlock || resCD.Tier != 5 || resCD.Reason != "session_cooldown" || resCD.CooldownSec != 180 || resCD.NextDeadlineSec != 180 {
			t.Fatalf("expected Tier 5 SOFT_BLOCK active cooldown 180s, got %+v", resCD)
		}
	})

	t.Run("Tier 6 warning once-per-threshold and never fires superseded looser thresholds backwards", func(t *testing.T) {
		bundle := protocol.PolicyBundle{
			Rules: []protocol.PolicyRule{
				mustRule("r_jump", RuleTypeDailyQuota, 100, true, `{"package_id":"com.game.jump","weekday_limit_sec":1000,"warn_thresholds_sec":[300,60,30],"action":"hard_block"}`),
			},
		}
		fired := map[string]bool{}

		res1 := Evaluate(EvalInput{
			PackageID:           "com.game.jump",
			NowUTC:              baseMonUTC,
			TimezoneOffsetMin:   480,
			PackageUsedTodaySec: 950,
			FiredWarnings:       fired,
		}, bundle)
		if res1.Decision != DecisionWarn || res1.Tier != 6 || res1.WarnThresholdSec != 60 {
			t.Fatalf("expected tightest crossed WARN 60s on jump, got %+v", res1)
		}
		fired[res1.WarnKey] = true

		res2 := Evaluate(EvalInput{
			PackageID:           "com.game.jump",
			NowUTC:              baseMonUTC,
			TimezoneOffsetMin:   480,
			PackageUsedTodaySec: 960,
			FiredWarnings:       fired,
		}, bundle)
		if res2.Decision != DecisionAllow || res2.Tier != 7 || res2.NextDeadlineSec != 10 {
			t.Fatalf("expected ALLOW (NextDeadlineSec=10) without backward 300s WARN, got %+v", res2)
		}
	})

	t.Run("Grant payload nested target and packages target never act as wildcard", func(t *testing.T) {
		bundle := protocol.PolicyBundle{
			Rules: []protocol.PolicyRule{
				mustRule("r_blk_all", RuleTypeBlocklist, 100, true, `{"target":{"type":"packages","packages":["com.game.a","com.game.b"]},"action":"hard_block"}`),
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
					Payload:           json.RawMessage(`{"target":{"type":"category","value":"games"}}`),
				},
			},
		}
		resA := Evaluate(EvalInput{PackageID: "com.game.a", NowUTC: baseMonUTC}, bundle)
		if resA.Decision != DecisionAllow || resA.Tier != 2 || resA.GrantID != "grt_nested_pkg" {
			t.Fatalf("expected nested target grant to allow com.game.a, got %+v", resA)
		}
		resB := Evaluate(EvalInput{PackageID: "com.game.b", NowUTC: baseMonUTC}, bundle)
		if resB.Decision != DecisionHardBlock || resB.Tier != 3 {
			t.Fatalf("nested target grant for com.game.a MUST NOT unlock com.game.b, got %+v", resB)
		}
	})

	t.Run("Tier 4/5 warn exhaustion preserves tighter upcoming blocklist and session_limit NextDeadlineSec", func(t *testing.T) {
		bundle := protocol.PolicyBundle{
			Rules: []protocol.PolicyRule{
				mustRule("r_dq_warn", RuleTypeDailyQuota, 100, true, `{"package_id":"com.warnclobber.t6","weekday_limit_sec":10,"weekend_limit_sec":10,"action":"warn"}`),
				mustRule("r_blk_upcoming", RuleTypeBlocklist, 100, true, `{"package_id":"com.warnclobber.t6","days_of_week":[1],"start_local_time":"14:05","end_local_time":"15:00","action":"hard_block"}`),
				mustRule("r_sess_hard", RuleTypeSessionLimit, 100, true, `{"package_id":"com.warnclobber.t6","max_continuous_sec":60,"cooldown_sec":120,"action":"hard_block"}`),
			},
		}
		res := Evaluate(EvalInput{
			PackageID:            "com.warnclobber.t6",
			NowUTC:               baseMonUTC,
			TimezoneOffsetMin:    480,
			PackageUsedTodaySec:  10,
			ContinuousSessionSec: 15,
		}, bundle)
		if res.Decision != DecisionWarn || res.Tier != 4 || res.RuleID != "r_dq_warn" || res.NextDeadlineSec != 45 {
			t.Fatalf("expected Tier 4 WARN with NextDeadlineSec=45, got %+v", res)
		}

		bundleSchedOnly := protocol.PolicyBundle{
			Rules: []protocol.PolicyRule{
				mustRule("r_dq_warn", RuleTypeDailyQuota, 100, true, `{"package_id":"com.warnclobber.t6","weekday_limit_sec":10,"weekend_limit_sec":10,"action":"warn"}`),
				mustRule("r_blk_upcoming", RuleTypeBlocklist, 100, true, `{"package_id":"com.warnclobber.t6","days_of_week":[1],"start_local_time":"14:05","end_local_time":"15:00","action":"hard_block"}`),
			},
		}
		resSched := Evaluate(EvalInput{
			PackageID:           "com.warnclobber.t6",
			NowUTC:              baseMonUTC,
			TimezoneOffsetMin:   480,
			PackageUsedTodaySec: 10,
		}, bundleSchedOnly)
		if resSched.Decision != DecisionWarn || resSched.Tier != 4 || resSched.NextDeadlineSec != 300 {
			t.Fatalf("expected Tier 4 WARN with NextDeadlineSec=300 (upcoming blocklist), got %+v", resSched)
		}
	})
}

func TestReviewRegressionsH1M1M6M7(t *testing.T) {
	baseMonUTC := time.Date(2026, 12, 14, 6, 0, 0, 0, time.UTC) // Mon 14:00 UTC+8

	t.Run("H1 grantMatches fail-closed on empty/blank packages and missing target_type", func(t *testing.T) {
		for _, payload := range []string{
			`{"packages":[]}`,
			`{"packages":[""]}`,
			`{"packages":["   "]}`,
			`{"target_value":"com.game.a"}`,
			`{"target_id":"grp_1"}`,
		} {
			bundle := protocol.PolicyBundle{
				Rules: []protocol.PolicyRule{
					mustRule("r_blk", RuleTypeBlocklist, 100, true, `{"target":{"type":"packages","packages":["com.game.a"]},"action":"soft_block"}`),
				},
				ActiveGrants: []protocol.TemporaryGrant{
					{
						ID:        "g1",
						ModuleID:  ModuleID,
						ExpiresAt: baseMonUTC.Add(time.Hour),
						Payload:   json.RawMessage(payload),
					},
				},
			}
			res := Evaluate(EvalInput{
				PackageID:         "com.game.a",
				NowUTC:            baseMonUTC,
				TimezoneOffsetMin: 480,
			}, bundle)
			if res.Decision != DecisionSoftBlock || res.Tier != 3 {
				t.Fatalf("payload=%s should fail-closed (not match grant), got %+v", payload, res)
			}
		}
	})

	t.Run("M1 shared packages quota sums milliseconds before truncating seconds", func(t *testing.T) {
		bundle := protocol.PolicyBundle{
			Rules: []protocol.PolicyRule{
				mustRule("r_q", RuleTypeDailyQuota, 100, true, `{
					"target":{"type":"packages","packages":["com.a","com.b","com.c","com.d","com.e"]},
					"quota_mode":"shared",
					"weekday_limit_sec":4,
					"weekend_limit_sec":4,
					"action":"hard_block"
				}`),
			},
		}
		res := Evaluate(EvalInput{
			PackageID:         "com.a",
			NowUTC:            baseMonUTC,
			TimezoneOffsetMin: 480,
			UsedTodayByPackageMs: map[string]int64{
				"com.a": 900,
				"com.b": 900,
				"com.c": 900,
				"com.d": 900,
				"com.e": 900,
			},
		}, bundle)
		if res.Decision != DecisionHardBlock || res.Tier != 4 {
			t.Fatalf("expected shared 5x900ms=4.5s to exhaust 4s quota, got %+v", res)
		}
	})

	t.Run("M6 tier 4 and tier 5 blocks fold upcoming bypass allowlist nextStartSec", func(t *testing.T) {
		bundleT4 := protocol.PolicyBundle{
			Rules: []protocol.PolicyRule{
				mustRule("r_q", RuleTypeDailyQuota, 100, true, `{"package_id":"com.game.a","weekday_limit_sec":10,"weekend_limit_sec":10,"action":"hard_block"}`),
				mustRule("r_allow", RuleTypeAllowlist, 200, true, `{"package_id":"com.game.a","days_of_week":[1],"start_local_time":"14:05","end_local_time":"15:00","bypass_quotas":true}`),
			},
		}
		resT4 := Evaluate(EvalInput{
			PackageID:           "com.game.a",
			NowUTC:              baseMonUTC,
			TimezoneOffsetMin:   480,
			PackageUsedTodaySec: 10,
		}, bundleT4)
		if resT4.Decision != DecisionHardBlock || resT4.Tier != 4 || resT4.NextDeadlineSec != 300 {
			t.Fatalf("expected Tier 4 block to wake at 300s for bypass allowlist, got %+v", resT4)
		}

		bundleT5 := protocol.PolicyBundle{
			Rules: []protocol.PolicyRule{
				mustRule("r_s", RuleTypeSessionLimit, 100, true, `{"package_id":"com.game.a","max_continuous_sec":60,"cooldown_sec":900,"action":"hard_block"}`),
				mustRule("r_allow", RuleTypeAllowlist, 200, true, `{"package_id":"com.game.a","days_of_week":[1],"start_local_time":"14:05","end_local_time":"15:00","bypass_quotas":true}`),
			},
		}
		resT5 := Evaluate(EvalInput{
			PackageID:            "com.game.a",
			NowUTC:               baseMonUTC,
			TimezoneOffsetMin:    480,
			ContinuousSessionSec: 60,
		}, bundleT5)
		if resT5.Decision != DecisionHardBlock || resT5.Tier != 5 || resT5.NextDeadlineSec != 300 || resT5.CooldownSec != 900 {
			t.Fatalf("expected Tier 5 block to wake at 300s (keeping CooldownSec=900), got %+v", resT5)
		}
	})

	t.Run("M7 stray top-level packages on package/global target rejected", func(t *testing.T) {
		if err := ValidateRulePayload(RuleTypeBlocklist, 1, json.RawMessage(`{"package_id":"com.a","packages":["com.b"]}`)); err == nil {
			t.Fatalf("expected error for stray top-level packages on package target")
		}
		if err := ValidateRulePayload(RuleTypeBlocklist, 1, json.RawMessage(`{"target":{"type":"global","value":"*"},"packages":["com.b"]}`)); err == nil {
			t.Fatalf("expected error for stray top-level packages on global target")
		}
	})
}
