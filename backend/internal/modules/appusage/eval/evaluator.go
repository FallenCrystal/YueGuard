package eval

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"sort"
	"strings"
	"time"

	"github.com/fallencrystal/yueguard/internal/protocol"
)

// Decision is the enforcement outcome of the deterministic 9-tier app_usage evaluator.
type Decision string

const (
	DecisionAllow     Decision = "ALLOW"
	DecisionWarn      Decision = "WARN"
	DecisionSoftBlock Decision = "SOFT_BLOCK"
	DecisionHardBlock Decision = "HARD_BLOCK"
)

// DefaultSystemMandatoryWhitelist lists OS-critical packages that always pass Tier 1.
var DefaultSystemMandatoryWhitelist = []string{
	"com.yueguard.android",
	"com.android.systemui",
	"com.android.emergency",
	"com.android.dialer",
	"com.google.android.dialer",
	"com.android.phone",
	"com.android.launcher",
	"com.android.launcher3",
	"com.google.android.apps.nexuslauncher",
}

// EvalInput contains all deterministic inputs required to evaluate a foreground app locally or in server tests.
type EvalInput struct {
	PackageID            string
	Category             string
	NowUTC               time.Time
	ServerSkewMs         int64                // clock_skew_ms = device_wall - server_time (from HELLO_ACK)
	TimezoneOffsetMin    int                  // e.g., +480 for UTC+8, -300 for UTC-5
	PackageUsedTodaySec  int64                // cumulative today usage for PackageID
	CategoryUsedTodaySec map[string]int64     // cumulative today usage by category slug
	GroupUsedTodaySec    map[string]int64     // cumulative today usage by app_group_id
	GlobalUsedTodaySec   int64                // cumulative today usage across all apps
	ContinuousSessionSec int64                // continuous foreground session seconds for PackageID
	CooldownUntilByRule  map[string]time.Time // keyed by rule_id, compared against skew-adjusted UTC
	AppGroups            map[string][]string  // app_group_id (or name) -> []package_id
	FiredWarnings        map[string]bool      // key: "<rule_id>:<threshold_sec>"
	SystemWhitelist      []string             // optional extra mandatory system packages
}

// EvalResult is the deterministic outcome of Evaluate, including exact NextDeadlineSec for single-timer scheduling.
type EvalResult struct {
	Decision         Decision `json:"decision"`
	Tier             int      `json:"tier"`                         // 1..9
	RuleID           string   `json:"rule_id,omitempty"`
	RuleType         string   `json:"rule_type,omitempty"`
	GrantID          string   `json:"grant_id,omitempty"`
	Reason           string   `json:"reason"`
	RemainingSec     int64    `json:"remaining_sec"`                // -1 if unbounded; 0 if blocked/exhausted; >0 if bounded
	WarnThresholdSec int64    `json:"warn_threshold_sec,omitempty"` // populated when Decision == WARN
	WarnKey          string   `json:"warn_key,omitempty"`           // "<rule_id>:<threshold_sec>"
	NextDeadlineSec  int64    `json:"next_deadline_sec"`            // exact seconds until next transition (0 if none)
	CooldownSec      int64    `json:"cooldown_sec,omitempty"`       // remaining cooldown seconds when blocked by session_limit
}

type scoredCandidate struct {
	result   EvalResult
	scope    int // higher = narrower (package=4, app_group=3, category=2, global=1)
	priority int // lower = higher precedence
	ruleID   string
}

type warningSource struct {
	ruleID     string
	ruleType   string
	remSec     int64
	thresholds []int64
}

// Evaluate runs the frozen 9-tier app_usage precedence algorithm deterministically with zero I/O.
func Evaluate(input EvalInput, bundle protocol.PolicyBundle) EvalResult {
	pkg := strings.TrimSpace(input.PackageID)
	cat := NormalizeCategory(input.Category)

	// Recover skew-adjusted UTC using M1 clock_skew_ms = device_wall - server_time convention.
	adjustedUTC := input.NowUTC.UTC().Add(-time.Duration(input.ServerSkewMs) * time.Millisecond)
	loc := time.FixedZone("device", input.TimezoneOffsetMin*60)
	localNow := adjustedUTC.In(loc)

	// Tier 1 — System Mandatory Whitelist -> ALLOW
	if isSystemWhitelisted(pkg, input.SystemWhitelist) {
		return EvalResult{
			Decision:        DecisionAllow,
			Tier:            1,
			Reason:          "system_mandatory_whitelist",
			RemainingSec:    -1,
			NextDeadlineSec: 0,
		}
	}

	// Merge optional app_groups from bundle.ExtensionConfigs["app_usage"] if present.
	extGroups := extractExtensionAppGroups(bundle)

	// Pre-parse enabled app_usage rules safely (ignoring malformed or future unknown rule types).
	var (
		whitelists []struct {
			rule   protocol.PolicyRule
			parsed WhitelistRule
		}
		appBlocks []struct {
			rule   protocol.PolicyRule
			parsed AppBlockRule
		}
		schedules []struct {
			rule   protocol.PolicyRule
			parsed ScheduleBlockRule
		}
		dailyQuotas []struct {
			rule   protocol.PolicyRule
			parsed DailyQuotaRule
		}
		sessionLimits []struct {
			rule   protocol.PolicyRule
			parsed SessionLimitRule
		}
	)

	for _, r := range bundle.Rules {
		if r.ModuleID != ModuleID || !r.Enabled {
			continue
		}
		switch r.RuleType {
		case RuleTypeWhitelist:
			if p, err := ParseWhitelist(r.Payload); err == nil {
				whitelists = append(whitelists, struct {
					rule   protocol.PolicyRule
					parsed WhitelistRule
				}{r, p})
			}
		case RuleTypeAppBlock:
			if p, err := ParseAppBlock(r.Payload); err == nil {
				appBlocks = append(appBlocks, struct {
					rule   protocol.PolicyRule
					parsed AppBlockRule
				}{r, p})
			}
		case RuleTypeScheduleBlock:
			if p, err := ParseScheduleBlock(r.Payload); err == nil {
				schedules = append(schedules, struct {
					rule   protocol.PolicyRule
					parsed ScheduleBlockRule
				}{r, p})
			}
		case RuleTypeDailyQuota:
			if p, err := ParseDailyQuota(r.Payload); err == nil {
				dailyQuotas = append(dailyQuotas, struct {
					rule   protocol.PolicyRule
					parsed DailyQuotaRule
				}{r, p})
			}
		case RuleTypeSessionLimit:
			if p, err := ParseSessionLimit(r.Payload); err == nil {
				sessionLimits = append(sessionLimits, struct {
					rule   protocol.PolicyRule
					parsed SessionLimitRule
				}{r, p})
			}
		}
	}

	// Pre-evaluate Tier 3 (explicit package whitelist) and Tier 4 (app_block) for Tier 2 grant interaction.
	var whitelistWinner *protocol.PolicyRule
	for i := range whitelists {
		w := &whitelists[i]
		if w.parsed.Target.Type == TargetPackage && w.parsed.Target.Value == pkg {
			if whitelistWinner == nil || compareRuleOrder(w.rule, *whitelistWinner) < 0 {
				r := w.rule
				whitelistWinner = &r
			}
		}
	}

	var appBlockCandidates []scoredCandidate
	for _, b := range appBlocks {
		if !matchesTarget(b.parsed.Target, pkg, cat, input.AppGroups, extGroups) {
			continue
		}
		reason := b.parsed.Reason
		if reason == "" {
			reason = "app_blocked"
		}
		appBlockCandidates = append(appBlockCandidates, scoredCandidate{
			result: EvalResult{
				Decision:        actionToDecision(b.parsed.Action),
				Tier:            4,
				RuleID:          b.rule.CanonicalID(),
				RuleType:        RuleTypeAppBlock,
				Reason:          reason,
				RemainingSec:    0,
				NextDeadlineSec: 0,
			},
			scope:    targetScopeRank(b.parsed.Target.Type),
			priority: b.rule.Priority,
			ruleID:   b.rule.CanonicalID(),
		})
	}
	hasAppBlock := len(appBlockCandidates) > 0

	// Tier 2 — Active TemporaryGrant (overrides app_block ONLY if override_hard_block == true) -> ALLOW
	var bestOverrideGrant *protocol.TemporaryGrant
	var bestAnyGrant *protocol.TemporaryGrant
	for i := range bundle.ActiveGrants {
		g := bundle.ActiveGrants[i]
		if g.ModuleID != ModuleID {
			continue
		}
		if !g.ExpiresAt.After(adjustedUTC) {
			continue
		}
		if !grantMatches(g, pkg, cat, input.AppGroups, extGroups) {
			continue
		}
		if g.OverrideHardBlock {
			if bestOverrideGrant == nil || g.ExpiresAt.After(bestOverrideGrant.ExpiresAt) {
				gc := g
				bestOverrideGrant = &gc
			}
		}
		if bestAnyGrant == nil || g.ExpiresAt.After(bestAnyGrant.ExpiresAt) {
			gc := g
			bestAnyGrant = &gc
		}
	}

	if bestOverrideGrant != nil {
		rem := ceilSeconds(bestOverrideGrant.ExpiresAt.Sub(adjustedUTC))
		return EvalResult{
			Decision:        DecisionAllow,
			Tier:            2,
			GrantID:         bestOverrideGrant.CanonicalID(),
			Reason:          "temporary_grant",
			RemainingSec:    rem,
			NextDeadlineSec: rem,
		}
	}
	if bestAnyGrant != nil && (!hasAppBlock || whitelistWinner != nil) {
		rem := ceilSeconds(bestAnyGrant.ExpiresAt.Sub(adjustedUTC))
		return EvalResult{
			Decision:        DecisionAllow,
			Tier:            2,
			GrantID:         bestAnyGrant.CanonicalID(),
			Reason:          "temporary_grant",
			RemainingSec:    rem,
			NextDeadlineSec: rem,
		}
	}

	// Tier 3 — Explicit package whitelist -> ALLOW
	if whitelistWinner != nil {
		return EvalResult{
			Decision:        DecisionAllow,
			Tier:            3,
			RuleID:          whitelistWinner.CanonicalID(),
			RuleType:        RuleTypeWhitelist,
			Reason:          "package_whitelisted",
			RemainingSec:    -1,
			NextDeadlineSec: 0,
		}
	}

	// Tier 4 — app_block -> HARD_BLOCK / SOFT_BLOCK
	if hasAppBlock {
		return pickBestCandidate(appBlockCandidates).result
	}

	var (
		hasRemaining       bool
		minRemainingSec    int64
		minNextDeadlineSec int64
	)
	foldRemaining := func(sec int64) {
		if sec < 0 {
			return
		}
		if !hasRemaining || sec < minRemainingSec {
			hasRemaining = true
			minRemainingSec = sec
		}
	}
	foldDeadline := func(sec int64) {
		if sec <= 0 {
			return
		}
		if minNextDeadlineSec == 0 || sec < minNextDeadlineSec {
			minNextDeadlineSec = sec
		}
	}

	// Tier 5 — Active schedule_block (with overnight wrap & ISO weekday carryover)
	nowMin := localNow.Hour()*60 + localNow.Minute()
	secOfDay := int64(localNow.Hour()*3600 + localNow.Minute()*60 + localNow.Second())
	todayISO := isoWeekday(localNow.Weekday())
	prevISO := prevISOWeekday(todayISO)

	var activeSchedules []scoredCandidate
	for _, s := range schedules {
		if !matchesTarget(s.parsed.Target, pkg, cat, input.AppGroups, extGroups) {
			continue
		}
		active, endSec := isScheduleActive(s.parsed, todayISO, prevISO, nowMin, secOfDay)
		if active {
			reason := s.parsed.Label
			if reason == "" {
				reason = "schedule_blocked"
			}
			activeSchedules = append(activeSchedules, scoredCandidate{
				result: EvalResult{
					Decision:        actionToDecision(s.parsed.Action),
					Tier:            5,
					RuleID:          s.rule.CanonicalID(),
					RuleType:        RuleTypeScheduleBlock,
					Reason:          reason,
					RemainingSec:    0,
					NextDeadlineSec: endSec,
				},
				scope:    targetScopeRank(s.parsed.Target.Type),
				priority: s.rule.Priority,
				ruleID:   s.rule.CanonicalID(),
			})
		} else {
			if nextStart := secondsUntilNextScheduleStart(todayISO, secOfDay, s.parsed.DaysOfWeek, s.parsed.StartMin); nextStart > 0 {
				foldDeadline(nextStart)
			}
		}
	}
	if len(activeSchedules) > 0 {
		return pickBestCandidate(activeSchedules).result
	}

	// Tier 6 — daily_quota exhausted (weekday vs weekend)
	isWeekend := localNow.Weekday() == time.Saturday || localNow.Weekday() == time.Sunday
	secUntilMidnight := int64(86400) - secOfDay
	if secUntilMidnight < 1 {
		secUntilMidnight = 1
	}

	var (
		tier6Blocks    []scoredCandidate
		tier6Warns     []scoredCandidate
		warningSources []warningSource
	)
	for _, dq := range dailyQuotas {
		if !matchesTarget(dq.parsed.Target, pkg, cat, input.AppGroups, extGroups) {
			continue
		}
		limitSec := dq.parsed.WeekdayLimitSec
		if isWeekend {
			limitSec = dq.parsed.WeekendLimitSec
		}
		usedSec := resolveUsedTodaySec(dq.parsed.Target, cat, input)
		remSec := limitSec - usedSec
		ruleID := dq.rule.CanonicalID()

		if remSec <= 0 {
			dec := actionToDecision(dq.parsed.Action)
			cand := scoredCandidate{
				result: EvalResult{
					Decision:        dec,
					Tier:            6,
					RuleID:          ruleID,
					RuleType:        RuleTypeDailyQuota,
					Reason:          "daily_quota_exhausted",
					RemainingSec:    0,
					NextDeadlineSec: secUntilMidnight,
				},
				scope:    targetScopeRank(dq.parsed.Target.Type),
				priority: dq.rule.Priority,
				ruleID:   ruleID,
			}
			if dec == DecisionWarn {
				tier6Warns = append(tier6Warns, cand)
			} else {
				tier6Blocks = append(tier6Blocks, cand)
			}
		} else {
			foldRemaining(remSec)
			foldDeadline(remSec)
			for _, w := range dq.parsed.WarnThresholdsSec {
				if w < remSec && !isWarnFired(input.FiredWarnings, ruleID, w) {
					foldDeadline(remSec - w)
				}
			}
			if len(dq.parsed.WarnThresholdsSec) > 0 {
				warningSources = append(warningSources, warningSource{
					ruleID:     ruleID,
					ruleType:   RuleTypeDailyQuota,
					remSec:     remSec,
					thresholds: dq.parsed.WarnThresholdsSec,
				})
			}
		}
	}
	if len(tier6Blocks) > 0 {
		return pickBestCandidate(tier6Blocks).result
	}

	// Tier 7 — session_limit exhausted (continuous usage OR active cooldown)
	var (
		tier7Blocks []scoredCandidate
		tier7Warns  []scoredCandidate
	)
	for _, sl := range sessionLimits {
		if !matchesTarget(sl.parsed.Target, pkg, cat, input.AppGroups, extGroups) {
			continue
		}
		ruleID := sl.rule.CanonicalID()
		dec := actionToDecision(sl.parsed.Action)

		// Active cooldown check first
		if until, ok := input.CooldownUntilByRule[ruleID]; ok && until.After(adjustedUTC) {
			cd := ceilSeconds(until.Sub(adjustedUTC))
			cand := scoredCandidate{
				result: EvalResult{
					Decision:        dec,
					Tier:            7,
					RuleID:          ruleID,
					RuleType:        RuleTypeSessionLimit,
					Reason:          "session_cooldown",
					RemainingSec:    0,
					NextDeadlineSec: cd,
					CooldownSec:     cd,
				},
				scope:    targetScopeRank(sl.parsed.Target.Type),
				priority: sl.rule.Priority,
				ruleID:   ruleID,
			}
			if dec == DecisionWarn {
				tier7Warns = append(tier7Warns, cand)
			} else {
				tier7Blocks = append(tier7Blocks, cand)
			}
			continue
		}

		remSec := sl.parsed.MaxContinuousSec - input.ContinuousSessionSec
		if remSec <= 0 {
			cand := scoredCandidate{
				result: EvalResult{
					Decision:        dec,
					Tier:            7,
					RuleID:          ruleID,
					RuleType:        RuleTypeSessionLimit,
					Reason:          "session_limit_exhausted",
					RemainingSec:    0,
					NextDeadlineSec: sl.parsed.CooldownSec,
					CooldownSec:     sl.parsed.CooldownSec,
				},
				scope:    targetScopeRank(sl.parsed.Target.Type),
				priority: sl.rule.Priority,
				ruleID:   ruleID,
			}
			if dec == DecisionWarn {
				tier7Warns = append(tier7Warns, cand)
			} else {
				tier7Blocks = append(tier7Blocks, cand)
			}
		} else {
			foldRemaining(remSec)
			foldDeadline(remSec)
			for _, w := range sl.parsed.WarnThresholdsSec {
				if w < remSec && !isWarnFired(input.FiredWarnings, ruleID, w) {
					foldDeadline(remSec - w)
				}
			}
			if len(sl.parsed.WarnThresholdsSec) > 0 {
				warningSources = append(warningSources, warningSource{
					ruleID:     ruleID,
					ruleType:   RuleTypeSessionLimit,
					remSec:     remSec,
					thresholds: sl.parsed.WarnThresholdsSec,
				})
			}
		}
	}
	if len(tier7Blocks) > 0 {
		return pickBestCandidate(tier7Blocks).result
	}
	if len(tier6Warns) > 0 {
		res := pickBestCandidate(tier6Warns).result
		if minNextDeadlineSec > 0 && (res.NextDeadlineSec == 0 || minNextDeadlineSec < res.NextDeadlineSec) {
			res.NextDeadlineSec = minNextDeadlineSec
		}
		return res
	}
	if len(tier7Warns) > 0 {
		res := pickBestCandidate(tier7Warns).result
		if minNextDeadlineSec > 0 && (res.NextDeadlineSec == 0 || minNextDeadlineSec < res.NextDeadlineSec) {
			res.NextDeadlineSec = minNextDeadlineSec
		}
		return res
	}

	// Tier 8 — Warning threshold crossed (fired once per threshold per day/session) -> WARN
	var (
		hasWarn       bool
		bestWarn      int64
		bestWarnRem   int64
		bestWarnID    string
		bestWarnType  string
		bestWarnKey   string
	)
	for _, ws := range warningSources {
		thresholds := make([]int64, len(ws.thresholds))
		copy(thresholds, ws.thresholds)
		sort.Slice(thresholds, func(i, j int) bool { return thresholds[i] < thresholds[j] })
		for _, w := range thresholds {
			if w < ws.remSec {
				continue
			}
			key := FormatWarnKey(ws.ruleID, w)
			if input.FiredWarnings[key] {
				// Tightest crossed threshold already fired; any larger threshold (> w)
				// is strictly looser and already superseded, so stop checking this rule.
				break
			}
			if !hasWarn ||
				w < bestWarn ||
				(w == bestWarn && ws.remSec < bestWarnRem) ||
				(w == bestWarn && ws.remSec == bestWarnRem && ws.ruleID < bestWarnID) {
				hasWarn = true
				bestWarn = w
				bestWarnRem = ws.remSec
				bestWarnID = ws.ruleID
				bestWarnType = ws.ruleType
				bestWarnKey = key
			}
			break // smallest crossed unfired threshold for this rule
		}
	}

	outRem := int64(-1)
	if hasRemaining {
		outRem = minRemainingSec
	}

	if hasWarn {
		return EvalResult{
			Decision:         DecisionWarn,
			Tier:             8,
			RuleID:           bestWarnID,
			RuleType:         bestWarnType,
			Reason:           "quota_warning",
			RemainingSec:     outRem,
			WarnThresholdSec: bestWarn,
			WarnKey:          bestWarnKey,
			NextDeadlineSec:  minNextDeadlineSec,
		}
	}

	// Tier 9 — Default -> ALLOW
	return EvalResult{
		Decision:        DecisionAllow,
		Tier:            9,
		Reason:          "allowed",
		RemainingSec:    outRem,
		NextDeadlineSec: minNextDeadlineSec,
	}
}

// FormatWarnKey builds the canonical key used in EvalInput.FiredWarnings.
func FormatWarnKey(ruleID string, thresholdSec int64) string {
	return fmt.Sprintf("%s:%d", ruleID, thresholdSec)
}

func isWarnFired(fired map[string]bool, ruleID string, thresholdSec int64) bool {
	if len(fired) == 0 {
		return false
	}
	return fired[FormatWarnKey(ruleID, thresholdSec)]
}

func isSystemWhitelisted(pkg string, extra []string) bool {
	if pkg == "" {
		return false
	}
	for _, p := range DefaultSystemMandatoryWhitelist {
		if pkg == p {
			return true
		}
	}
	for _, p := range extra {
		if pkg == p {
			return true
		}
	}
	return false
}

func actionToDecision(a RuleAction) Decision {
	switch a {
	case ActionHardBlock:
		return DecisionHardBlock
	case ActionSoftBlock:
		return DecisionSoftBlock
	case ActionWarn:
		return DecisionWarn
	default:
		return DecisionHardBlock
	}
}

func decisionRank(d Decision) int {
	switch d {
	case DecisionHardBlock:
		return 3
	case DecisionSoftBlock:
		return 2
	case DecisionWarn:
		return 1
	default:
		return 0
	}
}

func targetScopeRank(t TargetType) int {
	switch t {
	case TargetPackage:
		return 4
	case TargetAppGroup:
		return 3
	case TargetCategory:
		return 2
	case TargetGlobal:
		return 1
	default:
		return 0
	}
}

func compareRuleOrder(a, b protocol.PolicyRule) int {
	if a.Priority != b.Priority {
		if a.Priority < b.Priority {
			return -1
		}
		return 1
	}
	if a.CanonicalID() < b.CanonicalID() {
		return -1
	}
	if a.CanonicalID() > b.CanonicalID() {
		return 1
	}
	return 0
}

func pickBestCandidate(cands []scoredCandidate) scoredCandidate {
	best := cands[0]
	for i := 1; i < len(cands); i++ {
		c := cands[i]
		if isBetterCandidate(c, best) {
			best = c
		}
	}
	return best
}

func isBetterCandidate(a, b scoredCandidate) bool {
	if da, db := decisionRank(a.result.Decision), decisionRank(b.result.Decision); da != db {
		return da > db
	}
	if a.scope != b.scope {
		return a.scope > b.scope
	}
	if a.priority != b.priority {
		return a.priority < b.priority
	}
	return a.ruleID < b.ruleID
}

func extractExtensionAppGroups(bundle protocol.PolicyBundle) map[string][]string {
	raw, ok := bundle.ExtensionConfigs[ModuleID]
	if !ok || len(raw) == 0 {
		return nil
	}
	var cfg struct {
		AppGroups map[string][]string `json:"app_groups"`
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return nil
	}
	return cfg.AppGroups
}

// MatchesTarget reports whether a RuleTarget matches a package/category given known appGroups.
func MatchesTarget(target RuleTarget, pkg, category string, appGroups map[string][]string) bool {
	return matchesTarget(target, pkg, NormalizeCategory(category), appGroups, nil)
}

func matchesTarget(target RuleTarget, pkg, cat string, appGroups map[string][]string, extGroups map[string][]string) bool {
	switch target.Type {
	case TargetGlobal:
		return true
	case TargetPackage:
		return pkg != "" && target.Value == pkg
	case TargetCategory:
		return cat != "" && target.Value == cat
	case TargetAppGroup:
		if pkg == "" {
			return false
		}
		if pkgs, ok := appGroups[target.Value]; ok {
			for _, p := range pkgs {
				if p == pkg {
					return true
				}
			}
		}
		for _, p := range target.Packages {
			if p == pkg {
				return true
			}
		}
		if pkgs, ok := extGroups[target.Value]; ok {
			for _, p := range pkgs {
				if p == pkg {
					return true
				}
			}
		}
		return false
	default:
		return false
	}
}

func grantMatches(g protocol.TemporaryGrant, pkg, cat string, appGroups, extGroups map[string][]string) bool {
	trimmed := bytes.TrimSpace(g.Payload)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return true
	}
	var rawObj map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &rawObj); err != nil {
		return false
	}
	if tRaw, hasTarget := rawObj["target"]; hasTarget && !isJSONNull(tRaw) {
		target, err := parseRuleTargetFromMap(rawObj)
		if err != nil {
			return false
		}
		return matchesTarget(target, pkg, cat, appGroups, extGroups)
	}
	if ttRaw, hasTargetType := rawObj["target_type"]; hasTargetType && !isJSONNull(ttRaw) {
		target, err := parseRuleTargetFromMap(rawObj)
		if err != nil {
			return false
		}
		return matchesTarget(target, pkg, cat, appGroups, extGroups)
	}

	var p struct {
		PackageID  string `json:"package_id"`
		AppGroupID string `json:"app_group_id"`
		Category   string `json:"category"`
	}
	if err := json.Unmarshal(trimmed, &p); err != nil {
		return false
	}
	pPkg := strings.TrimSpace(p.PackageID)
	pGrp := strings.TrimSpace(p.AppGroupID)
	pCat := NormalizeCategory(p.Category)

	if pPkg == "" && pGrp == "" && pCat == "" {
		return true
	}
	if pPkg == "*" {
		return true
	}
	if pPkg != "" {
		return pPkg == pkg
	}
	if pGrp != "" {
		return matchesTarget(RuleTarget{Type: TargetAppGroup, Value: pGrp}, pkg, cat, appGroups, extGroups)
	}
	if pCat != "" {
		return cat != "" && pCat == cat
	}
	return false
}

func resolveUsedTodaySec(target RuleTarget, cat string, input EvalInput) int64 {
	switch target.Type {
	case TargetPackage:
		return input.PackageUsedTodaySec
	case TargetCategory:
		v := input.CategoryUsedTodaySec[target.Value]
		if cat == target.Value && input.PackageUsedTodaySec > v {
			return input.PackageUsedTodaySec
		}
		return v
	case TargetAppGroup:
		v := input.GroupUsedTodaySec[target.Value]
		if input.PackageUsedTodaySec > v {
			return input.PackageUsedTodaySec
		}
		return v
	case TargetGlobal:
		if input.PackageUsedTodaySec > input.GlobalUsedTodaySec {
			return input.PackageUsedTodaySec
		}
		return input.GlobalUsedTodaySec
	default:
		return input.PackageUsedTodaySec
	}
}

func isoWeekday(w time.Weekday) int {
	if w == time.Sunday {
		return 7
	}
	return int(w)
}

func prevISOWeekday(d int) int {
	return ((d + 5) % 7) + 1
}

func containsInt(s []int, target int) bool {
	for _, v := range s {
		if v == target {
			return true
		}
	}
	return false
}

func isScheduleActive(rule ScheduleBlockRule, todayISO, prevISO, nowMin int, secOfDay int64) (bool, int64) {
	if rule.StartMin < rule.EndMin {
		if containsInt(rule.DaysOfWeek, todayISO) && nowMin >= rule.StartMin && nowMin < rule.EndMin {
			rem := int64(rule.EndMin)*60 - secOfDay
			if rem < 1 {
				rem = 1
			}
			return true, rem
		}
		return false, 0
	}
	// Overnight wrap: startMin > endMin (e.g. 22:00..07:00)
	if nowMin >= rule.StartMin && containsInt(rule.DaysOfWeek, todayISO) {
		rem := (86400 - secOfDay) + int64(rule.EndMin)*60
		if rem < 1 {
			rem = 1
		}
		return true, rem
	}
	if nowMin < rule.EndMin && containsInt(rule.DaysOfWeek, prevISO) {
		rem := int64(rule.EndMin)*60 - secOfDay
		if rem < 1 {
			rem = 1
		}
		return true, rem
	}
	return false, 0
}

func secondsUntilNextScheduleStart(todayISO int, secOfDay int64, days []int, startMin int) int64 {
	startSec := int64(startMin) * 60
	for offset := 0; offset <= 7; offset++ {
		dayISO := ((todayISO - 1 + offset) % 7) + 1
		if !containsInt(days, dayISO) {
			continue
		}
		delta := int64(offset)*86400 + startSec - secOfDay
		if delta > 0 {
			return delta
		}
	}
	return 0
}

func ceilSeconds(d time.Duration) int64 {
	if d <= 0 {
		return 0
	}
	return int64(math.Ceil(d.Seconds()))
}
