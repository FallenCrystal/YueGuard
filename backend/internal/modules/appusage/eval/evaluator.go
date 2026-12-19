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

// Decision is the enforcement outcome of the deterministic app_usage evaluator.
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
	PackageID             string
	NowUTC                time.Time
	ServerSkewMs          int64                // clock_skew_ms = device_wall - server_time (from HELLO_ACK)
	TimezoneOffsetMin     int                  // e.g., +480 for UTC+8, -300 for UTC-5
	PackageUsedTodaySec   int64                // cumulative today usage for PackageID
	UsedTodayByPackageSec map[string]int64     // cumulative today usage by package_id (for multi-app shared quotas)
	UsedTodayByPackageMs  map[string]int64     // optional exact ms usage by package_id (avoids per-package truncation in shared quotas)
	GroupUsedTodaySec     map[string]int64     // optional pre-aggregated today usage by app_group_id
	GlobalUsedTodaySec    int64                // cumulative today usage across all apps
	ContinuousSessionSec  int64                // continuous foreground session seconds for PackageID
	CooldownUntilByRule   map[string]time.Time // keyed by rule_id, compared against skew-adjusted UTC
	AppGroups             map[string][]string  // app_group_id (or name) -> []package_id
	FiredWarnings         map[string]bool      // key: "<rule_id>:<threshold_sec>"
	SystemWhitelist       []string             // optional extra mandatory system packages
}

// EvalResult is the deterministic outcome of Evaluate, including exact NextDeadlineSec for single-timer scheduling.
type EvalResult struct {
	Decision         Decision `json:"decision"`
	Tier             int      `json:"tier"`                         // 1..7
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

type accessCandidate struct {
	isBlock      bool
	bypassQuotas bool
	decision     Decision
	priority     int // higher = higher precedence
	scope        int // higher = narrower (package/packages=3, app_group=2, global=1)
	ruleID       string
	ruleType     string
	reason       string
	endSec       int64
}

type inactiveAccessWindow struct {
	isBlock      bool
	bypassQuotas bool
	priority     int
	nextStartSec int64
}

type scoredCandidate struct {
	result   EvalResult
	scope    int // higher = narrower
	priority int // higher = higher precedence
	ruleID   string
}

type warningSource struct {
	ruleID     string
	ruleType   string
	remSec     int64
	thresholds []int64
}

// Evaluate runs the deterministic 7-tier app_usage precedence algorithm with zero I/O:
//   - Tier 1: System Mandatory Whitelist -> ALLOW
//   - Tier 2: Active TemporaryGrant (overrides active HARD_BLOCK blocklist only if override_hard_block == true) -> ALLOW
//   - Tier 3: Active Allowlist / Blocklist resolved by Priority (higher number wins; tie -> blocklist wins)
//   - Tier 4: Active daily_quota rules (per_app or shared; ANY exhausted quota blocks!)
//   - Tier 5: Active session_limit rules (continuous usage or active cooldown)
//   - Tier 6: Warning thresholds crossed -> WARN
//   - Tier 7: Default -> ALLOW
func Evaluate(input EvalInput, bundle protocol.PolicyBundle) EvalResult {
	pkg := strings.TrimSpace(input.PackageID)

	// Recover skew-adjusted UTC using clock_skew_ms = device_wall - server_time convention.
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

	var (
		allowlists []struct {
			rule   protocol.PolicyRule
			parsed AllowlistRule
		}
		blocklists []struct {
			rule   protocol.PolicyRule
			parsed BlocklistRule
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
		case RuleTypeAllowlist:
			if p, err := ParseAllowlist(r.Payload); err == nil {
				allowlists = append(allowlists, struct {
					rule   protocol.PolicyRule
					parsed AllowlistRule
				}{r, p})
			}
		case RuleTypeBlocklist:
			if p, err := ParseBlocklist(r.Payload); err == nil {
				blocklists = append(blocklists, struct {
					rule   protocol.PolicyRule
					parsed BlocklistRule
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

	// Pre-evaluate Tier 3 access rules (allowlist & blocklist) so Tier 2 TemporaryGrant knows
	// whether an active winning HARD_BLOCK blocklist applies.
	var (
		activeAccess   []accessCandidate
		inactiveAccess []inactiveAccessWindow
	)

	for _, a := range allowlists {
		if !matchesTarget(a.parsed.Target, pkg, input.AppGroups, extGroups) {
			continue
		}
		active, endSec, nextStartSec := evaluateScheduleWindow(a.parsed.Schedule, a.parsed.DateRange, localNow)
		if active {
			reason := a.parsed.Label
			if reason == "" {
				reason = "allowlisted"
			}
			activeAccess = append(activeAccess, accessCandidate{
				isBlock:      false,
				bypassQuotas: a.parsed.BypassQuotas,
				decision:     DecisionAllow,
				priority:     a.rule.Priority,
				scope:        targetScopeRank(a.parsed.Target.Type),
				ruleID:       a.rule.CanonicalID(),
				ruleType:     RuleTypeAllowlist,
				reason:       reason,
				endSec:       endSec,
			})
		} else if nextStartSec > 0 {
			inactiveAccess = append(inactiveAccess, inactiveAccessWindow{
				isBlock:      false,
				bypassQuotas: a.parsed.BypassQuotas,
				priority:     a.rule.Priority,
				nextStartSec: nextStartSec,
			})
		}
	}

	for _, b := range blocklists {
		if !matchesTarget(b.parsed.Target, pkg, input.AppGroups, extGroups) {
			continue
		}
		active, endSec, nextStartSec := evaluateScheduleWindow(b.parsed.Schedule, b.parsed.DateRange, localNow)
		if active {
			reason := b.parsed.Label
			if reason == "" {
				reason = "blocklisted"
			}
			activeAccess = append(activeAccess, accessCandidate{
				isBlock:  true,
				decision: actionToDecision(b.parsed.Action),
				priority: b.rule.Priority,
				scope:    targetScopeRank(b.parsed.Target.Type),
				ruleID:   b.rule.CanonicalID(),
				ruleType: RuleTypeBlocklist,
				reason:   reason,
				endSec:   endSec,
			})
		} else if nextStartSec > 0 {
			inactiveAccess = append(inactiveAccess, inactiveAccessWindow{
				isBlock:      true,
				priority:     b.rule.Priority,
				nextStartSec: nextStartSec,
			})
		}
	}

	var accessWinner *accessCandidate
	if len(activeAccess) > 0 {
		w := pickBestAccessCandidate(activeAccess)
		accessWinner = &w
	}
	hasWinningHardBlock := accessWinner != nil && accessWinner.isBlock && accessWinner.decision == DecisionHardBlock

	// Tier 2 — Active TemporaryGrant (overrides active HARD_BLOCK blocklist ONLY if override_hard_block == true) -> ALLOW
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
		if !grantMatches(g, pkg, input.AppGroups, extGroups) {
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
	if bestAnyGrant != nil && !hasWinningHardBlock {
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

	// Tier 3 — Winning Allowlist / Blocklist (higher priority wins; tie -> blocklist wins)
	if accessWinner != nil {
		if accessWinner.isBlock {
			blockDeadline := accessWinner.endSec
			for _, inact := range inactiveAccess {
				if !inact.isBlock && inact.priority > accessWinner.priority {
					if blockDeadline == 0 || inact.nextStartSec < blockDeadline {
						blockDeadline = inact.nextStartSec
					}
				}
			}
			return EvalResult{
				Decision:        accessWinner.decision,
				Tier:            3,
				RuleID:          accessWinner.ruleID,
				RuleType:        RuleTypeBlocklist,
				Reason:          accessWinner.reason,
				RemainingSec:    0,
				NextDeadlineSec: blockDeadline,
			}
		}

		// Winning allowlist! Compute when it ends or when a >= priority blocklist starts.
		allowDeadline := accessWinner.endSec
		for _, inact := range inactiveAccess {
			if inact.isBlock && inact.priority >= accessWinner.priority {
				if allowDeadline == 0 || inact.nextStartSec < allowDeadline {
					allowDeadline = inact.nextStartSec
				}
			}
		}
		if accessWinner.bypassQuotas {
			return EvalResult{
				Decision:        DecisionAllow,
				Tier:            3,
				RuleID:          accessWinner.ruleID,
				RuleType:        RuleTypeAllowlist,
				Reason:          accessWinner.reason,
				RemainingSec:    -1,
				NextDeadlineSec: allowDeadline,
			}
		}
		// Allowlist overrides lower-priority blocklists, then continues to Tier 4/5 quotas.
		foldDeadline(allowDeadline)
	} else {
		// No active access rule: fold next start of any upcoming blocklist.
		for _, inact := range inactiveAccess {
			if inact.isBlock {
				foldDeadline(inact.nextStartSec)
			}
		}
	}

	// Tier 4 — Active daily_quota rules (per_app or shared; ANY exhausted quota blocks!)
	todayDate := localNow.Format("2006-01-02")
	todayISO := isoWeekday(localNow.Weekday())
	secOfDay := int64(localNow.Hour()*3600 + localNow.Minute()*60 + localNow.Second())
	isWeekend := localNow.Weekday() == time.Saturday || localNow.Weekday() == time.Sunday
	secUntilMidnight := int64(86400) - secOfDay
	if secUntilMidnight < 1 {
		secUntilMidnight = 1
	}

	var (
		tier4Blocks    []scoredCandidate
		tier4Warns     []scoredCandidate
		warningSources []warningSource
	)
	for _, dq := range dailyQuotas {
		if !matchesTarget(dq.parsed.Target, pkg, input.AppGroups, extGroups) {
			continue
		}
		if !isDateAndWeekdayActive(dq.parsed.DateRange, dq.parsed.DaysOfWeek, todayDate, todayISO) {
			if nextSec := secondsUntilNextDayActive(dq.parsed.DateRange, dq.parsed.DaysOfWeek, localNow); nextSec > 0 {
				foldDeadline(nextSec)
			}
			continue
		}

		limitSec := dq.parsed.WeekdayLimitSec
		if isWeekend {
			limitSec = dq.parsed.WeekendLimitSec
		}
		usedSec := resolveUsedTodaySec(dq.parsed.Target, dq.parsed.QuotaMode, pkg, input, extGroups)
		remSec := limitSec - usedSec
		ruleID := dq.rule.CanonicalID()

		if remSec <= 0 {
			dec := actionToDecision(dq.parsed.Action)
			cand := scoredCandidate{
				result: EvalResult{
					Decision:        dec,
					Tier:            4,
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
				tier4Warns = append(tier4Warns, cand)
			} else {
				tier4Blocks = append(tier4Blocks, cand)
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
	if len(tier4Blocks) > 0 {
		res := pickBestCandidate(tier4Blocks).result
		for _, inact := range inactiveAccess {
			if !inact.isBlock && inact.bypassQuotas && (accessWinner == nil || inact.priority > accessWinner.priority) {
				if res.NextDeadlineSec == 0 || inact.nextStartSec < res.NextDeadlineSec {
					res.NextDeadlineSec = inact.nextStartSec
				}
			}
		}
		return res
	}

	// Tier 5 — Active session_limit rules (continuous usage OR active cooldown)
	var (
		tier5Blocks []scoredCandidate
		tier5Warns  []scoredCandidate
	)
	for _, sl := range sessionLimits {
		if !matchesTarget(sl.parsed.Target, pkg, input.AppGroups, extGroups) {
			continue
		}
		if !isDateAndWeekdayActive(sl.parsed.DateRange, sl.parsed.DaysOfWeek, todayDate, todayISO) {
			if nextSec := secondsUntilNextDayActive(sl.parsed.DateRange, sl.parsed.DaysOfWeek, localNow); nextSec > 0 {
				foldDeadline(nextSec)
			}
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
					Tier:            5,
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
				tier5Warns = append(tier5Warns, cand)
			} else {
				tier5Blocks = append(tier5Blocks, cand)
			}
			continue
		}

		remSec := sl.parsed.MaxContinuousSec - input.ContinuousSessionSec
		if remSec <= 0 {
			cand := scoredCandidate{
				result: EvalResult{
					Decision:        dec,
					Tier:            5,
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
				tier5Warns = append(tier5Warns, cand)
			} else {
				tier5Blocks = append(tier5Blocks, cand)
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
	if len(tier5Blocks) > 0 {
		res := pickBestCandidate(tier5Blocks).result
		for _, inact := range inactiveAccess {
			if !inact.isBlock && inact.bypassQuotas && (accessWinner == nil || inact.priority > accessWinner.priority) {
				if res.NextDeadlineSec == 0 || inact.nextStartSec < res.NextDeadlineSec {
					res.NextDeadlineSec = inact.nextStartSec
				}
			}
		}
		return res
	}
	if len(tier4Warns) > 0 {
		res := pickBestCandidate(tier4Warns).result
		if minNextDeadlineSec > 0 && (res.NextDeadlineSec == 0 || minNextDeadlineSec < res.NextDeadlineSec) {
			res.NextDeadlineSec = minNextDeadlineSec
		}
		return res
	}
	if len(tier5Warns) > 0 {
		res := pickBestCandidate(tier5Warns).result
		if minNextDeadlineSec > 0 && (res.NextDeadlineSec == 0 || minNextDeadlineSec < res.NextDeadlineSec) {
			res.NextDeadlineSec = minNextDeadlineSec
		}
		return res
	}

	// Tier 6 — Warning threshold crossed (fired once per threshold per day/session) -> WARN
	var (
		hasWarn      bool
		bestWarn     int64
		bestWarnRem  int64
		bestWarnID   string
		bestWarnType string
		bestWarnKey  string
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
			break
		}
	}

	outRem := int64(-1)
	if hasRemaining {
		outRem = minRemainingSec
	}

	if hasWarn {
		return EvalResult{
			Decision:         DecisionWarn,
			Tier:             6,
			RuleID:           bestWarnID,
			RuleType:         bestWarnType,
			Reason:           "quota_warning",
			RemainingSec:     outRem,
			WarnThresholdSec: bestWarn,
			WarnKey:          bestWarnKey,
			NextDeadlineSec:  minNextDeadlineSec,
		}
	}

	// Tier 7 — Default -> ALLOW
	return EvalResult{
		Decision:        DecisionAllow,
		Tier:            7,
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
	case TargetPackage, TargetPackages:
		return 3
	case TargetAppGroup:
		return 2
	case TargetGlobal:
		return 1
	default:
		return 0
	}
}

func pickBestAccessCandidate(cands []accessCandidate) accessCandidate {
	best := cands[0]
	for i := 1; i < len(cands); i++ {
		if isBetterAccessCandidate(cands[i], best) {
			best = cands[i]
		}
	}
	return best
}

// Higher priority number wins strictly; on equal priority, blocklist wins over allowlist
// (so allowlist overrides blocklist iff allowlist.priority > blocklist.priority).
func isBetterAccessCandidate(a, b accessCandidate) bool {
	if a.priority != b.priority {
		return a.priority > b.priority
	}
	if a.isBlock != b.isBlock {
		return a.isBlock
	}
	if a.isBlock {
		if da, db := decisionRank(a.decision), decisionRank(b.decision); da != db {
			return da > db
		}
	} else if a.bypassQuotas != b.bypassQuotas {
		return a.bypassQuotas
	}
	if a.scope != b.scope {
		return a.scope > b.scope
	}
	return a.ruleID < b.ruleID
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
	if a.priority != b.priority {
		return a.priority > b.priority
	}
	if a.scope != b.scope {
		return a.scope > b.scope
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

// MatchesTarget reports whether a RuleTarget matches a package given known appGroups.
func MatchesTarget(target RuleTarget, pkg string, appGroups map[string][]string) bool {
	return matchesTarget(target, pkg, appGroups, nil)
}

func matchesTarget(target RuleTarget, pkg string, appGroups map[string][]string, extGroups map[string][]string) bool {
	switch target.Type {
	case TargetGlobal:
		return true
	case TargetPackage:
		return pkg != "" && target.Value == pkg
	case TargetPackages:
		if pkg == "" {
			return false
		}
		for _, p := range target.Packages {
			if p == pkg {
				return true
			}
		}
		return false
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

func grantMatches(g protocol.TemporaryGrant, pkg string, appGroups, extGroups map[string][]string) bool {
	trimmed := bytes.TrimSpace(g.Payload)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return true
	}
	var rawObj map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &rawObj); err != nil {
		return false
	}
	if rawCat, hasCat := rawObj["category"]; hasCat && !isJSONNull(rawCat) {
		return false
	}
	if tRaw, hasTarget := rawObj["target"]; hasTarget && !isJSONNull(tRaw) {
		target, err := parseRuleTargetFromMap(rawObj)
		if err != nil {
			return false
		}
		return matchesTarget(target, pkg, appGroups, extGroups)
	}
	if ttRaw, hasTargetType := rawObj["target_type"]; hasTargetType && !isJSONNull(ttRaw) {
		target, err := parseRuleTargetFromMap(rawObj)
		if err != nil {
			return false
		}
		return matchesTarget(target, pkg, appGroups, extGroups)
	}

	rawTV, hasTV := rawObj["target_value"]
	rawTID, hasTID := rawObj["target_id"]
	if (hasTV && !isJSONNull(rawTV)) || (hasTID && !isJSONNull(rawTID)) {
		return false
	}

	rawPkgsKey, hasPackagesKey := rawObj["packages"]
	hasNonNullPackagesKey := hasPackagesKey && !isJSONNull(rawPkgsKey)

	var p struct {
		PackageID  string   `json:"package_id"`
		Packages   []string `json:"packages"`
		AppGroupID string   `json:"app_group_id"`
	}
	if err := json.Unmarshal(trimmed, &p); err != nil {
		return false
	}
	pPkg := strings.TrimSpace(p.PackageID)
	pGrp := strings.TrimSpace(p.AppGroupID)

	if pPkg == "" && pGrp == "" && !hasNonNullPackagesKey {
		return true
	}
	if pPkg == "*" {
		return true
	}
	if pPkg != "" {
		return pPkg == pkg
	}
	if pGrp != "" {
		return matchesTarget(RuleTarget{Type: TargetAppGroup, Value: pGrp, Packages: p.Packages}, pkg, appGroups, extGroups)
	}
	if hasNonNullPackagesKey {
		for _, item := range p.Packages {
			trimmedItem := strings.TrimSpace(item)
			if trimmedItem != "" && trimmedItem == pkg {
				return true
			}
		}
		return false
	}
	return false
}

func resolveUsedTodaySec(target RuleTarget, quotaMode QuotaMode, pkg string, input EvalInput, extGroups map[string][]string) int64 {
	pkgUsed := input.PackageUsedTodaySec
	if v, ok := input.UsedTodayByPackageSec[pkg]; ok && v > pkgUsed {
		pkgUsed = v
	}
	hasMs := len(input.UsedTodayByPackageMs) > 0
	pkgUsedMs := pkgUsed * 1000
	if hasMs {
		if v, ok := input.UsedTodayByPackageMs[pkg]; ok && v > pkgUsedMs {
			pkgUsedMs = v
		}
	}
	memberMs := func(p string) int64 {
		ms := input.UsedTodayByPackageSec[p] * 1000
		if hasMs {
			if v, ok := input.UsedTodayByPackageMs[p]; ok && v > ms {
				ms = v
			}
		}
		return ms
	}

	if quotaMode == QuotaModePerApp || target.Type == TargetPackage {
		if hasMs {
			if sec := pkgUsedMs / 1000; sec > pkgUsed {
				return sec
			}
		}
		return pkgUsed
	}

	switch target.Type {
	case TargetPackages:
		seen := make(map[string]struct{}, len(target.Packages)+1)
		if hasMs {
			var sumMs int64
			for _, p := range target.Packages {
				if _, dup := seen[p]; dup {
					continue
				}
				seen[p] = struct{}{}
				if p == pkg {
					sumMs += pkgUsedMs
				} else {
					sumMs += memberMs(p)
				}
			}
			if _, ok := seen[pkg]; !ok && pkg != "" {
				sumMs += pkgUsedMs
			}
			return sumMs / 1000
		}
		var sum int64
		for _, p := range target.Packages {
			if _, dup := seen[p]; dup {
				continue
			}
			seen[p] = struct{}{}
			if p == pkg {
				sum += pkgUsed
			} else {
				sum += input.UsedTodayByPackageSec[p]
			}
		}
		if _, ok := seen[pkg]; !ok && pkg != "" {
			sum += pkgUsed
		}
		return sum

	case TargetAppGroup:
		seen := make(map[string]struct{})
		var sum int64
		if hasMs {
			var sumMs int64
			addListMs := func(pkgs []string) {
				for _, p := range pkgs {
					if _, dup := seen[p]; dup {
						continue
					}
					seen[p] = struct{}{}
					if p == pkg {
						sumMs += pkgUsedMs
					} else {
						sumMs += memberMs(p)
					}
				}
			}
			addListMs(input.AppGroups[target.Value])
			addListMs(target.Packages)
			addListMs(extGroups[target.Value])
			if _, ok := seen[pkg]; !ok && pkg != "" {
				sumMs += pkgUsedMs
			}
			sum = sumMs / 1000
		} else {
			addList := func(pkgs []string) {
				for _, p := range pkgs {
					if _, dup := seen[p]; dup {
						continue
					}
					seen[p] = struct{}{}
					if p == pkg {
						sum += pkgUsed
					} else {
						sum += input.UsedTodayByPackageSec[p]
					}
				}
			}
			addList(input.AppGroups[target.Value])
			addList(target.Packages)
			addList(extGroups[target.Value])
			if _, ok := seen[pkg]; !ok && pkg != "" {
				sum += pkgUsed
			}
		}
		v := input.GroupUsedTodaySec[target.Value]
		if sum > v {
			v = sum
		}
		if pkgUsed > v {
			v = pkgUsed
		}
		return v

	case TargetGlobal:
		var sum int64
		if hasMs {
			var sumMs int64
			seenPkg := make(map[string]struct{}, len(input.UsedTodayByPackageMs)+len(input.UsedTodayByPackageSec)+1)
			for p := range input.UsedTodayByPackageMs {
				if _, dup := seenPkg[p]; dup {
					continue
				}
				seenPkg[p] = struct{}{}
				if p == pkg {
					sumMs += pkgUsedMs
				} else {
					sumMs += memberMs(p)
				}
			}
			for p := range input.UsedTodayByPackageSec {
				if _, dup := seenPkg[p]; dup {
					continue
				}
				seenPkg[p] = struct{}{}
				if p == pkg {
					sumMs += pkgUsedMs
				} else {
					sumMs += memberMs(p)
				}
			}
			if _, ok := seenPkg[pkg]; !ok && pkg != "" {
				sumMs += pkgUsedMs
			}
			sum = sumMs / 1000
		} else {
			seenPkg := false
			for p, sec := range input.UsedTodayByPackageSec {
				if p == pkg {
					sum += pkgUsed
					seenPkg = true
				} else {
					sum += sec
				}
			}
			if !seenPkg && pkg != "" {
				sum += pkgUsed
			}
		}
		v := input.GlobalUsedTodaySec
		if sum > v {
			v = sum
		}
		if pkgUsed > v {
			v = pkgUsed
		}
		return v

	default:
		return pkgUsed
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

func isDateAndWeekdayActive(dr EffectiveDateRange, days []int, localDate string, todayISO int) bool {
	return dr.ContainsDate(localDate) && containsInt(days, todayISO)
}

// evaluateScheduleWindow returns (activeNow, endSecIfActive, nextStartSecIfInactive)
// combining EffectiveDateRange, ISO DaysOfWeek, and optional HH:MM TimeWindow (incl. overnight wrap).
func evaluateScheduleWindow(sched TimeWindow, dr EffectiveDateRange, localNow time.Time) (bool, int64, int64) {
	todayDate := localNow.Format("2006-01-02")
	prevDate := localNow.AddDate(0, 0, -1).Format("2006-01-02")
	todayISO := isoWeekday(localNow.Weekday())
	prevISO := prevISOWeekday(todayISO)
	nowMin := localNow.Hour()*60 + localNow.Minute()
	secOfDay := int64(localNow.Hour()*3600 + localNow.Minute()*60 + localNow.Second())

	if !sched.HasTimeWindow {
		if isDateAndWeekdayActive(dr, sched.DaysOfWeek, todayDate, todayISO) {
			endSec := secondsUntilAllDayInactive(dr, sched.DaysOfWeek, localNow, secOfDay)
			return true, endSec, 0
		}
		nextSec := secondsUntilNextDayActive(dr, sched.DaysOfWeek, localNow)
		return false, 0, nextSec
	}

	if sched.StartMin < sched.EndMin {
		if isDateAndWeekdayActive(dr, sched.DaysOfWeek, todayDate, todayISO) && nowMin >= sched.StartMin && nowMin < sched.EndMin {
			rem := int64(sched.EndMin)*60 - secOfDay
			if rem < 1 {
				rem = 1
			}
			return true, rem, 0
		}
		return false, 0, secondsUntilNextTimedStart(dr, sched.DaysOfWeek, sched.StartMin, localNow, secOfDay)
	}

	// Overnight wrap: StartMin > EndMin (e.g. 22:00..07:00)
	if nowMin >= sched.StartMin && isDateAndWeekdayActive(dr, sched.DaysOfWeek, todayDate, todayISO) {
		rem := (86400 - secOfDay) + int64(sched.EndMin)*60
		if rem < 1 {
			rem = 1
		}
		return true, rem, 0
	}
	if nowMin < sched.EndMin && isDateAndWeekdayActive(dr, sched.DaysOfWeek, prevDate, prevISO) {
		rem := int64(sched.EndMin)*60 - secOfDay
		if rem < 1 {
			rem = 1
		}
		return true, rem, 0
	}
	return false, 0, secondsUntilNextTimedStart(dr, sched.DaysOfWeek, sched.StartMin, localNow, secOfDay)
}

func dateFloor(t time.Time) time.Time {
	return time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, t.Location())
}

func diffCalendarDays(targetDay, baseDay time.Time) int64 {
	// Both are midnight in the same fixed-offset location, so Sub is an exact multiple of 24h.
	return int64(targetDay.Sub(baseDay) / (24 * time.Hour))
}

func secondsUntilAllDayInactive(dr EffectiveDateRange, days []int, localNow time.Time, secOfDay int64) int64 {
	todayFloor := dateFloor(localNow)
	// Walk up to 7 days for any weekday gap or near effective_to boundary.
	for offset := 1; offset <= 7; offset++ {
		cand := todayFloor.AddDate(0, 0, offset)
		candDate := cand.Format("2006-01-02")
		candISO := isoWeekday(cand.Weekday())
		if !isDateAndWeekdayActive(dr, days, candDate, candISO) {
			rem := int64(offset)*86400 - secOfDay
			if rem < 1 {
				rem = 1
			}
			return rem
		}
	}
	// All 7 weekdays are active; ends only when effective_to expires (at effective_to + 1 day 00:00).
	if dr.EffectiveTo != "" {
		if endDate, err := time.ParseInLocation("2006-01-02", dr.EffectiveTo, localNow.Location()); err == nil {
			afterEnd := endDate.AddDate(0, 0, 1)
			daysDiff := diffCalendarDays(afterEnd, todayFloor)
			if daysDiff > 0 {
				rem := daysDiff*86400 - secOfDay
				if rem > 0 {
					return rem
				}
			}
		}
	}
	return 0
}

func secondsUntilNextDayActive(dr EffectiveDateRange, days []int, localNow time.Time) int64 {
	todayFloor := dateFloor(localNow)
	todayDate := todayFloor.Format("2006-01-02")
	secOfDay := int64(localNow.Hour()*3600 + localNow.Minute()*60 + localNow.Second())

	if dr.EffectiveTo != "" && todayDate >= dr.EffectiveTo {
		return 0
	}

	searchStart := todayFloor.AddDate(0, 0, 1)
	if dr.EffectiveFrom != "" {
		if fromDate, err := time.ParseInLocation("2006-01-02", dr.EffectiveFrom, localNow.Location()); err == nil {
			if fromDate.After(searchStart) {
				searchStart = fromDate
			}
		}
	}

	for offset := 0; offset < 7; offset++ {
		cand := searchStart.AddDate(0, 0, offset)
		candDate := cand.Format("2006-01-02")
		if dr.EffectiveTo != "" && candDate > dr.EffectiveTo {
			return 0
		}
		if isDateAndWeekdayActive(dr, days, candDate, isoWeekday(cand.Weekday())) {
			daysDiff := diffCalendarDays(cand, todayFloor)
			delta := daysDiff*86400 - secOfDay
			if delta > 0 {
				return delta
			}
		}
	}
	return 0
}

func secondsUntilNextTimedStart(dr EffectiveDateRange, days []int, startMin int, localNow time.Time, secOfDay int64) int64 {
	todayFloor := dateFloor(localNow)
	todayDate := todayFloor.Format("2006-01-02")
	startSec := int64(startMin) * 60

	if dr.EffectiveTo != "" && todayDate > dr.EffectiveTo {
		return 0
	}

	// Check later today first.
	if startSec > secOfDay && isDateAndWeekdayActive(dr, days, todayDate, isoWeekday(localNow.Weekday())) {
		return startSec - secOfDay
	}

	searchStart := todayFloor.AddDate(0, 0, 1)
	if dr.EffectiveFrom != "" {
		if fromDate, err := time.ParseInLocation("2006-01-02", dr.EffectiveFrom, localNow.Location()); err == nil {
			if fromDate.After(searchStart) {
				searchStart = fromDate
			}
		}
	}

	for offset := 0; offset < 7; offset++ {
		cand := searchStart.AddDate(0, 0, offset)
		candDate := cand.Format("2006-01-02")
		if dr.EffectiveTo != "" && candDate > dr.EffectiveTo {
			return 0
		}
		if isDateAndWeekdayActive(dr, days, candDate, isoWeekday(cand.Weekday())) {
			daysDiff := diffCalendarDays(cand, todayFloor)
			delta := daysDiff*86400 + startSec - secOfDay
			if delta > 0 {
				return delta
			}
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
