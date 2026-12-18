package eval

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/fallencrystal/yueguard/internal/protocol"
)

const (
	ModuleID      = "app_usage"
	ModuleVersion = "1.0.0"

	RuleTypeDailyQuota    = "daily_quota"
	RuleTypeSessionLimit  = "session_limit"
	RuleTypeScheduleBlock = "schedule_block"
	RuleTypeAppBlock      = "app_block"
	RuleTypeWhitelist     = "whitelist"

	statusBadRequest = 400
	statusConflict   = 409
)

// TargetType identifies what scope an app_usage rule targets.
type TargetType string

const (
	TargetPackage  TargetType = "package"
	TargetAppGroup TargetType = "app_group"
	TargetCategory TargetType = "category"
	TargetGlobal   TargetType = "global"
)

// RuleTarget specifies the target of an app_usage policy rule.
type RuleTarget struct {
	Type     TargetType `json:"type"`
	Value    string     `json:"value"`
	Packages []string   `json:"packages,omitempty"` // Optional inline fallback for app_group targets
}

// RuleAction defines the enforcement action configured on a policy rule.
type RuleAction string

const (
	ActionWarn      RuleAction = "warn"
	ActionSoftBlock RuleAction = "soft_block"
	ActionHardBlock RuleAction = "hard_block"
)

// StandardCategories are the built-in app categories; custom lowercase slugs matching categoryRegexp are also allowed.
var StandardCategories = []string{
	"games",
	"social",
	"video",
	"education",
	"productivity",
	"communication",
	"browser",
	"system",
	"other",
}

var categoryRegexp = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,31}$`)

// IsValidCategory reports whether cat is a valid lowercase category slug (1..32 chars).
func IsValidCategory(cat string) bool {
	return categoryRegexp.MatchString(cat)
}

// NormalizeCategory trims and lowercases a category slug.
func NormalizeCategory(cat string) string {
	return strings.ToLower(strings.TrimSpace(cat))
}

// DailyQuotaRule is the validated form of a daily_quota rule payload.
type DailyQuotaRule struct {
	Target            RuleTarget
	WeekdayLimitSec   int64
	WeekendLimitSec   int64
	WarnThresholdsSec []int64
	Action            RuleAction
}

// SessionLimitRule is the validated form of a session_limit rule payload.
type SessionLimitRule struct {
	Target            RuleTarget
	MaxContinuousSec  int64
	CooldownSec       int64
	WarnThresholdsSec []int64
	Action            RuleAction
}

// ScheduleBlockRule is the validated form of a schedule_block rule payload.
type ScheduleBlockRule struct {
	Target         RuleTarget
	DaysOfWeek     []int // ISO 1=Mon..7=Sun, sorted & deduplicated
	StartLocalTime string
	EndLocalTime   string
	StartMin       int // 0..1439
	EndMin         int // 0..1440
	Action         RuleAction
	Label          string
}

// AppBlockRule is the validated form of an app_block rule payload.
type AppBlockRule struct {
	Target RuleTarget
	Action RuleAction
	Reason string
}

// WhitelistRule is the validated form of a whitelist rule payload.
type WhitelistRule struct {
	Target        RuleTarget
	AlwaysAllowed bool
	Reason        string
}

func invalidPolicyErr(msg string) error {
	return protocol.NewAPIError(statusBadRequest, "INVALID_POLICY_RULE", msg)
}

func decodePayloadObject(payload json.RawMessage) (map[string]json.RawMessage, error) {
	trimmed := bytes.TrimSpace(payload)
	if len(trimmed) == 0 {
		return nil, invalidPolicyErr("rule payload is required")
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &obj); err != nil || obj == nil {
		return nil, invalidPolicyErr("rule payload must be a JSON object")
	}
	return obj, nil
}

func isJSONNull(raw json.RawMessage) bool {
	t := bytes.TrimSpace(raw)
	return len(t) == 0 || bytes.Equal(t, []byte("null"))
}

// ParseRuleTarget extracts and validates the rule target from canonical nested, flat, or shorthand fields.
func ParseRuleTarget(payload json.RawMessage) (RuleTarget, error) {
	obj, err := decodePayloadObject(payload)
	if err != nil {
		return RuleTarget{}, err
	}
	return parseRuleTargetFromMap(obj)
}

func parseRuleTargetFromMap(obj map[string]json.RawMessage) (RuleTarget, error) {
	var candidates []RuleTarget

	// 1. Canonical "target" field (object or wildcard string "*" / "global")
	if rawTarget, ok := obj["target"]; ok && !isJSONNull(rawTarget) {
		trimmed := bytes.TrimSpace(rawTarget)
		if len(trimmed) > 0 && trimmed[0] == '"' {
			var s string
			if err := json.Unmarshal(trimmed, &s); err != nil {
				return RuleTarget{}, invalidPolicyErr("target must be an object or '*'/'global'")
			}
			s = strings.TrimSpace(strings.ToLower(s))
			if s == "*" || s == "global" {
				candidates = append(candidates, RuleTarget{Type: TargetGlobal, Value: "*"})
			} else {
				return RuleTarget{}, invalidPolicyErr("string target must be '*' or 'global'")
			}
		} else {
			var t RuleTarget
			if err := json.Unmarshal(trimmed, &t); err != nil {
				return RuleTarget{}, invalidPolicyErr("target must be a valid object with type and value")
			}
			candidates = append(candidates, t)
		}
	}

	// 2. Flat fields: target_type + target_value (or target_id)
	rawTT, hasTT := obj["target_type"]
	rawTV, hasTV := obj["target_value"]
	rawTID, hasTID := obj["target_id"]
	if (hasTT && !isJSONNull(rawTT)) || (hasTV && !isJSONNull(rawTV)) || (hasTID && !isJSONNull(rawTID)) {
		if !hasTT || isJSONNull(rawTT) {
			return RuleTarget{}, invalidPolicyErr("target_type is required when target_value/target_id is provided")
		}
		var tt string
		if err := json.Unmarshal(rawTT, &tt); err != nil {
			return RuleTarget{}, invalidPolicyErr("target_type must be a string")
		}
		var tv string
		if hasTV && !isJSONNull(rawTV) {
			if err := json.Unmarshal(rawTV, &tv); err != nil {
				return RuleTarget{}, invalidPolicyErr("target_value must be a string")
			}
		} else if hasTID && !isJSONNull(rawTID) {
			if err := json.Unmarshal(rawTID, &tv); err != nil {
				return RuleTarget{}, invalidPolicyErr("target_id must be a string")
			}
		}
		candidates = append(candidates, RuleTarget{Type: TargetType(tt), Value: tv})
	}

	// 3. Shorthand fields (package_id, app_group_id, category)
	shorthandKeys := []struct {
		key string
		typ TargetType
	}{
		{"package_id", TargetPackage},
		{"app_group_id", TargetAppGroup},
		{"category", TargetCategory},
	}
	shorthandCount := 0
	for _, sk := range shorthandKeys {
		raw, ok := obj[sk.key]
		if !ok || isJSONNull(raw) {
			continue
		}
		var v string
		if err := json.Unmarshal(raw, &v); err != nil {
			return RuleTarget{}, invalidPolicyErr(sk.key + " must be a string")
		}
		v = strings.TrimSpace(v)
		if v == "" {
			return RuleTarget{}, invalidPolicyErr(sk.key + " must not be empty")
		}
		shorthandCount++
		candidates = append(candidates, RuleTarget{Type: sk.typ, Value: v})
	}

	if shorthandCount > 1 {
		return RuleTarget{}, invalidPolicyErr("at most one shorthand target field (package_id, app_group_id, category) may be provided")
	}
	if len(candidates) == 0 {
		return RuleTarget{}, invalidPolicyErr("rule target is required")
	}

	// Normalize all candidates and reject ambiguous/conflicting definitions.
	normalized, err := normalizeAndValidateTarget(candidates[0])
	if err != nil {
		return RuleTarget{}, err
	}
	for i := 1; i < len(candidates); i++ {
		other, err := normalizeAndValidateTarget(candidates[i])
		if err != nil {
			return RuleTarget{}, err
		}
		if other.Type != normalized.Type || other.Value != normalized.Value {
			return RuleTarget{}, invalidPolicyErr("conflicting target representations in rule payload")
		}
		if len(normalized.Packages) == 0 && len(other.Packages) > 0 {
			normalized.Packages = other.Packages
		}
	}

	// Optional top-level "packages" fallback for app_group targets if not already populated on target.
	if normalized.Type == TargetAppGroup && len(normalized.Packages) == 0 {
		if rawPkgs, ok := obj["packages"]; ok && !isJSONNull(rawPkgs) {
			var pkgs []string
			if err := json.Unmarshal(rawPkgs, &pkgs); err != nil {
				return RuleTarget{}, invalidPolicyErr("packages must be an array of strings")
			}
			normalized.Packages = sanitizePackages(pkgs)
		}
	}

	return normalized, nil
}

func normalizeAndValidateTarget(t RuleTarget) (RuleTarget, error) {
	t.Type = TargetType(strings.ToLower(strings.TrimSpace(string(t.Type))))
	t.Value = strings.TrimSpace(t.Value)

	switch t.Type {
	case TargetGlobal:
		if t.Value == "" || t.Value == "*" || strings.EqualFold(t.Value, "global") {
			t.Value = "*"
		} else {
			return RuleTarget{}, invalidPolicyErr("global target value must be '*' or empty")
		}
		t.Packages = nil
	case TargetPackage:
		n := utf8.RuneCountInString(t.Value)
		if n < 1 || n > 255 || strings.ContainsAny(t.Value, " \t\r\n") {
			return RuleTarget{}, invalidPolicyErr("package target value must be 1..255 non-whitespace characters")
		}
		t.Packages = nil
	case TargetAppGroup:
		n := utf8.RuneCountInString(t.Value)
		if n < 1 || n > 255 {
			return RuleTarget{}, invalidPolicyErr("app_group target value must be 1..255 characters")
		}
		if len(t.Packages) > 0 {
			t.Packages = sanitizePackages(t.Packages)
		}
	case TargetCategory:
		t.Value = NormalizeCategory(t.Value)
		if !IsValidCategory(t.Value) {
			return RuleTarget{}, invalidPolicyErr("category target value must match ^[a-z][a-z0-9_-]{0,31}$")
		}
		t.Packages = nil
	default:
		return RuleTarget{}, invalidPolicyErr("target.type must be one of package, app_group, category, global")
	}

	return t, nil
}

func sanitizePackages(pkgs []string) []string {
	seen := make(map[string]struct{}, len(pkgs))
	out := make([]string, 0, len(pkgs))
	for _, p := range pkgs {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if _, dup := seen[p]; dup {
			continue
		}
		seen[p] = struct{}{}
		out = append(out, p)
	}
	return out
}

func parseWarnThresholds(raw json.RawMessage) ([]int64, error) {
	if isJSONNull(raw) {
		return nil, nil
	}
	var vals []int64
	if err := json.Unmarshal(raw, &vals); err != nil {
		return nil, invalidPolicyErr("warn_thresholds_sec must be an array of integers")
	}
	if len(vals) > 10 {
		return nil, invalidPolicyErr("warn_thresholds_sec may contain at most 10 items")
	}
	seen := make(map[int64]struct{}, len(vals))
	out := make([]int64, 0, len(vals))
	for _, v := range vals {
		if v < 1 || v > 86400 {
			return nil, invalidPolicyErr("each warn_thresholds_sec entry must be in 1..86400")
		}
		if _, dup := seen[v]; dup {
			continue
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out, nil
}

func parseAction(raw json.RawMessage, allowWarn bool, defaultAction RuleAction) (RuleAction, error) {
	if isJSONNull(raw) {
		return defaultAction, nil
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return "", invalidPolicyErr("action must be a string")
	}
	a := RuleAction(strings.ToLower(strings.TrimSpace(s)))
	if a == "" {
		return defaultAction, nil
	}
	switch a {
	case ActionSoftBlock, ActionHardBlock:
		return a, nil
	case ActionWarn:
		if allowWarn {
			return a, nil
		}
		return "", invalidPolicyErr("action 'warn' is not allowed for this rule type")
	default:
		if allowWarn {
			return "", invalidPolicyErr("action must be one of warn, soft_block, hard_block")
		}
		return "", invalidPolicyErr("action must be soft_block or hard_block")
	}
}

func parseOptionalInt64(obj map[string]json.RawMessage, key string) (*int64, error) {
	raw, ok := obj[key]
	if !ok || isJSONNull(raw) {
		return nil, nil
	}
	var v int64
	if err := json.Unmarshal(raw, &v); err != nil {
		return nil, invalidPolicyErr(key + " must be an integer")
	}
	return &v, nil
}

// ParseDailyQuota parses and validates a daily_quota rule payload.
func ParseDailyQuota(payload json.RawMessage) (DailyQuotaRule, error) {
	obj, err := decodePayloadObject(payload)
	if err != nil {
		return DailyQuotaRule{}, err
	}
	target, err := parseRuleTargetFromMap(obj)
	if err != nil {
		return DailyQuotaRule{}, err
	}

	weekday, err := parseOptionalInt64(obj, "weekday_limit_sec")
	if err != nil {
		return DailyQuotaRule{}, err
	}
	weekend, err := parseOptionalInt64(obj, "weekend_limit_sec")
	if err != nil {
		return DailyQuotaRule{}, err
	}

	if weekday == nil && weekend == nil {
		fallback, err := parseOptionalInt64(obj, "daily_limit_sec")
		if err != nil {
			return DailyQuotaRule{}, err
		}
		if fallback == nil {
			fallback, err = parseOptionalInt64(obj, "limit_sec")
			if err != nil {
				return DailyQuotaRule{}, err
			}
		}
		if fallback == nil {
			return DailyQuotaRule{}, invalidPolicyErr("daily_quota requires weekday_limit_sec, weekend_limit_sec, or daily_limit_sec")
		}
		weekday = fallback
		weekend = fallback
	} else if weekday == nil {
		weekday = weekend
	} else if weekend == nil {
		weekend = weekday
	}

	if *weekday < 0 || *weekday > 86400 {
		return DailyQuotaRule{}, invalidPolicyErr("weekday_limit_sec must be in 0..86400")
	}
	if *weekend < 0 || *weekend > 86400 {
		return DailyQuotaRule{}, invalidPolicyErr("weekend_limit_sec must be in 0..86400")
	}
	if *weekday == 0 && *weekend == 0 {
		return DailyQuotaRule{}, invalidPolicyErr("at least one of weekday_limit_sec or weekend_limit_sec must be > 0")
	}

	warns, err := parseWarnThresholds(obj["warn_thresholds_sec"])
	if err != nil {
		return DailyQuotaRule{}, err
	}
	action, err := parseAction(obj["action"], true, ActionHardBlock)
	if err != nil {
		return DailyQuotaRule{}, err
	}

	return DailyQuotaRule{
		Target:            target,
		WeekdayLimitSec:   *weekday,
		WeekendLimitSec:   *weekend,
		WarnThresholdsSec: warns,
		Action:            action,
	}, nil
}

// ParseSessionLimit parses and validates a session_limit rule payload.
func ParseSessionLimit(payload json.RawMessage) (SessionLimitRule, error) {
	obj, err := decodePayloadObject(payload)
	if err != nil {
		return SessionLimitRule{}, err
	}
	target, err := parseRuleTargetFromMap(obj)
	if err != nil {
		return SessionLimitRule{}, err
	}

	maxCont, err := parseOptionalInt64(obj, "max_continuous_sec")
	if err != nil {
		return SessionLimitRule{}, err
	}
	if maxCont == nil || *maxCont < 1 || *maxCont > 86400 {
		return SessionLimitRule{}, invalidPolicyErr("max_continuous_sec is required and must be in 1..86400")
	}

	cooldownPtr, err := parseOptionalInt64(obj, "cooldown_sec")
	if err != nil {
		return SessionLimitRule{}, err
	}
	var cooldown int64
	if cooldownPtr != nil {
		if *cooldownPtr < 0 || *cooldownPtr > 86400 {
			return SessionLimitRule{}, invalidPolicyErr("cooldown_sec must be in 0..86400")
		}
		cooldown = *cooldownPtr
	}

	warns, err := parseWarnThresholds(obj["warn_thresholds_sec"])
	if err != nil {
		return SessionLimitRule{}, err
	}
	action, err := parseAction(obj["action"], true, ActionHardBlock)
	if err != nil {
		return SessionLimitRule{}, err
	}

	return SessionLimitRule{
		Target:            target,
		MaxContinuousSec:  *maxCont,
		CooldownSec:       cooldown,
		WarnThresholdsSec: warns,
		Action:            action,
	}, nil
}

func parseHHMM(s string, allow24 bool) (int, error) {
	s = strings.TrimSpace(s)
	if len(s) != 5 || s[2] != ':' {
		return 0, invalidPolicyErr("time must be formatted as HH:MM")
	}
	for _, idx := range []int{0, 1, 3, 4} {
		if s[idx] < '0' || s[idx] > '9' {
			return 0, invalidPolicyErr("time must be formatted as HH:MM")
		}
	}
	hh := int(s[0]-'0')*10 + int(s[1]-'0')
	mm := int(s[3]-'0')*10 + int(s[4]-'0')
	if allow24 && hh == 24 && mm == 0 {
		return 1440, nil
	}
	if hh < 0 || hh > 23 || mm < 0 || mm > 59 {
		return 0, invalidPolicyErr("time out of range (expected 00:00..23:59)")
	}
	return hh*60 + mm, nil
}

// ParseScheduleBlock parses and validates a schedule_block rule payload.
func ParseScheduleBlock(payload json.RawMessage) (ScheduleBlockRule, error) {
	obj, err := decodePayloadObject(payload)
	if err != nil {
		return ScheduleBlockRule{}, err
	}
	target, err := parseRuleTargetFromMap(obj)
	if err != nil {
		return ScheduleBlockRule{}, err
	}

	rawDays, ok := obj["days_of_week"]
	if !ok || isJSONNull(rawDays) {
		return ScheduleBlockRule{}, invalidPolicyErr("days_of_week is required")
	}
	var days []int
	if err := json.Unmarshal(rawDays, &days); err != nil {
		return ScheduleBlockRule{}, invalidPolicyErr("days_of_week must be an array of integers (1..7)")
	}
	if len(days) == 0 {
		return ScheduleBlockRule{}, invalidPolicyErr("days_of_week must not be empty")
	}
	seenDay := make(map[int]struct{}, len(days))
	cleanDays := make([]int, 0, len(days))
	for _, d := range days {
		if d < 1 || d > 7 {
			return ScheduleBlockRule{}, invalidPolicyErr("days_of_week entries must be in 1..7 (1=Mon..7=Sun)")
		}
		if _, dup := seenDay[d]; dup {
			continue
		}
		seenDay[d] = struct{}{}
		cleanDays = append(cleanDays, d)
	}
	sort.Ints(cleanDays)

	var startStr, endStr string
	if raw, ok := obj["start_local_time"]; !ok || isJSONNull(raw) {
		return ScheduleBlockRule{}, invalidPolicyErr("start_local_time is required")
	} else if err := json.Unmarshal(raw, &startStr); err != nil {
		return ScheduleBlockRule{}, invalidPolicyErr("start_local_time must be a string (HH:MM)")
	}
	if raw, ok := obj["end_local_time"]; !ok || isJSONNull(raw) {
		return ScheduleBlockRule{}, invalidPolicyErr("end_local_time is required")
	} else if err := json.Unmarshal(raw, &endStr); err != nil {
		return ScheduleBlockRule{}, invalidPolicyErr("end_local_time must be a string (HH:MM)")
	}

	startMin, err := parseHHMM(startStr, false)
	if err != nil {
		return ScheduleBlockRule{}, invalidPolicyErr("start_local_time: " + err.Error())
	}
	endMin, err := parseHHMM(endStr, true)
	if err != nil {
		return ScheduleBlockRule{}, invalidPolicyErr("end_local_time: " + err.Error())
	}
	if startMin == endMin {
		return ScheduleBlockRule{}, invalidPolicyErr("start_local_time and end_local_time must differ")
	}

	action, err := parseAction(obj["action"], false, ActionHardBlock)
	if err != nil {
		return ScheduleBlockRule{}, err
	}

	var label string
	if raw, ok := obj["label"]; ok && !isJSONNull(raw) {
		if err := json.Unmarshal(raw, &label); err != nil {
			return ScheduleBlockRule{}, invalidPolicyErr("label must be a string")
		}
		label = strings.TrimSpace(label)
		if utf8.RuneCountInString(label) > 120 {
			return ScheduleBlockRule{}, invalidPolicyErr("label must not exceed 120 characters")
		}
	}

	return ScheduleBlockRule{
		Target:         target,
		DaysOfWeek:     cleanDays,
		StartLocalTime: strings.TrimSpace(startStr),
		EndLocalTime:   strings.TrimSpace(endStr),
		StartMin:       startMin,
		EndMin:         endMin,
		Action:         action,
		Label:          label,
	}, nil
}

// ParseAppBlock parses and validates an app_block rule payload.
func ParseAppBlock(payload json.RawMessage) (AppBlockRule, error) {
	obj, err := decodePayloadObject(payload)
	if err != nil {
		return AppBlockRule{}, err
	}
	target, err := parseRuleTargetFromMap(obj)
	if err != nil {
		return AppBlockRule{}, err
	}
	if target.Type == TargetGlobal {
		return AppBlockRule{}, invalidPolicyErr("app_block target cannot be global")
	}

	action, err := parseAction(obj["action"], false, ActionHardBlock)
	if err != nil {
		return AppBlockRule{}, err
	}

	var reason string
	if raw, ok := obj["reason"]; ok && !isJSONNull(raw) {
		if err := json.Unmarshal(raw, &reason); err != nil {
			return AppBlockRule{}, invalidPolicyErr("reason must be a string")
		}
		reason = strings.TrimSpace(reason)
		if utf8.RuneCountInString(reason) > 256 {
			return AppBlockRule{}, invalidPolicyErr("reason must not exceed 256 characters")
		}
	}

	return AppBlockRule{
		Target: target,
		Action: action,
		Reason: reason,
	}, nil
}

// ParseWhitelist parses and validates a whitelist rule payload.
func ParseWhitelist(payload json.RawMessage) (WhitelistRule, error) {
	obj, err := decodePayloadObject(payload)
	if err != nil {
		return WhitelistRule{}, err
	}
	target, err := parseRuleTargetFromMap(obj)
	if err != nil {
		return WhitelistRule{}, err
	}
	if target.Type != TargetPackage {
		return WhitelistRule{}, invalidPolicyErr("whitelist target must be of type 'package'")
	}

	alwaysAllowed := true
	if raw, ok := obj["always_allowed"]; ok && !isJSONNull(raw) {
		var b bool
		if err := json.Unmarshal(raw, &b); err != nil {
			return WhitelistRule{}, invalidPolicyErr("always_allowed must be a boolean")
		}
		if !b {
			return WhitelistRule{}, invalidPolicyErr("whitelist always_allowed cannot be false")
		}
		alwaysAllowed = b
	}

	var reason string
	if raw, ok := obj["reason"]; ok && !isJSONNull(raw) {
		if err := json.Unmarshal(raw, &reason); err != nil {
			return WhitelistRule{}, invalidPolicyErr("reason must be a string")
		}
		reason = strings.TrimSpace(reason)
		if utf8.RuneCountInString(reason) > 256 {
			return WhitelistRule{}, invalidPolicyErr("reason must not exceed 256 characters")
		}
	}

	return WhitelistRule{
		Target:        target,
		AlwaysAllowed: alwaysAllowed,
		Reason:        reason,
	}, nil
}

// ValidateRulePayload validates any of the 5 app_usage rule types (schema_version == 1).
func ValidateRulePayload(ruleType string, schemaVersion int, payload json.RawMessage) error {
	if schemaVersion != 1 {
		return invalidPolicyErr("schema_version must be 1")
	}
	switch ruleType {
	case RuleTypeDailyQuota:
		_, err := ParseDailyQuota(payload)
		return err
	case RuleTypeSessionLimit:
		_, err := ParseSessionLimit(payload)
		return err
	case RuleTypeScheduleBlock:
		_, err := ParseScheduleBlock(payload)
		return err
	case RuleTypeAppBlock:
		_, err := ParseAppBlock(payload)
		return err
	case RuleTypeWhitelist:
		_, err := ParseWhitelist(payload)
		return err
	default:
		return invalidPolicyErr(fmt.Sprintf("unknown app_usage rule_type %q", ruleType))
	}
}

// CheckRuleConflict performs pure in-memory cross-rule conflict checking (safe inside SQLite write tx).
// Rejects conflicting enabled same-package app_block + whitelist rules with 409 CONFLICT.
func CheckRuleConflict(candidate protocol.PolicyRule, existing []protocol.PolicyRule) error {
	if candidate.ModuleID != ModuleID || !candidate.Enabled {
		return nil
	}
	if candidate.RuleType != RuleTypeAppBlock && candidate.RuleType != RuleTypeWhitelist {
		return nil
	}
	candTarget, err := ParseRuleTarget(candidate.Payload)
	if err != nil || candTarget.Type != TargetPackage {
		return nil
	}
	candID := candidate.CanonicalID()

	for _, ex := range existing {
		if ex.ModuleID != ModuleID || !ex.Enabled {
			continue
		}
		if candID != "" && ex.CanonicalID() == candID {
			continue
		}
		isOpposite := (candidate.RuleType == RuleTypeAppBlock && ex.RuleType == RuleTypeWhitelist) ||
			(candidate.RuleType == RuleTypeWhitelist && ex.RuleType == RuleTypeAppBlock)
		if !isOpposite {
			continue
		}
		exTarget, err := ParseRuleTarget(ex.Payload)
		if err != nil || exTarget.Type != TargetPackage {
			continue
		}
		if exTarget.Value == candTarget.Value {
			return protocol.NewAPIError(
				statusConflict,
				"CONFLICT",
				fmt.Sprintf("conflicting %s and %s rule for package %q", candidate.RuleType, ex.RuleType, candTarget.Value),
			)
		}
	}
	return nil
}
