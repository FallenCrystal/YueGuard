package eval

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/fallencrystal/yueguard/internal/protocol"
)

const (
	ModuleID      = "app_usage"
	ModuleVersion = "1.0.0"

	RuleTypeAllowlist    = "allowlist"
	RuleTypeBlocklist    = "blocklist"
	RuleTypeDailyQuota   = "daily_quota"
	RuleTypeSessionLimit = "session_limit"

	statusBadRequest = 400
	statusConflict   = 409

	maxTargetPackages = 500
)

// TargetType identifies what scope an app_usage rule targets.
type TargetType string

const (
	TargetPackage  TargetType = "package"
	TargetPackages TargetType = "packages"
	TargetAppGroup TargetType = "app_group"
	TargetGlobal   TargetType = "global"
)

// RuleTarget specifies the target of an app_usage policy rule.
type RuleTarget struct {
	Type     TargetType `json:"type"`
	Value    string     `json:"value,omitempty"`
	Packages []string   `json:"packages,omitempty"` // Package list for packages target or inline fallback for app_group
}

// RuleAction defines the enforcement action configured on a policy rule.
type RuleAction string

const (
	ActionWarn      RuleAction = "warn"
	ActionSoftBlock RuleAction = "soft_block"
	ActionHardBlock RuleAction = "hard_block"
)

// QuotaMode controls whether a daily_quota rule applies per matched app or as a shared pool across matched apps.
type QuotaMode string

const (
	QuotaModeShared QuotaMode = "shared"
	QuotaModePerApp QuotaMode = "per_app"
)

// StandardCategories are kept for inventory/analytics display compatibility (not usable as policy rule targets).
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

// EffectiveDateRange restricts a temporary rule to an inclusive local-date window (YYYY-MM-DD).
type EffectiveDateRange struct {
	EffectiveFrom string // optional YYYY-MM-DD
	EffectiveTo   string // optional YYYY-MM-DD
}

// IsTemporary reports whether either bound of the date range is set.
func (d EffectiveDateRange) IsTemporary() bool {
	return d.EffectiveFrom != "" || d.EffectiveTo != ""
}

// ContainsDate reports whether localDate (YYYY-MM-DD) falls within the inclusive date range.
func (d EffectiveDateRange) ContainsDate(localDate string) bool {
	if d.EffectiveFrom != "" && localDate < d.EffectiveFrom {
		return false
	}
	if d.EffectiveTo != "" && localDate > d.EffectiveTo {
		return false
	}
	return true
}

// TimeWindow represents optional weekday + local time-of-day scheduling (supports all-day and overnight wraps).
type TimeWindow struct {
	DaysOfWeek     []int // ISO 1=Mon..7=Sun, sorted & deduplicated (defaults to 1..7)
	HasTimeWindow  bool
	StartLocalTime string
	EndLocalTime   string
	StartMin       int // 0..1439
	EndMin         int // 0..1440
}

// AllowlistRule is the validated form of an allowlist rule payload.
type AllowlistRule struct {
	Target       RuleTarget
	Schedule     TimeWindow
	DateRange    EffectiveDateRange
	BypassQuotas bool
	Label        string
}

// BlocklistRule is the validated form of a blocklist rule payload.
type BlocklistRule struct {
	Target    RuleTarget
	Schedule  TimeWindow
	DateRange EffectiveDateRange
	Action    RuleAction
	Label     string
}

// DailyQuotaRule is the validated form of a daily_quota rule payload.
type DailyQuotaRule struct {
	Target            RuleTarget
	QuotaMode         QuotaMode
	DaysOfWeek        []int
	DateRange         EffectiveDateRange
	WeekdayLimitSec   int64
	WeekendLimitSec   int64
	WarnThresholdsSec []int64
	Action            RuleAction
	Label             string
}

// SessionLimitRule is the validated form of a session_limit rule payload.
type SessionLimitRule struct {
	Target            RuleTarget
	DaysOfWeek        []int
	DateRange         EffectiveDateRange
	MaxContinuousSec  int64
	CooldownSec       int64
	WarnThresholdsSec []int64
	Action            RuleAction
	Label             string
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

	// Explicitly reject legacy category shorthand if provided.
	if rawCat, ok := obj["category"]; ok && !isJSONNull(rawCat) {
		return RuleTarget{}, invalidPolicyErr("category target is not supported; use package, packages, app_group, or global")
	}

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
				return RuleTarget{}, invalidPolicyErr("target must be a valid object")
			}
			// Allow top-level packages fallback when target.type == "packages" or "app_group" and target.packages is empty.
			if len(t.Packages) == 0 && (strings.EqualFold(strings.TrimSpace(string(t.Type)), string(TargetPackages)) ||
				strings.EqualFold(strings.TrimSpace(string(t.Type)), string(TargetAppGroup))) {
				if rawPkgs, ok := obj["packages"]; ok && !isJSONNull(rawPkgs) {
					var pkgs []string
					if err := json.Unmarshal(rawPkgs, &pkgs); err != nil {
						return RuleTarget{}, invalidPolicyErr("packages must be an array of strings")
					}
					t.Packages = pkgs
				}
			}
			candidates = append(candidates, t)
		}
	}

	// 2. Flat fields: target_type + target_value (or target_id) (+ optional packages)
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
		var pkgs []string
		if rawPkgs, ok := obj["packages"]; ok && !isJSONNull(rawPkgs) {
			if err := json.Unmarshal(rawPkgs, &pkgs); err != nil {
				return RuleTarget{}, invalidPolicyErr("packages must be an array of strings")
			}
		}
		candidates = append(candidates, RuleTarget{Type: TargetType(tt), Value: tv, Packages: pkgs})
	}

	// 3. Shorthand fields (package_id, app_group_id, or standalone packages array)
	shorthandCount := 0
	for _, sk := range []struct {
		key string
		typ TargetType
	}{
		{"package_id", TargetPackage},
		{"app_group_id", TargetAppGroup},
	} {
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

	// Standalone top-level "packages" array acts as TargetPackages shorthand when no other target was specified.
	if len(candidates) == 0 {
		if rawPkgs, ok := obj["packages"]; ok && !isJSONNull(rawPkgs) {
			var pkgs []string
			if err := json.Unmarshal(rawPkgs, &pkgs); err != nil {
				return RuleTarget{}, invalidPolicyErr("packages must be an array of strings")
			}
			shorthandCount++
			candidates = append(candidates, RuleTarget{Type: TargetPackages, Packages: pkgs})
		}
	}

	if shorthandCount > 1 {
		return RuleTarget{}, invalidPolicyErr("at most one shorthand target field (package_id, app_group_id, packages) may be provided")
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
		if !targetsEquivalent(normalized, other) {
			return RuleTarget{}, invalidPolicyErr("conflicting target representations in rule payload")
		}
		if len(normalized.Packages) == 0 && len(other.Packages) > 0 {
			normalized.Packages = other.Packages
		}
	}

	// Optional top-level "packages" fallback for app_group targets if not already populated.
	if normalized.Type == TargetAppGroup && len(normalized.Packages) == 0 {
		if rawPkgs, ok := obj["packages"]; ok && !isJSONNull(rawPkgs) {
			var pkgs []string
			if err := json.Unmarshal(rawPkgs, &pkgs); err != nil {
				return RuleTarget{}, invalidPolicyErr("packages must be an array of strings")
			}
			clean, err := validatePackages(pkgs)
			if err != nil {
				return RuleTarget{}, err
			}
			normalized.Packages = clean
		}
	}
	// Reject stray top-level "packages" for package/global targets.
	if normalized.Type != TargetAppGroup && normalized.Type != TargetPackages {
		if rawPkgs, ok := obj["packages"]; ok && !isJSONNull(rawPkgs) {
			return RuleTarget{}, invalidPolicyErr("packages is only valid for packages or app_group targets")
		}
	}

	return normalized, nil
}

func targetsEquivalent(a, b RuleTarget) bool {
	if a.Type != b.Type || a.Value != b.Value {
		return false
	}
	if a.Type == TargetPackages || (a.Type == TargetAppGroup && (len(a.Packages) > 0 || len(b.Packages) > 0)) {
		if a.Type == TargetAppGroup && (len(a.Packages) == 0 || len(b.Packages) == 0) {
			return true
		}
		if len(a.Packages) != len(b.Packages) {
			return false
		}
		sa := append([]string(nil), a.Packages...)
		sb := append([]string(nil), b.Packages...)
		sort.Strings(sa)
		sort.Strings(sb)
		for i := range sa {
			if sa[i] != sb[i] {
				return false
			}
		}
	}
	return true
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
	case TargetPackages:
		clean, err := validatePackages(t.Packages)
		if err != nil {
			return RuleTarget{}, err
		}
		if len(clean) == 0 {
			return RuleTarget{}, invalidPolicyErr("packages target requires at least one package ID")
		}
		t.Value = ""
		t.Packages = clean
	case TargetAppGroup:
		n := utf8.RuneCountInString(t.Value)
		if n < 1 || n > 255 {
			return RuleTarget{}, invalidPolicyErr("app_group target value must be 1..255 characters")
		}
		if len(t.Packages) > 0 {
			clean, err := validatePackages(t.Packages)
			if err != nil {
				return RuleTarget{}, err
			}
			t.Packages = clean
		}
	default:
		return RuleTarget{}, invalidPolicyErr("target.type must be one of package, packages, app_group, global")
	}

	return t, nil
}

func validatePackages(pkgs []string) ([]string, error) {
	if len(pkgs) > maxTargetPackages {
		return nil, invalidPolicyErr(fmt.Sprintf("packages may contain at most %d items", maxTargetPackages))
	}
	seen := make(map[string]struct{}, len(pkgs))
	out := make([]string, 0, len(pkgs))
	for _, p := range pkgs {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		n := utf8.RuneCountInString(p)
		if n > 255 || strings.ContainsAny(p, " \t\r\n") {
			return nil, invalidPolicyErr("each package ID must be 1..255 non-whitespace characters")
		}
		if _, dup := seen[p]; dup {
			continue
		}
		seen[p] = struct{}{}
		out = append(out, p)
	}
	return out, nil
}

func parseDateYYYYMMDD(raw string, field string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", nil
	}
	if len(s) != 10 {
		return "", invalidPolicyErr(field + " must be formatted as YYYY-MM-DD")
	}
	if _, err := time.Parse("2006-01-02", s); err != nil {
		return "", invalidPolicyErr(field + " must be a valid YYYY-MM-DD calendar date")
	}
	return s, nil
}

func parseEffectiveDateRange(obj map[string]json.RawMessage) (EffectiveDateRange, error) {
	var dr EffectiveDateRange
	if raw, ok := obj["effective_from"]; ok && !isJSONNull(raw) {
		var s string
		if err := json.Unmarshal(raw, &s); err != nil {
			return EffectiveDateRange{}, invalidPolicyErr("effective_from must be a string (YYYY-MM-DD)")
		}
		parsed, err := parseDateYYYYMMDD(s, "effective_from")
		if err != nil {
			return EffectiveDateRange{}, err
		}
		dr.EffectiveFrom = parsed
	}
	if raw, ok := obj["effective_to"]; ok && !isJSONNull(raw) {
		var s string
		if err := json.Unmarshal(raw, &s); err != nil {
			return EffectiveDateRange{}, invalidPolicyErr("effective_to must be a string (YYYY-MM-DD)")
		}
		parsed, err := parseDateYYYYMMDD(s, "effective_to")
		if err != nil {
			return EffectiveDateRange{}, err
		}
		dr.EffectiveTo = parsed
	}
	if dr.EffectiveFrom != "" && dr.EffectiveTo != "" && dr.EffectiveFrom > dr.EffectiveTo {
		return EffectiveDateRange{}, invalidPolicyErr("effective_from must be on or before effective_to")
	}
	return dr, nil
}

var allISOWeekdays = []int{1, 2, 3, 4, 5, 6, 7}

func parseOptionalDaysOfWeek(obj map[string]json.RawMessage) ([]int, error) {
	rawDays, ok := obj["days_of_week"]
	if !ok || isJSONNull(rawDays) {
		cp := make([]int, len(allISOWeekdays))
		copy(cp, allISOWeekdays)
		return cp, nil
	}
	var days []int
	if err := json.Unmarshal(rawDays, &days); err != nil {
		return nil, invalidPolicyErr("days_of_week must be an array of integers (1..7)")
	}
	if len(days) == 0 {
		return nil, invalidPolicyErr("days_of_week must not be empty when specified")
	}
	seenDay := make(map[int]struct{}, len(days))
	cleanDays := make([]int, 0, len(days))
	for _, d := range days {
		if d < 1 || d > 7 {
			return nil, invalidPolicyErr("days_of_week entries must be in 1..7 (1=Mon..7=Sun)")
		}
		if _, dup := seenDay[d]; dup {
			continue
		}
		seenDay[d] = struct{}{}
		cleanDays = append(cleanDays, d)
	}
	sort.Ints(cleanDays)
	return cleanDays, nil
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

func parseOptionalTimeWindow(obj map[string]json.RawMessage) (TimeWindow, error) {
	days, err := parseOptionalDaysOfWeek(obj)
	if err != nil {
		return TimeWindow{}, err
	}

	var startStr, endStr string
	if raw, ok := obj["start_local_time"]; ok && !isJSONNull(raw) {
		if err := json.Unmarshal(raw, &startStr); err != nil {
			return TimeWindow{}, invalidPolicyErr("start_local_time must be a string (HH:MM)")
		}
		startStr = strings.TrimSpace(startStr)
	}
	if raw, ok := obj["end_local_time"]; ok && !isJSONNull(raw) {
		if err := json.Unmarshal(raw, &endStr); err != nil {
			return TimeWindow{}, invalidPolicyErr("end_local_time must be a string (HH:MM)")
		}
		endStr = strings.TrimSpace(endStr)
	}

	if startStr == "" && endStr == "" {
		return TimeWindow{
			DaysOfWeek:    days,
			HasTimeWindow: false,
		}, nil
	}
	if startStr == "" || endStr == "" {
		return TimeWindow{}, invalidPolicyErr("both start_local_time and end_local_time are required when specifying a time window")
	}

	startMin, err := parseHHMM(startStr, false)
	if err != nil {
		return TimeWindow{}, invalidPolicyErr("start_local_time: " + err.Error())
	}
	endMin, err := parseHHMM(endStr, true)
	if err != nil {
		return TimeWindow{}, invalidPolicyErr("end_local_time: " + err.Error())
	}
	if startMin == endMin {
		return TimeWindow{}, invalidPolicyErr("start_local_time and end_local_time must differ")
	}

	return TimeWindow{
		DaysOfWeek:     days,
		HasTimeWindow:  true,
		StartLocalTime: startStr,
		EndLocalTime:   endStr,
		StartMin:       startMin,
		EndMin:         endMin,
	}, nil
}

func parseOptionalLabelOrReason(obj map[string]json.RawMessage) (string, error) {
	for _, key := range []string{"label", "reason"} {
		raw, ok := obj[key]
		if !ok || isJSONNull(raw) {
			continue
		}
		var s string
		if err := json.Unmarshal(raw, &s); err != nil {
			return "", invalidPolicyErr(key + " must be a string")
		}
		s = strings.TrimSpace(s)
		if utf8.RuneCountInString(s) > 256 {
			return "", invalidPolicyErr(key + " must not exceed 256 characters")
		}
		if s != "" {
			return s, nil
		}
	}
	return "", nil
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

func parseQuotaMode(raw json.RawMessage) (QuotaMode, error) {
	if isJSONNull(raw) {
		return QuotaModeShared, nil
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return "", invalidPolicyErr("quota_mode must be a string")
	}
	m := QuotaMode(strings.ToLower(strings.TrimSpace(s)))
	if m == "" {
		return QuotaModeShared, nil
	}
	switch m {
	case QuotaModeShared, QuotaModePerApp:
		return m, nil
	default:
		return "", invalidPolicyErr("quota_mode must be 'shared' or 'per_app'")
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

// ParseAllowlist parses and validates an allowlist rule payload.
func ParseAllowlist(payload json.RawMessage) (AllowlistRule, error) {
	obj, err := decodePayloadObject(payload)
	if err != nil {
		return AllowlistRule{}, err
	}
	target, err := parseRuleTargetFromMap(obj)
	if err != nil {
		return AllowlistRule{}, err
	}
	sched, err := parseOptionalTimeWindow(obj)
	if err != nil {
		return AllowlistRule{}, err
	}
	dr, err := parseEffectiveDateRange(obj)
	if err != nil {
		return AllowlistRule{}, err
	}
	bypassQuotas := true
	if raw, ok := obj["bypass_quotas"]; ok && !isJSONNull(raw) {
		var b bool
		if err := json.Unmarshal(raw, &b); err != nil {
			return AllowlistRule{}, invalidPolicyErr("bypass_quotas must be a boolean")
		}
		bypassQuotas = b
	}
	label, err := parseOptionalLabelOrReason(obj)
	if err != nil {
		return AllowlistRule{}, err
	}
	return AllowlistRule{
		Target:       target,
		Schedule:     sched,
		DateRange:    dr,
		BypassQuotas: bypassQuotas,
		Label:        label,
	}, nil
}

// ParseBlocklist parses and validates a blocklist rule payload.
func ParseBlocklist(payload json.RawMessage) (BlocklistRule, error) {
	obj, err := decodePayloadObject(payload)
	if err != nil {
		return BlocklistRule{}, err
	}
	target, err := parseRuleTargetFromMap(obj)
	if err != nil {
		return BlocklistRule{}, err
	}
	sched, err := parseOptionalTimeWindow(obj)
	if err != nil {
		return BlocklistRule{}, err
	}
	dr, err := parseEffectiveDateRange(obj)
	if err != nil {
		return BlocklistRule{}, err
	}
	action, err := parseAction(obj["action"], false, ActionHardBlock)
	if err != nil {
		return BlocklistRule{}, err
	}
	label, err := parseOptionalLabelOrReason(obj)
	if err != nil {
		return BlocklistRule{}, err
	}
	return BlocklistRule{
		Target:    target,
		Schedule:  sched,
		DateRange: dr,
		Action:    action,
		Label:     label,
	}, nil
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
	quotaMode, err := parseQuotaMode(obj["quota_mode"])
	if err != nil {
		return DailyQuotaRule{}, err
	}
	days, err := parseOptionalDaysOfWeek(obj)
	if err != nil {
		return DailyQuotaRule{}, err
	}
	dr, err := parseEffectiveDateRange(obj)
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
	label, err := parseOptionalLabelOrReason(obj)
	if err != nil {
		return DailyQuotaRule{}, err
	}

	return DailyQuotaRule{
		Target:            target,
		QuotaMode:         quotaMode,
		DaysOfWeek:        days,
		DateRange:         dr,
		WeekdayLimitSec:   *weekday,
		WeekendLimitSec:   *weekend,
		WarnThresholdsSec: warns,
		Action:            action,
		Label:             label,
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
	days, err := parseOptionalDaysOfWeek(obj)
	if err != nil {
		return SessionLimitRule{}, err
	}
	dr, err := parseEffectiveDateRange(obj)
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
	label, err := parseOptionalLabelOrReason(obj)
	if err != nil {
		return SessionLimitRule{}, err
	}

	return SessionLimitRule{
		Target:            target,
		DaysOfWeek:        days,
		DateRange:         dr,
		MaxContinuousSec:  *maxCont,
		CooldownSec:       cooldown,
		WarnThresholdsSec: warns,
		Action:            action,
		Label:             label,
	}, nil
}

// ValidateRulePayload validates any of the 4 app_usage rule types (schema_version == 1).
func ValidateRulePayload(ruleType string, schemaVersion int, payload json.RawMessage) error {
	if schemaVersion != 1 {
		return invalidPolicyErr("schema_version must be 1")
	}
	switch ruleType {
	case RuleTypeAllowlist:
		_, err := ParseAllowlist(payload)
		return err
	case RuleTypeBlocklist:
		_, err := ParseBlocklist(payload)
		return err
	case RuleTypeDailyQuota:
		_, err := ParseDailyQuota(payload)
		return err
	case RuleTypeSessionLimit:
		_, err := ParseSessionLimit(payload)
		return err
	default:
		return invalidPolicyErr(fmt.Sprintf("unknown app_usage rule_type %q (supported: allowlist, blocklist, daily_quota, session_limit)", ruleType))
	}
}

// CheckRuleConflict performs pure in-memory cross-rule conflict checking.
// Allowlist and blocklist rules intentionally coexist and resolve deterministically by priority.
func CheckRuleConflict(_ protocol.PolicyRule, _ []protocol.PolicyRule) error {
	return nil
}
