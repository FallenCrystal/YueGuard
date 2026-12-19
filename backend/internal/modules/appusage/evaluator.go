package appusage

import (
	"encoding/json"
	"time"

	"github.com/fallencrystal/yueguard/internal/modules/appusage/eval"
	"github.com/fallencrystal/yueguard/internal/protocol"
)

// Module constants re-exported from the pure-Go eval subpackage.
const (
	ModuleID      = eval.ModuleID
	ModuleVersion = eval.ModuleVersion

	RuleTypeAllowlist    = eval.RuleTypeAllowlist
	RuleTypeBlocklist    = eval.RuleTypeBlocklist
	RuleTypeDailyQuota   = eval.RuleTypeDailyQuota
	RuleTypeSessionLimit = eval.RuleTypeSessionLimit

	TargetPackage  = eval.TargetPackage
	TargetPackages = eval.TargetPackages
	TargetAppGroup = eval.TargetAppGroup
	TargetGlobal   = eval.TargetGlobal

	QuotaModeShared = eval.QuotaModeShared
	QuotaModePerApp = eval.QuotaModePerApp

	ActionWarn      = eval.ActionWarn
	ActionSoftBlock = eval.ActionSoftBlock
	ActionHardBlock = eval.ActionHardBlock

	DecisionAllow     = eval.DecisionAllow
	DecisionWarn      = eval.DecisionWarn
	DecisionSoftBlock = eval.DecisionSoftBlock
	DecisionHardBlock = eval.DecisionHardBlock
)

// Pure-Go types re-exported as aliases so both server and agent share a single evaluator implementation
// without linking SQLite into yueguard-agent.
type (
	TargetType         = eval.TargetType
	RuleTarget         = eval.RuleTarget
	RuleAction         = eval.RuleAction
	QuotaMode          = eval.QuotaMode
	EffectiveDateRange = eval.EffectiveDateRange
	TimeWindow         = eval.TimeWindow
	Decision           = eval.Decision
	AllowlistRule      = eval.AllowlistRule
	BlocklistRule      = eval.BlocklistRule
	DailyQuotaRule     = eval.DailyQuotaRule
	SessionLimitRule   = eval.SessionLimitRule
	EvalInput          = eval.EvalInput
	EvalResult         = eval.EvalResult
	DaySlice           = eval.DaySlice
)

var (
	DefaultSystemMandatoryWhitelist = eval.DefaultSystemMandatoryWhitelist
	StandardCategories              = eval.StandardCategories
)

func Evaluate(input EvalInput, bundle protocol.PolicyBundle) EvalResult {
	return eval.Evaluate(input, bundle)
}

func SplitSessionByLocalMidnight(startedAtUTC time.Time, durationMs int64, timezoneOffsetMin int) []DaySlice {
	return eval.SplitSessionByLocalMidnight(startedAtUTC, durationMs, timezoneOffsetMin)
}

func ParseRuleTarget(payload json.RawMessage) (RuleTarget, error) {
	return eval.ParseRuleTarget(payload)
}

func ValidateRulePayload(ruleType string, schemaVersion int, payload json.RawMessage) error {
	return eval.ValidateRulePayload(ruleType, schemaVersion, payload)
}

func CheckRuleConflict(candidate protocol.PolicyRule, existing []protocol.PolicyRule) error {
	return eval.CheckRuleConflict(candidate, existing)
}

func IsValidCategory(cat string) bool {
	return eval.IsValidCategory(cat)
}

func NormalizeCategory(cat string) string {
	return eval.NormalizeCategory(cat)
}

func FormatWarnKey(ruleID string, thresholdSec int64) string {
	return eval.FormatWarnKey(ruleID, thresholdSec)
}
