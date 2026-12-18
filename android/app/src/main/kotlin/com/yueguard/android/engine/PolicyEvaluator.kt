package com.yueguard.android.engine

import com.yueguard.android.net.MODULE_ID_APP_USAGE
import com.yueguard.android.net.PolicyBundle
import com.yueguard.android.net.PolicyRule
import com.yueguard.android.net.TemporaryGrant
import com.yueguard.android.net.parseInstantUtcMs
import java.time.DayOfWeek
import java.time.Instant
import java.time.ZoneOffset
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.contentOrNull

enum class Decision {
    ALLOW,
    WARN,
    SOFT_BLOCK,
    HARD_BLOCK,
}

object RuleTypes {
    const val DAILY_QUOTA = "daily_quota"
    const val SESSION_LIMIT = "session_limit"
    const val SCHEDULE_BLOCK = "schedule_block"
    const val APP_BLOCK = "app_block"
    const val WHITELIST = "whitelist"
}

enum class TargetType(val wireValue: String) {
    PACKAGE("package"),
    APP_GROUP("app_group"),
    CATEGORY("category"),
    GLOBAL("global");

    companion object {
        fun fromWire(value: String): TargetType? = when (value.trim().lowercase()) {
            "package" -> PACKAGE
            "app_group" -> APP_GROUP
            "category" -> CATEGORY
            "global" -> GLOBAL
            else -> null
        }
    }
}

enum class RuleAction(val wireValue: String) {
    WARN("warn"),
    SOFT_BLOCK("soft_block"),
    HARD_BLOCK("hard_block");

    fun toDecision(): Decision = when (this) {
        WARN -> Decision.WARN
        SOFT_BLOCK -> Decision.SOFT_BLOCK
        HARD_BLOCK -> Decision.HARD_BLOCK
    }

    companion object {
        fun fromWire(value: String): RuleAction? = when (value.trim().lowercase()) {
            "warn" -> WARN
            "soft_block" -> SOFT_BLOCK
            "hard_block" -> HARD_BLOCK
            else -> null
        }
    }
}

data class RuleTarget(
    val type: TargetType,
    val value: String,
    val packages: List<String> = emptyList(),
)

data class DailyQuotaPayload(
    val target: RuleTarget,
    val weekdayLimitSec: Long,
    val weekendLimitSec: Long,
    val warnThresholdsSec: List<Long>,
    val action: RuleAction,
)

data class SessionLimitPayload(
    val target: RuleTarget,
    val maxContinuousSec: Long,
    val cooldownSec: Long,
    val warnThresholdsSec: List<Long>,
    val action: RuleAction,
)

data class ScheduleBlockPayload(
    val target: RuleTarget,
    val daysOfWeek: List<Int>,
    val startLocalTime: String,
    val endLocalTime: String,
    val startMin: Int,
    val endMin: Int,
    val action: RuleAction,
    val label: String,
)

data class AppBlockPayload(
    val target: RuleTarget,
    val action: RuleAction,
    val reason: String,
)

data class WhitelistPayload(
    val target: RuleTarget,
    val alwaysAllowed: Boolean,
    val reason: String,
)

class RuleValidationException(message: String) : IllegalArgumentException(message)
class RuleConflictException(message: String) : IllegalStateException(message)

val DEFAULT_SYSTEM_MANDATORY_WHITELIST: Set<String> = setOf(
    "com.yueguard.android",
    "com.android.systemui",
    "com.android.emergency",
    "com.android.dialer",
    "com.google.android.dialer",
    "com.android.phone",
    "com.android.launcher",
    "com.android.launcher3",
    "com.google.android.apps.nexuslauncher",
)

val STANDARD_CATEGORIES: List<String> = listOf(
    "games",
    "social",
    "video",
    "education",
    "productivity",
    "communication",
    "browser",
    "system",
    "other",
)

private val CATEGORY_REGEX = Regex("^[a-z][a-z0-9_-]{0,31}$")

fun normalizeCategory(raw: String?): String = raw?.trim()?.lowercase() ?: ""

fun isValidCategory(raw: String?): Boolean {
    val norm = normalizeCategory(raw)
    return norm.isNotEmpty() && CATEGORY_REGEX.matches(norm)
}

data class EvalInput(
    val packageId: String,
    val category: String = "other",
    val nowUtcMs: Long,
    val serverSkewMs: Long = 0L,
    val timezoneOffsetMin: Int = 0,
    val packageUsedTodaySec: Long = 0L,
    val categoryUsedTodaySec: Map<String, Long> = emptyMap(),
    val groupUsedTodaySec: Map<String, Long> = emptyMap(),
    val globalUsedTodaySec: Long = 0L,
    val continuousSessionSec: Long = 0L,
    val cooldownUntilByRuleMs: Map<String, Long> = emptyMap(),
    val appGroups: Map<String, List<String>> = emptyMap(),
    val firedWarnings: Set<String> = emptySet(),
    val extraSystemWhitelist: Set<String> = emptySet(),
)

data class EvalResult(
    val decision: Decision,
    val tier: Int,
    val ruleId: String = "",
    val ruleType: String = "",
    val grantId: String = "",
    val reason: String,
    val remainingSec: Long = -1L,
    val warnThresholdSec: Long = 0L,
    val warnKey: String = "",
    val nextDeadlineSec: Long = 0L,
    val cooldownSec: Long = 0L,
)

/**
 * Pure-Kotlin 9-tier deterministic policy evaluator & rule validator matching
 * `backend/internal/modules/appusage/eval/{rules,evaluator}.go` line-for-line.
 */
object PolicyEvaluator {

    private const val MAX_DAY_SEC = 86_400L
    private const val MAX_WARN_THRESHOLDS = 10

    // --- Strict JSON Parsing Helpers ---

    private fun JsonObject.stringOrNullStrict(key: String): String? {
        val el = this[key] ?: return null
        if (el is JsonNull) return null
        val prim = el as? JsonPrimitive ?: throw RuleValidationException("field '$key' must be a string")
        if (!prim.isString) throw RuleValidationException("field '$key' must be a string")
        return prim.content
    }

    private fun JsonObject.longOrNullStrict(key: String): Long? {
        val el = this[key] ?: return null
        if (el is JsonNull) return null
        val prim = el as? JsonPrimitive ?: throw RuleValidationException("field '$key' must be an integer")
        if (prim.isString) throw RuleValidationException("field '$key' must be an integer")
        val content = prim.content
        if (content == "true" || content == "false" || content.contains('.') || content.contains('e', true)) {
            throw RuleValidationException("field '$key' must be an integer")
        }
        return content.toLongOrNull() ?: throw RuleValidationException("field '$key' must be an integer")
    }

    private fun JsonObject.boolOrNullStrict(key: String): Boolean? {
        val el = this[key] ?: return null
        if (el is JsonNull) return null
        val prim = el as? JsonPrimitive ?: throw RuleValidationException("field '$key' must be a boolean")
        if (prim.isString) throw RuleValidationException("field '$key' must be a boolean")
        return prim.booleanOrNull ?: throw RuleValidationException("field '$key' must be a boolean")
    }

    private fun parseStringList(el: JsonElement?, fieldName: String): List<String> {
        if (el == null || el is JsonNull) return emptyList()
        val arr = el as? JsonArray ?: throw RuleValidationException("field '$fieldName' must be an array of strings")
        val seen = LinkedHashSet<String>()
        for (item in arr) {
            if (item is JsonNull) continue
            val prim = item as? JsonPrimitive ?: throw RuleValidationException("field '$fieldName' elements must be strings")
            if (!prim.isString) throw RuleValidationException("field '$fieldName' elements must be strings")
            val trimmed = prim.content.trim()
            if (trimmed.isNotEmpty()) {
                seen.add(trimmed)
            }
        }
        return seen.toList()
    }

    private fun parseWarnThresholds(obj: JsonObject): List<Long> {
        val el = obj["warn_thresholds_sec"] ?: return emptyList()
        if (el is JsonNull) return emptyList()
        val arr = el as? JsonArray ?: throw RuleValidationException("warn_thresholds_sec must be an array")
        if (arr.size > MAX_WARN_THRESHOLDS) {
            throw RuleValidationException("warn_thresholds_sec exceeds max $MAX_WARN_THRESHOLDS items")
        }
        val set = LinkedHashSet<Long>()
        for (item in arr) {
            val prim = item as? JsonPrimitive ?: throw RuleValidationException("warn_thresholds_sec elements must be integers")
            if (prim.isString || prim.content == "true" || prim.content == "false" ||
                prim.content.contains('.') || prim.content.contains('e', true)
            ) {
                throw RuleValidationException("warn_thresholds_sec elements must be integers")
            }
            val v = prim.content.toLongOrNull()
                ?: throw RuleValidationException("warn_thresholds_sec elements must be integers")
            if (v !in 1L..MAX_DAY_SEC) {
                throw RuleValidationException("warn_thresholds_sec value $v out of range 1..$MAX_DAY_SEC")
            }
            set.add(v)
        }
        return set.sorted()
    }

    fun parseHHMM(raw: String, allow24: Boolean): Int {
        val s = raw.trim()
        if (s.length != 5 || s[2] != ':') {
            throw RuleValidationException("invalid HH:MM time '$raw'")
        }
        if (s[0] !in '0'..'9' || s[1] !in '0'..'9' || s[3] !in '0'..'9' || s[4] !in '0'..'9') {
            throw RuleValidationException("invalid HH:MM digits '$raw'")
        }
        val hh = (s[0] - '0') * 10 + (s[1] - '0')
        val mm = (s[3] - '0') * 10 + (s[4] - '0')
        if (allow24 && hh == 24 && mm == 0) {
            return 1440
        }
        if (hh !in 0..23 || mm !in 0..59) {
            throw RuleValidationException("HH:MM time '$raw' out of range")
        }
        return hh * 60 + mm
    }

    private fun validateAndNormalizeTarget(
        type: TargetType,
        rawValue: String,
        packages: List<String>,
    ): RuleTarget {
        val v = rawValue.trim()
        return when (type) {
            TargetType.GLOBAL -> {
                if (v.isNotEmpty() && v != "*" && !v.equals("global", ignoreCase = true)) {
                    throw RuleValidationException("global target value must be empty, '*', or 'global'")
                }
                RuleTarget(TargetType.GLOBAL, "*", emptyList())
            }
            TargetType.PACKAGE -> {
                val cp = v.codePointCount(0, v.length)
                if (cp !in 1..255) {
                    throw RuleValidationException("package target value must be 1..255 characters")
                }
                if (v.any { it == ' ' || it == '\t' || it == '\r' || it == '\n' }) {
                    throw RuleValidationException("package target must not contain whitespace")
                }
                RuleTarget(TargetType.PACKAGE, v, emptyList())
            }
            TargetType.APP_GROUP -> {
                val cp = v.codePointCount(0, v.length)
                if (cp !in 1..255) {
                    throw RuleValidationException("app_group target value must be 1..255 characters")
                }
                RuleTarget(TargetType.APP_GROUP, v, packages)
            }
            TargetType.CATEGORY -> {
                val norm = normalizeCategory(v)
                if (!isValidCategory(norm)) {
                    throw RuleValidationException("invalid category '$rawValue'")
                }
                RuleTarget(TargetType.CATEGORY, norm, emptyList())
            }
        }
    }

    fun parseRuleTarget(payload: JsonObject): RuleTarget {
        val parsed = mutableListOf<RuleTarget>()

        // Form 1: Canonical `target` (string "*"/"global" or object)
        val targetEl = payload["target"]
        if (targetEl != null && targetEl !is JsonNull) {
            when (targetEl) {
                is JsonPrimitive -> {
                    if (!targetEl.isString) {
                        throw RuleValidationException("target must be object or '*'/'global'")
                    }
                    val str = targetEl.content.trim()
                    if (str == "*" || str.equals("global", ignoreCase = true)) {
                        parsed.add(RuleTarget(TargetType.GLOBAL, "*"))
                    } else {
                        throw RuleValidationException("string target must be '*' or 'global'")
                    }
                }
                is JsonObject -> {
                    val rawType = targetEl.stringOrNullStrict("type")?.trim()
                        ?: throw RuleValidationException("target.type is required")
                    val tType = TargetType.fromWire(rawType)
                        ?: throw RuleValidationException("unsupported target.type '$rawType'")
                    val rawVal = targetEl.stringOrNullStrict("value") ?: ""
                    val pkgs = parseStringList(targetEl["packages"], "target.packages")
                    parsed.add(validateAndNormalizeTarget(tType, rawVal, pkgs))
                }
                else -> throw RuleValidationException("target must be object or string")
            }
        }

        // Form 2: Flat fields (`target_type` + `target_value` / `target_id`)
        // Matches Go rules.go:181-203: when target_value is present & non-null, use it directly
        // without inspecting target_id; only read target_id if target_value is absent/null.
        val rawTT = payload["target_type"]
        val rawTV = payload["target_value"]
        val rawTID = payload["target_id"]
        val hasTT = rawTT != null && rawTT !is JsonNull
        val hasTV = rawTV != null && rawTV !is JsonNull
        val hasTID = rawTID != null && rawTID !is JsonNull
        if (hasTT || hasTV || hasTID) {
            if (!hasTT) {
                throw RuleValidationException("target_type is required when target_value/target_id is provided")
            }
            val flatTypeRaw = payload.stringOrNullStrict("target_type")!!
            val tType = TargetType.fromWire(flatTypeRaw)
                ?: throw RuleValidationException("unsupported target_type '$flatTypeRaw'")
            val rawVal = when {
                hasTV -> payload.stringOrNullStrict("target_value")!!
                hasTID -> payload.stringOrNullStrict("target_id")!!
                else -> ""
            }
            parsed.add(validateAndNormalizeTarget(tType, rawVal, emptyList()))
        }

        // Form 3: Shorthand fields (at most one of package_id / app_group_id / category)
        // Matches Go rules.go:206-234: present non-null empty shorthand strings MUST be rejected.
        val shorthandDefs = listOf(
            "package_id" to TargetType.PACKAGE,
            "app_group_id" to TargetType.APP_GROUP,
            "category" to TargetType.CATEGORY,
        )
        var shorthandCount = 0
        for ((key, tType) in shorthandDefs) {
            val raw = payload[key]
            if (raw == null || raw is JsonNull) continue
            val v = payload.stringOrNullStrict(key)!!.trim()
            if (v.isEmpty()) {
                throw RuleValidationException("$key must not be empty")
            }
            shorthandCount++
            parsed.add(validateAndNormalizeTarget(tType, v, emptyList()))
        }
        if (shorthandCount > 1) {
            throw RuleValidationException("at most one shorthand target (package_id, app_group_id, category) is allowed")
        }

        if (parsed.isEmpty()) {
            throw RuleValidationException("rule target is required")
        }

        val canonical = parsed.first()
        for (i in 1 until parsed.size) {
            if (parsed[i].type != canonical.type || parsed[i].value != canonical.value) {
                throw RuleValidationException("conflicting rule target representations")
            }
        }

        if (canonical.type == TargetType.APP_GROUP && canonical.packages.isEmpty()) {
            val topPackages = parseStringList(payload["packages"], "packages")
            if (topPackages.isNotEmpty()) {
                return canonical.copy(packages = topPackages)
            }
        }
        return canonical
    }

    fun parseDailyQuota(payload: JsonObject): DailyQuotaPayload {
        val target = parseRuleTarget(payload)
        val wd = payload.longOrNullStrict("weekday_limit_sec")
        val we = payload.longOrNullStrict("weekend_limit_sec")

        val weekdayLimit: Long
        val weekendLimit: Long
        if (wd == null && we == null) {
            // Matches Go rules.go:414-435: only inspect daily_limit_sec/limit_sec when both weekday & weekend are absent/null.
            val fallback = payload.longOrNullStrict("daily_limit_sec")
                ?: payload.longOrNullStrict("limit_sec")
                ?: throw RuleValidationException("daily_quota requires weekday_limit_sec/weekend_limit_sec or daily_limit_sec/limit_sec")
            weekdayLimit = fallback
            weekendLimit = fallback
        } else if (wd == null) {
            weekdayLimit = we!!
            weekendLimit = we
        } else if (we == null) {
            weekdayLimit = wd
            weekendLimit = wd
        } else {
            weekdayLimit = wd
            weekendLimit = we
        }

        if (weekdayLimit !in 0L..MAX_DAY_SEC) {
            throw RuleValidationException("weekday_limit_sec must be in 0..$MAX_DAY_SEC")
        }
        if (weekendLimit !in 0L..MAX_DAY_SEC) {
            throw RuleValidationException("weekend_limit_sec must be in 0..$MAX_DAY_SEC")
        }
        if (weekdayLimit == 0L && weekendLimit == 0L) {
            throw RuleValidationException("at least one of weekday_limit_sec or weekend_limit_sec must be > 0")
        }
        val warns = parseWarnThresholds(payload)
        val rawAction = payload.stringOrNullStrict("action")?.trim().orEmpty()
        val action = if (rawAction.isEmpty()) {
            RuleAction.HARD_BLOCK
        } else {
            RuleAction.fromWire(rawAction) ?: throw RuleValidationException("invalid action '$rawAction'")
        }
        return DailyQuotaPayload(target, weekdayLimit, weekendLimit, warns, action)
    }

    fun parseSessionLimit(payload: JsonObject): SessionLimitPayload {
        val target = parseRuleTarget(payload)
        val maxContinuous = payload.longOrNullStrict("max_continuous_sec")
            ?: throw RuleValidationException("session_limit requires max_continuous_sec")
        if (maxContinuous !in 1L..MAX_DAY_SEC) {
            throw RuleValidationException("max_continuous_sec must be in 1..$MAX_DAY_SEC")
        }
        val cooldown = payload.longOrNullStrict("cooldown_sec") ?: 0L
        if (cooldown !in 0L..MAX_DAY_SEC) {
            throw RuleValidationException("cooldown_sec must be in 0..$MAX_DAY_SEC")
        }
        val warns = parseWarnThresholds(payload)
        val rawAction = payload.stringOrNullStrict("action")?.trim().orEmpty()
        val action = if (rawAction.isEmpty()) {
            RuleAction.HARD_BLOCK
        } else {
            RuleAction.fromWire(rawAction) ?: throw RuleValidationException("invalid action '$rawAction'")
        }
        return SessionLimitPayload(target, maxContinuous, cooldown, warns, action)
    }

    fun parseScheduleBlock(payload: JsonObject): ScheduleBlockPayload {
        val target = parseRuleTarget(payload)
        val daysEl = payload["days_of_week"]
            ?: throw RuleValidationException("schedule_block requires days_of_week")
        val daysArr = daysEl as? JsonArray
            ?: throw RuleValidationException("days_of_week must be an array")
        if (daysArr.isEmpty()) {
            throw RuleValidationException("days_of_week must not be empty")
        }
        val daysSet = LinkedHashSet<Int>()
        for (item in daysArr) {
            val prim = item as? JsonPrimitive
                ?: throw RuleValidationException("days_of_week elements must be integers")
            if (prim.isString || prim.content == "true" || prim.content == "false" ||
                prim.content.contains('.') || prim.content.contains('e', true)
            ) {
                throw RuleValidationException("days_of_week elements must be integers")
            }
            val d = prim.content.toIntOrNull()
                ?: throw RuleValidationException("days_of_week elements must be integers")
            if (d !in 1..7) {
                throw RuleValidationException("days_of_week value $d out of range 1..7")
            }
            daysSet.add(d)
        }
        val startStr = payload.stringOrNullStrict("start_local_time")?.trim()
            ?: throw RuleValidationException("schedule_block requires start_local_time")
        val endStr = payload.stringOrNullStrict("end_local_time")?.trim()
            ?: throw RuleValidationException("schedule_block requires end_local_time")
        val startMin = parseHHMM(startStr, allow24 = false)
        val endMin = parseHHMM(endStr, allow24 = true)
        if (startMin == endMin) {
            throw RuleValidationException("start_local_time and end_local_time must differ")
        }
        val rawAction = payload.stringOrNullStrict("action")?.trim().orEmpty()
        val action = if (rawAction.isEmpty()) {
            RuleAction.HARD_BLOCK
        } else {
            RuleAction.fromWire(rawAction) ?: throw RuleValidationException("invalid action '$rawAction'")
        }
        if (action == RuleAction.WARN) {
            throw RuleValidationException("schedule_block does not allow 'warn' action")
        }
        val label = payload.stringOrNullStrict("label")?.trim().orEmpty()
        if (label.codePointCount(0, label.length) > 120) {
            throw RuleValidationException("schedule_block label exceeds 120 characters")
        }
        return ScheduleBlockPayload(
            target = target,
            daysOfWeek = daysSet.sorted(),
            startLocalTime = startStr,
            endLocalTime = endStr,
            startMin = startMin,
            endMin = endMin,
            action = action,
            label = label,
        )
    }

    fun parseAppBlock(payload: JsonObject): AppBlockPayload {
        val target = parseRuleTarget(payload)
        if (target.type == TargetType.GLOBAL) {
            throw RuleValidationException("app_block does not allow global target")
        }
        val rawAction = payload.stringOrNullStrict("action")?.trim().orEmpty()
        val action = if (rawAction.isEmpty()) {
            RuleAction.HARD_BLOCK
        } else {
            RuleAction.fromWire(rawAction) ?: throw RuleValidationException("invalid action '$rawAction'")
        }
        if (action == RuleAction.WARN) {
            throw RuleValidationException("app_block does not allow 'warn' action")
        }
        val reason = payload.stringOrNullStrict("reason")?.trim().orEmpty()
        if (reason.codePointCount(0, reason.length) > 256) {
            throw RuleValidationException("app_block reason exceeds 256 characters")
        }
        return AppBlockPayload(target, action, reason)
    }

    fun parseWhitelist(payload: JsonObject): WhitelistPayload {
        val target = parseRuleTarget(payload)
        if (target.type != TargetType.PACKAGE) {
            throw RuleValidationException("whitelist only supports package target")
        }
        val alwaysAllowed = payload.boolOrNullStrict("always_allowed") ?: true
        if (!alwaysAllowed) {
            throw RuleValidationException("whitelist always_allowed cannot be false")
        }
        val reason = payload.stringOrNullStrict("reason")?.trim().orEmpty()
        if (reason.codePointCount(0, reason.length) > 256) {
            throw RuleValidationException("whitelist reason exceeds 256 characters")
        }
        return WhitelistPayload(target, true, reason)
    }

    fun validateRule(rule: PolicyRule) {
        if (rule.moduleId != MODULE_ID_APP_USAGE) return
        if (rule.schemaVersion != 1) {
            throw RuleValidationException("unsupported schema_version ${rule.schemaVersion}")
        }
        when (rule.ruleType) {
            RuleTypes.DAILY_QUOTA -> parseDailyQuota(rule.payload)
            RuleTypes.SESSION_LIMIT -> parseSessionLimit(rule.payload)
            RuleTypes.SCHEDULE_BLOCK -> parseScheduleBlock(rule.payload)
            RuleTypes.APP_BLOCK -> parseAppBlock(rule.payload)
            RuleTypes.WHITELIST -> parseWhitelist(rule.payload)
            else -> throw RuleValidationException("unsupported app_usage rule_type '${rule.ruleType}'")
        }
    }

    /**
     * Pure in-memory conflict check mirroring server 409 CONFLICT on same-package
     * enabled `app_block` + `whitelist`.
     */
    fun checkRuleConflict(candidate: PolicyRule, existingRules: List<PolicyRule>) {
        if (!candidate.enabled || candidate.moduleId != MODULE_ID_APP_USAGE) return
        val oppositeType = when (candidate.ruleType) {
            RuleTypes.APP_BLOCK -> RuleTypes.WHITELIST
            RuleTypes.WHITELIST -> RuleTypes.APP_BLOCK
            else -> return
        }
        val candidateTarget = try {
            parseRuleTarget(candidate.payload)
        } catch (_: Exception) {
            return
        }
        if (candidateTarget.type != TargetType.PACKAGE) return

        val candidateId = candidate.canonicalId
        for (existing in existingRules) {
            if (!existing.enabled || existing.moduleId != MODULE_ID_APP_USAGE) continue
            if (existing.ruleType != oppositeType) continue
            if (candidateId.isNotEmpty() && existing.canonicalId == candidateId) continue
            val existingTarget = try {
                parseRuleTarget(existing.payload)
            } catch (_: Exception) {
                continue
            }
            if (existingTarget.type == TargetType.PACKAGE && existingTarget.value == candidateTarget.value) {
                throw RuleConflictException(
                    "conflicting enabled ${candidate.ruleType} and $oppositeType rules for package '${candidateTarget.value}'"
                )
            }
        }
    }

    // --- 9-Tier Precedence Evaluation ---

    private data class Candidate(
        val result: EvalResult,
        val targetType: TargetType,
        val priority: Int,
        val ruleId: String,
    )

    private data class WarningSource(
        val ruleId: String,
        val ruleType: String,
        val remSec: Long,
        val thresholds: List<Long>,
    )

    private fun decisionRank(d: Decision): Int = when (d) {
        Decision.HARD_BLOCK -> 3
        Decision.SOFT_BLOCK -> 2
        Decision.WARN -> 1
        Decision.ALLOW -> 0
    }

    private fun targetScopeRank(t: TargetType): Int = when (t) {
        TargetType.PACKAGE -> 4
        TargetType.APP_GROUP -> 3
        TargetType.CATEGORY -> 2
        TargetType.GLOBAL -> 1
    }

    private fun isBetterCandidate(a: Candidate, b: Candidate): Boolean {
        val drA = decisionRank(a.result.decision)
        val drB = decisionRank(b.result.decision)
        if (drA != drB) return drA > drB

        val srA = targetScopeRank(a.targetType)
        val srB = targetScopeRank(b.targetType)
        if (srA != srB) return srA > srB

        if (a.priority != b.priority) return a.priority < b.priority
        return a.ruleId < b.ruleId
    }

    private fun pickBestCandidate(candidates: List<Candidate>): Candidate {
        var best = candidates.first()
        for (i in 1 until candidates.size) {
            if (isBetterCandidate(candidates[i], best)) {
                best = candidates[i]
            }
        }
        return best
    }

    private fun ceilSeconds(diffMs: Long): Long =
        if (diffMs <= 0L) 0L else (diffMs + 999L) / 1000L

    private fun extractExtensionAppGroups(bundle: PolicyBundle): Map<String, List<String>> {
        val modCfg = bundle.extensionConfigs[MODULE_ID_APP_USAGE] as? JsonObject ?: return emptyMap()
        val rawGroupsEl = modCfg["app_groups"] ?: return emptyMap()
        if (rawGroupsEl is JsonNull) return emptyMap()
        val rawGroups = rawGroupsEl as? JsonObject ?: return emptyMap()
        // Matches Go evaluator.go:677-689 strict all-or-nothing unmarshaling:
        // if ANY entry in app_groups is not a JSON array of strings (or null), fail closed to emptyMap().
        val out = mutableMapOf<String, List<String>>()
        for ((k, v) in rawGroups) {
            if (v is JsonNull) {
                out[k] = emptyList()
                continue
            }
            val arr = v as? JsonArray ?: return emptyMap()
            val pkgs = mutableListOf<String>()
            for (item in arr) {
                if (item is JsonNull) continue
                val prim = item as? JsonPrimitive ?: return emptyMap()
                if (!prim.isString) return emptyMap()
                pkgs.add(prim.content)
            }
            out[k] = pkgs
        }
        return out
    }

    private fun matchesTarget(
        target: RuleTarget,
        pkg: String,
        cat: String,
        inputGroups: Map<String, List<String>>,
        extGroups: Map<String, List<String>>,
    ): Boolean = when (target.type) {
        TargetType.GLOBAL -> true
        TargetType.PACKAGE -> pkg.isNotEmpty() && target.value == pkg
        TargetType.CATEGORY -> cat.isNotEmpty() && target.value == cat
        TargetType.APP_GROUP -> {
            if (pkg.isEmpty()) {
                false
            } else {
                (inputGroups[target.value]?.contains(pkg) == true) ||
                    target.packages.contains(pkg) ||
                    (extGroups[target.value]?.contains(pkg) == true)
            }
        }
    }

    private fun JsonObject.optionalStringStrictOrFail(key: String): Pair<Boolean, String> {
        val el = this[key] ?: return true to ""
        if (el is JsonNull) return true to ""
        val prim = el as? JsonPrimitive ?: return false to ""
        if (!prim.isString) return false to ""
        return true to prim.content
    }

    private fun grantMatches(
        grant: TemporaryGrant,
        pkg: String,
        cat: String,
        inputGroups: Map<String, List<String>>,
        extGroups: Map<String, List<String>>,
    ): Boolean {
        val payload = grant.payload
        if (payload == null || payload is JsonNull) return true
        val obj = payload as? JsonObject ?: return false
        if (obj.isEmpty()) return true

        val hasTarget = obj["target"].let { it != null && it !is JsonNull }
        val hasTargetType = obj["target_type"].let { it != null && it !is JsonNull }
        if (hasTarget || hasTargetType) {
            val target = try {
                parseRuleTarget(obj)
            } catch (_: Exception) {
                return false // Strict fail-closed: malformed target NEVER acts as wildcard!
            }
            return matchesTarget(target, pkg, cat, inputGroups, extGroups)
        }

        // Strict fail-closed parity with Go evaluator.go:757-764:
        // Any present non-null non-string shorthand target field MUST fail closed (never wildcard ALLOW).
        val (pkgOk, rawPkg) = obj.optionalStringStrictOrFail("package_id")
        if (!pkgOk) return false
        val (grpOk, rawGroup) = obj.optionalStringStrictOrFail("app_group_id")
        if (!grpOk) return false
        val (catOk, rawCat) = obj.optionalStringStrictOrFail("category")
        if (!catOk) return false

        val shPkg = rawPkg.trim()
        val shGroup = rawGroup.trim()
        val shCat = normalizeCategory(rawCat)

        if (shPkg.isEmpty() && shGroup.isEmpty() && shCat.isEmpty()) return true
        if (shPkg == "*") return true
        if (shPkg.isNotEmpty()) return shPkg == pkg
        if (shGroup.isNotEmpty()) {
            return matchesTarget(RuleTarget(TargetType.APP_GROUP, shGroup), pkg, cat, inputGroups, extGroups)
        }
        if (shCat.isNotEmpty()) {
            return cat.isNotEmpty() && shCat == cat
        }
        return false
    }

    private fun resolveUsedTodaySec(target: RuleTarget, cat: String, input: EvalInput): Long = when (target.type) {
        TargetType.PACKAGE -> input.packageUsedTodaySec
        TargetType.CATEGORY -> maxOf(
            input.categoryUsedTodaySec[target.value] ?: 0L,
            if (cat == target.value) input.packageUsedTodaySec else 0L,
        )
        TargetType.APP_GROUP -> maxOf(
            input.groupUsedTodaySec[target.value] ?: 0L,
            input.packageUsedTodaySec,
        )
        TargetType.GLOBAL -> maxOf(input.globalUsedTodaySec, input.packageUsedTodaySec)
    }

    private fun secondsUntilNextScheduleStart(
        todayISO: Int,
        secOfDay: Long,
        daysOfWeek: List<Int>,
        startMin: Int,
    ): Long {
        val daySet = daysOfWeek.toSet()
        for (offset in 0..7) {
            val dayISO = ((todayISO - 1 + offset) % 7) + 1
            if (dayISO !in daySet) continue
            val delta = offset * 86_400L + startMin * 60L - secOfDay
            if (delta > 0L) return delta
        }
        return 0L
    }

    fun evaluate(bundle: PolicyBundle, input: EvalInput): EvalResult {
        val adjustedUtcMs = input.nowUtcMs - input.serverSkewMs
        val zone = ZoneOffset.ofTotalSeconds(input.timezoneOffsetMin * 60)
        val localNow = Instant.ofEpochMilli(adjustedUtcMs).atOffset(zone)
        val pkg = input.packageId.trim()
        val cat = normalizeCategory(input.category)

        // Tier 1: System Mandatory Whitelist
        if (pkg.isNotEmpty() && (pkg in DEFAULT_SYSTEM_MANDATORY_WHITELIST || pkg in input.extraSystemWhitelist)) {
            return EvalResult(
                decision = Decision.ALLOW,
                tier = 1,
                reason = "system_mandatory_whitelist",
                remainingSec = -1L,
                nextDeadlineSec = 0L,
            )
        }

        val extGroups = extractExtensionAppGroups(bundle)

        // Pre-parse enabled app_usage rules
        var whitelistWinner: Pair<PolicyRule, WhitelistPayload>? = null
        val appBlockCandidates = mutableListOf<Candidate>()
        val scheduleRules = mutableListOf<Pair<PolicyRule, ScheduleBlockPayload>>()
        val dailyQuotaRules = mutableListOf<Pair<PolicyRule, DailyQuotaPayload>>()
        val sessionLimitRules = mutableListOf<Pair<PolicyRule, SessionLimitPayload>>()

        for (rule in bundle.rules) {
            if (rule.moduleId != MODULE_ID_APP_USAGE || !rule.enabled) continue
            try {
                when (rule.ruleType) {
                    RuleTypes.WHITELIST -> {
                        val parsed = parseWhitelist(rule.payload)
                        if (matchesTarget(parsed.target, pkg, cat, input.appGroups, extGroups)) {
                            val current = whitelistWinner
                            if (current == null ||
                                rule.priority < current.first.priority ||
                                (rule.priority == current.first.priority && rule.canonicalId < current.first.canonicalId)
                            ) {
                                whitelistWinner = rule to parsed
                            }
                        }
                    }
                    RuleTypes.APP_BLOCK -> {
                        val parsed = parseAppBlock(rule.payload)
                        if (matchesTarget(parsed.target, pkg, cat, input.appGroups, extGroups)) {
                            appBlockCandidates.add(
                                Candidate(
                                    result = EvalResult(
                                        decision = parsed.action.toDecision(),
                                        tier = 4,
                                        ruleId = rule.canonicalId,
                                        ruleType = RuleTypes.APP_BLOCK,
                                        reason = parsed.reason.ifBlank { "app_blocked" },
                                        remainingSec = 0L,
                                        nextDeadlineSec = 0L,
                                    ),
                                    targetType = parsed.target.type,
                                    priority = rule.priority,
                                    ruleId = rule.canonicalId,
                                )
                            )
                        }
                    }
                    RuleTypes.SCHEDULE_BLOCK -> {
                        val parsed = parseScheduleBlock(rule.payload)
                        if (matchesTarget(parsed.target, pkg, cat, input.appGroups, extGroups)) {
                            scheduleRules.add(rule to parsed)
                        }
                    }
                    RuleTypes.DAILY_QUOTA -> {
                        val parsed = parseDailyQuota(rule.payload)
                        if (matchesTarget(parsed.target, pkg, cat, input.appGroups, extGroups)) {
                            dailyQuotaRules.add(rule to parsed)
                        }
                    }
                    RuleTypes.SESSION_LIMIT -> {
                        val parsed = parseSessionLimit(rule.payload)
                        if (matchesTarget(parsed.target, pkg, cat, input.appGroups, extGroups)) {
                            sessionLimitRules.add(rule to parsed)
                        }
                    }
                }
            } catch (_: Exception) {
                // Ignore malformed payloads for forward compatibility
            }
        }

        val hasAppBlock = appBlockCandidates.isNotEmpty()

        // Tier 2: Active TemporaryGrant
        var bestOverrideGrant: Pair<TemporaryGrant, Long>? = null
        var bestAnyGrant: Pair<TemporaryGrant, Long>? = null
        for (grant in bundle.activeGrants) {
            if (grant.moduleId != MODULE_ID_APP_USAGE) continue
            val expMs = parseInstantUtcMs(grant.expiresAt) ?: continue
            if (expMs <= adjustedUtcMs) continue
            if (!grantMatches(grant, pkg, cat, input.appGroups, extGroups)) continue

            if (grant.overrideHardBlock) {
                if (bestOverrideGrant == null || expMs > bestOverrideGrant.second) {
                    bestOverrideGrant = grant to expMs
                }
            }
            if (bestAnyGrant == null || expMs > bestAnyGrant.second) {
                bestAnyGrant = grant to expMs
            }
        }

        if (bestOverrideGrant != null) {
            val rem = ceilSeconds(bestOverrideGrant.second - adjustedUtcMs)
            return EvalResult(
                decision = Decision.ALLOW,
                tier = 2,
                grantId = bestOverrideGrant.first.canonicalId,
                reason = "temporary_grant",
                remainingSec = rem,
                nextDeadlineSec = rem,
            )
        }
        if (bestAnyGrant != null && (!hasAppBlock || whitelistWinner != null)) {
            val rem = ceilSeconds(bestAnyGrant.second - adjustedUtcMs)
            return EvalResult(
                decision = Decision.ALLOW,
                tier = 2,
                grantId = bestAnyGrant.first.canonicalId,
                reason = "temporary_grant",
                remainingSec = rem,
                nextDeadlineSec = rem,
            )
        }

        // Tier 3: Explicit Package Whitelist
        if (whitelistWinner != null) {
            return EvalResult(
                decision = Decision.ALLOW,
                tier = 3,
                ruleId = whitelistWinner.first.canonicalId,
                ruleType = RuleTypes.WHITELIST,
                reason = "package_whitelisted",
                remainingSec = -1L,
                nextDeadlineSec = 0L,
            )
        }

        // Tier 4: app_block
        if (hasAppBlock) {
            return pickBestCandidate(appBlockCandidates).result
        }

        var hasRemaining = false
        var minRemainingSec = Long.MAX_VALUE
        var minNextDeadlineSec = 0L

        fun foldRemaining(rem: Long) {
            if (!hasRemaining || rem < minRemainingSec) {
                hasRemaining = true
                minRemainingSec = rem
            }
        }

        fun foldDeadline(sec: Long) {
            if (sec <= 0L) return
            if (minNextDeadlineSec == 0L || sec < minNextDeadlineSec) {
                minNextDeadlineSec = sec
            }
        }

        // Tier 5: Active schedule_block (incl. overnight wrap)
        val nowMin = localNow.hour * 60 + localNow.minute
        val secOfDay = localNow.hour * 3600L + localNow.minute * 60L + localNow.second
        val todayISO = localNow.dayOfWeek.value // 1=Mon..7=Sun
        val prevISO = ((todayISO + 5) % 7) + 1

        val activeSchedules = mutableListOf<Candidate>()
        for ((rule, sched) in scheduleRules) {
            var active = false
            var endSec = 0L
            if (sched.startMin < sched.endMin) {
                if (todayISO in sched.daysOfWeek && nowMin >= sched.startMin && nowMin < sched.endMin) {
                    active = true
                    endSec = maxOf(1L, sched.endMin * 60L - secOfDay)
                }
            } else {
                // Overnight wrap e.g. 22:00 - 07:00
                if (nowMin >= sched.startMin && todayISO in sched.daysOfWeek) {
                    active = true
                    endSec = maxOf(1L, (86_400L - secOfDay) + sched.endMin * 60L)
                } else if (nowMin < sched.endMin && prevISO in sched.daysOfWeek) {
                    active = true
                    endSec = maxOf(1L, sched.endMin * 60L - secOfDay)
                }
            }

            if (active) {
                activeSchedules.add(
                    Candidate(
                        result = EvalResult(
                            decision = sched.action.toDecision(),
                            tier = 5,
                            ruleId = rule.canonicalId,
                            ruleType = RuleTypes.SCHEDULE_BLOCK,
                            reason = sched.label.ifBlank { "schedule_blocked" },
                            remainingSec = 0L,
                            nextDeadlineSec = endSec,
                        ),
                        targetType = sched.target.type,
                        priority = rule.priority,
                        ruleId = rule.canonicalId,
                    )
                )
            } else {
                foldDeadline(secondsUntilNextScheduleStart(todayISO, secOfDay, sched.daysOfWeek, sched.startMin))
            }
        }

        if (activeSchedules.isNotEmpty()) {
            return pickBestCandidate(activeSchedules).result
        }

        // Tier 6: daily_quota
        val isWeekend = localNow.dayOfWeek == DayOfWeek.SATURDAY || localNow.dayOfWeek == DayOfWeek.SUNDAY
        val secUntilMidnight = maxOf(1L, 86_400L - secOfDay)

        val tier6Blocks = mutableListOf<Candidate>()
        val tier6Warns = mutableListOf<Candidate>()
        val warningSources = mutableListOf<WarningSource>()

        for ((rule, quota) in dailyQuotaRules) {
            val limitSec = if (isWeekend) quota.weekendLimitSec else quota.weekdayLimitSec
            val usedSec = resolveUsedTodaySec(quota.target, cat, input)
            val remSec = limitSec - usedSec
            if (remSec <= 0L) {
                val cand = Candidate(
                    result = EvalResult(
                        decision = quota.action.toDecision(),
                        tier = 6,
                        ruleId = rule.canonicalId,
                        ruleType = RuleTypes.DAILY_QUOTA,
                        reason = "daily_quota_exhausted",
                        remainingSec = 0L,
                        nextDeadlineSec = secUntilMidnight,
                    ),
                    targetType = quota.target.type,
                    priority = rule.priority,
                    ruleId = rule.canonicalId,
                )
                if (cand.result.decision == Decision.WARN) {
                    tier6Warns.add(cand)
                } else {
                    tier6Blocks.add(cand)
                }
            } else {
                foldRemaining(remSec)
                foldDeadline(remSec)
                for (w in quota.warnThresholdsSec) {
                    if (w < remSec && "${rule.canonicalId}:$w" !in input.firedWarnings) {
                        foldDeadline(remSec - w)
                    }
                }
                if (quota.warnThresholdsSec.isNotEmpty()) {
                    warningSources.add(
                        WarningSource(rule.canonicalId, RuleTypes.DAILY_QUOTA, remSec, quota.warnThresholdsSec)
                    )
                }
            }
        }

        if (tier6Blocks.isNotEmpty()) {
            return pickBestCandidate(tier6Blocks).result
        }

        // Tier 7: session_limit (+ cooldown)
        val tier7Blocks = mutableListOf<Candidate>()
        val tier7Warns = mutableListOf<Candidate>()

        for ((rule, sess) in sessionLimitRules) {
            val rId = rule.canonicalId
            val cooldownUntil = input.cooldownUntilByRuleMs[rId]
            if (cooldownUntil != null && cooldownUntil > adjustedUtcMs) {
                val cd = ceilSeconds(cooldownUntil - adjustedUtcMs)
                val cand = Candidate(
                    result = EvalResult(
                        decision = sess.action.toDecision(),
                        tier = 7,
                        ruleId = rId,
                        ruleType = RuleTypes.SESSION_LIMIT,
                        reason = "session_cooldown",
                        remainingSec = 0L,
                        nextDeadlineSec = cd,
                        cooldownSec = cd,
                    ),
                    targetType = sess.target.type,
                    priority = rule.priority,
                    ruleId = rId,
                )
                if (cand.result.decision == Decision.WARN) {
                    tier7Warns.add(cand)
                } else {
                    tier7Blocks.add(cand)
                }
                continue
            }

            val remSec = sess.maxContinuousSec - input.continuousSessionSec
            if (remSec <= 0L) {
                val cand = Candidate(
                    result = EvalResult(
                        decision = sess.action.toDecision(),
                        tier = 7,
                        ruleId = rId,
                        ruleType = RuleTypes.SESSION_LIMIT,
                        reason = "session_limit_exhausted",
                        remainingSec = 0L,
                        nextDeadlineSec = sess.cooldownSec,
                        cooldownSec = sess.cooldownSec,
                    ),
                    targetType = sess.target.type,
                    priority = rule.priority,
                    ruleId = rId,
                )
                if (cand.result.decision == Decision.WARN) {
                    tier7Warns.add(cand)
                } else {
                    tier7Blocks.add(cand)
                }
            } else {
                foldRemaining(remSec)
                foldDeadline(remSec)
                for (w in sess.warnThresholdsSec) {
                    if (w < remSec && "$rId:$w" !in input.firedWarnings) {
                        foldDeadline(remSec - w)
                    }
                }
                if (sess.warnThresholdsSec.isNotEmpty()) {
                    warningSources.add(
                        WarningSource(rId, RuleTypes.SESSION_LIMIT, remSec, sess.warnThresholdsSec)
                    )
                }
            }
        }

        if (tier7Blocks.isNotEmpty()) {
            return pickBestCandidate(tier7Blocks).result
        }
        if (tier6Warns.isNotEmpty()) {
            val res = pickBestCandidate(tier6Warns).result
            val dl = if (minNextDeadlineSec > 0L && (res.nextDeadlineSec == 0L || minNextDeadlineSec < res.nextDeadlineSec)) {
                minNextDeadlineSec
            } else {
                res.nextDeadlineSec
            }
            return res.copy(nextDeadlineSec = dl)
        }
        if (tier7Warns.isNotEmpty()) {
            val res = pickBestCandidate(tier7Warns).result
            val dl = if (minNextDeadlineSec > 0L && (res.nextDeadlineSec == 0L || minNextDeadlineSec < res.nextDeadlineSec)) {
                minNextDeadlineSec
            } else {
                res.nextDeadlineSec
            }
            return res.copy(nextDeadlineSec = dl)
        }

        // Tier 8: Warning threshold crossed (once per threshold, ZERO backward firing)
        var bestWarnFound = false
        var bestWarnThreshold = Long.MAX_VALUE
        var bestWarnRem = Long.MAX_VALUE
        var bestWarnRuleId = ""
        var bestWarnRuleType = ""
        var bestWarnKey = ""

        for (ws in warningSources) {
            val sortedThresholds = ws.thresholds.sorted()
            for (w in sortedThresholds) {
                if (w < ws.remSec) continue // not crossed yet
                val key = "${ws.ruleId}:$w"
                if (key in input.firedWarnings) {
                    // Tightest crossed threshold already fired; any larger threshold is looser and superseded!
                    break
                }
                val isBetter = !bestWarnFound ||
                    w < bestWarnThreshold ||
                    (w == bestWarnThreshold && ws.remSec < bestWarnRem) ||
                    (w == bestWarnThreshold && ws.remSec == bestWarnRem && ws.ruleId < bestWarnRuleId)
                if (isBetter) {
                    bestWarnFound = true
                    bestWarnThreshold = w
                    bestWarnRem = ws.remSec
                    bestWarnRuleId = ws.ruleId
                    bestWarnRuleType = ws.ruleType
                    bestWarnKey = key
                }
                break
            }
        }

        val outRem = if (hasRemaining) minRemainingSec else -1L
        if (bestWarnFound) {
            return EvalResult(
                decision = Decision.WARN,
                tier = 8,
                ruleId = bestWarnRuleId,
                ruleType = bestWarnRuleType,
                reason = "quota_warning",
                remainingSec = outRem,
                warnThresholdSec = bestWarnThreshold,
                warnKey = bestWarnKey,
                nextDeadlineSec = minNextDeadlineSec,
            )
        }

        // Tier 9: Default ALLOW
        return EvalResult(
            decision = Decision.ALLOW,
            tier = 9,
            reason = "allowed",
            remainingSec = outRem,
            nextDeadlineSec = minNextDeadlineSec,
        )
    }

    /**
     * Computes effective daily quota limit in seconds for UI progress bars, mirroring `repo.go:799-844`.
     * Returns `null` if Tier 1 or Tier 3 whitelisted or no daily_quota applies.
     */
    fun computeEffectiveDailyLimitSec(
        packageId: String,
        category: String,
        isWeekend: Boolean,
        bundle: PolicyBundle,
        appGroups: Map<String, List<String>> = emptyMap(),
        extraSystemWhitelist: Set<String> = emptySet(),
    ): Long? {
        val pkg = packageId.trim()
        val cat = normalizeCategory(category)
        if (pkg.isEmpty() || pkg in DEFAULT_SYSTEM_MANDATORY_WHITELIST || pkg in extraSystemWhitelist) {
            return null
        }
        val extGroups = extractExtensionAppGroups(bundle)
        for (rule in bundle.rules) {
            if (rule.moduleId != MODULE_ID_APP_USAGE || !rule.enabled || rule.ruleType != RuleTypes.WHITELIST) continue
            val parsed = try {
                parseWhitelist(rule.payload)
            } catch (_: Exception) {
                continue
            }
            if (matchesTarget(parsed.target, pkg, cat, appGroups, extGroups)) {
                return null
            }
        }
        var minLimit: Long? = null
        for (rule in bundle.rules) {
            if (rule.moduleId != MODULE_ID_APP_USAGE || !rule.enabled || rule.ruleType != RuleTypes.DAILY_QUOTA) continue
            val parsed = try {
                parseDailyQuota(rule.payload)
            } catch (_: Exception) {
                continue
            }
            if (!matchesTarget(parsed.target, pkg, cat, appGroups, extGroups)) continue
            val lim = if (isWeekend) parsed.weekendLimitSec else parsed.weekdayLimitSec
            if (minLimit == null || lim < minLimit) {
                minLimit = lim
            }
        }
        return minLimit
    }

    /**
     * Returns true if any enabled rule or active grant in the bundle references an `app_group` target.
     */
    fun bundleReferencesAppGroups(bundle: PolicyBundle): Boolean {
        for (rule in bundle.rules) {
            if (rule.moduleId != MODULE_ID_APP_USAGE || !rule.enabled) continue
            val target = try {
                parseRuleTarget(rule.payload)
            } catch (_: Exception) {
                continue
            }
            if (target.type == TargetType.APP_GROUP) return true
        }
        for (grant in bundle.activeGrants) {
            if (grant.moduleId != MODULE_ID_APP_USAGE) continue
            val obj = grant.payload as? JsonObject ?: continue
            val shGroup = (obj["app_group_id"] as? JsonPrimitive)?.takeIf { it.isString }?.content?.trim()
            if (!shGroup.isNullOrEmpty()) return true
            if (obj["target"] != null || obj["target_type"] != null) {
                val target = try {
                    parseRuleTarget(obj)
                } catch (_: Exception) {
                    continue
                }
                if (target.type == TargetType.APP_GROUP) return true
            }
        }
        return false
    }
}
