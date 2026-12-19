package com.yueguard.android.engine

import com.yueguard.android.net.MODULE_ID_APP_USAGE
import com.yueguard.android.net.PolicyBundle
import com.yueguard.android.net.PolicyRule
import com.yueguard.android.net.TemporaryGrant
import com.yueguard.android.net.parseInstantUtcMs
import java.time.DayOfWeek
import java.time.Instant
import java.time.LocalDate
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter
import java.time.temporal.ChronoUnit
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull

enum class Decision {
    ALLOW,
    WARN,
    SOFT_BLOCK,
    HARD_BLOCK,
}

object RuleTypes {
    const val ALLOWLIST = "allowlist"
    const val BLOCKLIST = "blocklist"
    const val DAILY_QUOTA = "daily_quota"
    const val SESSION_LIMIT = "session_limit"
}

enum class TargetType(val wireValue: String) {
    PACKAGE("package"),
    PACKAGES("packages"),
    APP_GROUP("app_group"),
    GLOBAL("global");

    companion object {
        fun fromWire(value: String): TargetType? = when (value.trim().lowercase()) {
            "package" -> PACKAGE
            "packages" -> PACKAGES
            "app_group" -> APP_GROUP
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

enum class QuotaMode(val wireValue: String) {
    SHARED("shared"),
    PER_APP("per_app");

    companion object {
        fun fromWire(value: String): QuotaMode? = when (value.trim().lowercase()) {
            "", "shared" -> SHARED
            "per_app" -> PER_APP
            else -> null
        }
    }
}

enum class RuleDateStatus {
    PERMANENT,
    ACTIVE,
    UPCOMING,
    EXPIRED,
}

data class RuleTarget(
    val type: TargetType,
    val value: String = "",
    val packages: List<String> = emptyList(),
)

data class EffectiveDateRange(
    val effectiveFrom: String? = null, // YYYY-MM-DD (inclusive local date)
    val effectiveTo: String? = null,   // YYYY-MM-DD (inclusive local date)
) {
    val isTemporary: Boolean get() = !effectiveFrom.isNullOrEmpty() || !effectiveTo.isNullOrEmpty()

    fun containsDate(localDate: String): Boolean {
        if (!effectiveFrom.isNullOrEmpty() && localDate < effectiveFrom) return false
        if (!effectiveTo.isNullOrEmpty() && localDate > effectiveTo) return false
        return true
    }

    fun statusOn(todayDate: String): RuleDateStatus = when {
        !isTemporary -> RuleDateStatus.PERMANENT
        !effectiveFrom.isNullOrEmpty() && todayDate < effectiveFrom -> RuleDateStatus.UPCOMING
        !effectiveTo.isNullOrEmpty() && todayDate > effectiveTo -> RuleDateStatus.EXPIRED
        else -> RuleDateStatus.ACTIVE
    }
}

data class TimeWindow(
    val daysOfWeek: List<Int> = listOf(1, 2, 3, 4, 5, 6, 7),
    val hasTimeWindow: Boolean = false,
    val startLocalTime: String = "",
    val endLocalTime: String = "",
    val startMin: Int = 0,
    val endMin: Int = 0,
)

data class AllowlistPayload(
    val target: RuleTarget,
    val schedule: TimeWindow,
    val dateRange: EffectiveDateRange,
    val bypassQuotas: Boolean,
    val label: String,
)

data class BlocklistPayload(
    val target: RuleTarget,
    val schedule: TimeWindow,
    val dateRange: EffectiveDateRange,
    val action: RuleAction,
    val label: String,
)

data class DailyQuotaPayload(
    val target: RuleTarget,
    val quotaMode: QuotaMode,
    val daysOfWeek: List<Int>,
    val dateRange: EffectiveDateRange,
    val weekdayLimitSec: Long,
    val weekendLimitSec: Long,
    val warnThresholdsSec: List<Long>,
    val action: RuleAction,
    val label: String,
)

data class SessionLimitPayload(
    val target: RuleTarget,
    val daysOfWeek: List<Int>,
    val dateRange: EffectiveDateRange,
    val maxContinuousSec: Long,
    val cooldownSec: Long,
    val warnThresholdsSec: List<Long>,
    val action: RuleAction,
    val label: String,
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
private val DATE_FMT: DateTimeFormatter = DateTimeFormatter.ISO_LOCAL_DATE

fun normalizeCategory(raw: String?): String = raw?.trim()?.lowercase() ?: ""

fun isValidCategory(raw: String?): Boolean {
    val norm = normalizeCategory(raw)
    return norm.isNotEmpty() && CATEGORY_REGEX.matches(norm)
}

data class EvalInput(
    val packageId: String,
    val nowUtcMs: Long,
    val serverSkewMs: Long = 0L,
    val timezoneOffsetMin: Int = 0,
    val packageUsedTodaySec: Long = 0L,
    val packageUsedTodayMap: Map<String, Long> = emptyMap(),
    val packageUsedTodayMsMap: Map<String, Long> = emptyMap(),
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
 * Pure-Kotlin 7-tier deterministic policy evaluator & rule validator matching
 * `backend/internal/modules/appusage/eval/{rules,evaluator}.go` line-for-line.
 */
object PolicyEvaluator {

    private const val MAX_DAY_SEC = 86_400L
    private const val MAX_WARN_THRESHOLDS = 10
    private const val MAX_TARGET_PACKAGES = 500
    private val ALL_ISO_WEEKDAYS = listOf(1, 2, 3, 4, 5, 6, 7)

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

    private fun parsePackageList(el: JsonElement?, fieldName: String): List<String> {
        if (el == null || el is JsonNull) return emptyList()
        val arr = el as? JsonArray ?: throw RuleValidationException("field '$fieldName' must be an array of strings")
        if (arr.size > MAX_TARGET_PACKAGES) {
            throw RuleValidationException("field '$fieldName' exceeds max $MAX_TARGET_PACKAGES items")
        }
        val seen = LinkedHashSet<String>()
        for (item in arr) {
            if (item is JsonNull) continue
            val prim = item as? JsonPrimitive ?: throw RuleValidationException("field '$fieldName' elements must be strings")
            if (!prim.isString) throw RuleValidationException("field '$fieldName' elements must be strings")
            val trimmed = prim.content.trim()
            if (trimmed.isEmpty()) continue
            val cp = trimmed.codePointCount(0, trimmed.length)
            if (cp > 255 || trimmed.any { it == ' ' || it == '\t' || it == '\r' || it == '\n' }) {
                throw RuleValidationException("invalid package ID '$trimmed' in '$fieldName'")
            }
            seen.add(trimmed)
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

    private fun parseDateYYYYMMDD(raw: String?, field: String): String? {
        val s = raw?.trim().orEmpty()
        if (s.isEmpty()) return null
        if (s.length != 10) {
            throw RuleValidationException("$field must be formatted as YYYY-MM-DD")
        }
        try {
            LocalDate.parse(s, DATE_FMT)
        } catch (_: Exception) {
            throw RuleValidationException("$field must be a valid YYYY-MM-DD date")
        }
        return s
    }

    fun parseEffectiveDateRange(payload: JsonObject): EffectiveDateRange {
        val from = parseDateYYYYMMDD(payload.stringOrNullStrict("effective_from"), "effective_from")
        val to = parseDateYYYYMMDD(payload.stringOrNullStrict("effective_to"), "effective_to")
        if (from != null && to != null && from > to) {
            throw RuleValidationException("effective_from must be on or before effective_to")
        }
        return EffectiveDateRange(from, to)
    }

    fun parseOptionalDaysOfWeek(payload: JsonObject): List<Int> {
        val el = payload["days_of_week"] ?: return ALL_ISO_WEEKDAYS
        if (el is JsonNull) return ALL_ISO_WEEKDAYS
        val arr = el as? JsonArray ?: throw RuleValidationException("days_of_week must be an array")
        if (arr.isEmpty()) {
            throw RuleValidationException("days_of_week must not be empty when specified")
        }
        val daysSet = LinkedHashSet<Int>()
        for (item in arr) {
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
        return daysSet.sorted()
    }

    fun parseOptionalTimeWindow(payload: JsonObject): TimeWindow {
        val days = parseOptionalDaysOfWeek(payload)
        val startStr = payload.stringOrNullStrict("start_local_time")?.trim().orEmpty()
        val endStr = payload.stringOrNullStrict("end_local_time")?.trim().orEmpty()
        if (startStr.isEmpty() && endStr.isEmpty()) {
            return TimeWindow(daysOfWeek = days, hasTimeWindow = false)
        }
        if (startStr.isEmpty() || endStr.isEmpty()) {
            throw RuleValidationException("both start_local_time and end_local_time are required when specifying a time window")
        }
        val startMin = parseHHMM(startStr, allow24 = false)
        val endMin = parseHHMM(endStr, allow24 = true)
        if (startMin == endMin) {
            throw RuleValidationException("start_local_time and end_local_time must differ")
        }
        return TimeWindow(
            daysOfWeek = days,
            hasTimeWindow = true,
            startLocalTime = startStr,
            endLocalTime = endStr,
            startMin = startMin,
            endMin = endMin,
        )
    }

    private fun parseOptionalLabelOrReason(payload: JsonObject): String {
        for (key in listOf("label", "reason")) {
            val v = payload.stringOrNullStrict(key)?.trim().orEmpty()
            if (v.codePointCount(0, v.length) > 256) {
                throw RuleValidationException("$key exceeds 256 characters")
            }
            if (v.isNotEmpty()) return v
        }
        return ""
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
                if (cp !in 1..255 || v.any { it == ' ' || it == '\t' || it == '\r' || it == '\n' }) {
                    throw RuleValidationException("package target value must be 1..255 non-whitespace characters")
                }
                RuleTarget(TargetType.PACKAGE, v, emptyList())
            }
            TargetType.PACKAGES -> {
                if (packages.isEmpty()) {
                    throw RuleValidationException("packages target requires at least one package ID")
                }
                RuleTarget(TargetType.PACKAGES, "", packages)
            }
            TargetType.APP_GROUP -> {
                val cp = v.codePointCount(0, v.length)
                if (cp !in 1..255) {
                    throw RuleValidationException("app_group target value must be 1..255 characters")
                }
                RuleTarget(TargetType.APP_GROUP, v, packages)
            }
        }
    }

    private fun targetsEquivalent(a: RuleTarget, b: RuleTarget): Boolean {
        if (a.type != b.type || a.value != b.value) return false
        if (a.type == TargetType.PACKAGES ||
            (a.type == TargetType.APP_GROUP && a.packages.isNotEmpty() && b.packages.isNotEmpty())
        ) {
            return a.packages.sorted() == b.packages.sorted()
        }
        return true
    }

    fun parseRuleTarget(payload: JsonObject): RuleTarget {
        val parsed = mutableListOf<RuleTarget>()

        // Reject legacy category shorthand explicitly.
        val rawCat = payload["category"]
        if (rawCat != null && rawCat !is JsonNull) {
            throw RuleValidationException("category target is not supported; use package, packages, app_group, or global")
        }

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
                    var pkgs = parsePackageList(targetEl["packages"], "target.packages")
                    if (pkgs.isEmpty() && (tType == TargetType.PACKAGES || tType == TargetType.APP_GROUP)) {
                        pkgs = parsePackageList(payload["packages"], "packages")
                    }
                    parsed.add(validateAndNormalizeTarget(tType, rawVal, pkgs))
                }
                else -> throw RuleValidationException("target must be object or string")
            }
        }

        // Form 2: Flat fields (`target_type` + `target_value` / `target_id` + optional `packages`)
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
            val pkgs = parsePackageList(payload["packages"], "packages")
            parsed.add(validateAndNormalizeTarget(tType, rawVal, pkgs))
        }

        // Form 3: Shorthand fields (`package_id`, `app_group_id`, or standalone `packages`)
        var shorthandCount = 0
        for ((key, tType) in listOf("package_id" to TargetType.PACKAGE, "app_group_id" to TargetType.APP_GROUP)) {
            val raw = payload[key]
            if (raw == null || raw is JsonNull) continue
            val v = payload.stringOrNullStrict(key)!!.trim()
            if (v.isEmpty()) {
                throw RuleValidationException("$key must not be empty")
            }
            shorthandCount++
            parsed.add(validateAndNormalizeTarget(tType, v, emptyList()))
        }
        if (parsed.isEmpty()) {
            val rawPkgs = payload["packages"]
            if (rawPkgs != null && rawPkgs !is JsonNull) {
                val pkgs = parsePackageList(rawPkgs, "packages")
                shorthandCount++
                parsed.add(validateAndNormalizeTarget(TargetType.PACKAGES, "", pkgs))
            }
        }
        if (shorthandCount > 1) {
            throw RuleValidationException("at most one shorthand target (package_id, app_group_id, packages) is allowed")
        }
        if (parsed.isEmpty()) {
            throw RuleValidationException("rule target is required")
        }

        val canonical = parsed.first()
        for (i in 1 until parsed.size) {
            if (!targetsEquivalent(canonical, parsed[i])) {
                throw RuleValidationException("conflicting rule target representations")
            }
        }

        if (canonical.type == TargetType.APP_GROUP && canonical.packages.isEmpty()) {
            val topPackages = parsePackageList(payload["packages"], "packages")
            if (topPackages.isNotEmpty()) {
                return canonical.copy(packages = topPackages)
            }
        }
        if (canonical.type != TargetType.APP_GROUP && canonical.type != TargetType.PACKAGES) {
            val topPkgs = payload["packages"]
            if (topPkgs != null && topPkgs !is JsonNull) {
                throw RuleValidationException("packages is only valid for packages or app_group targets")
            }
        }
        return canonical
    }

    fun parseAllowlist(payload: JsonObject): AllowlistPayload {
        val target = parseRuleTarget(payload)
        val schedule = parseOptionalTimeWindow(payload)
        val dateRange = parseEffectiveDateRange(payload)
        val bypassQuotas = payload.boolOrNullStrict("bypass_quotas") ?: true
        val label = parseOptionalLabelOrReason(payload)
        return AllowlistPayload(target, schedule, dateRange, bypassQuotas, label)
    }

    fun parseBlocklist(payload: JsonObject): BlocklistPayload {
        val target = parseRuleTarget(payload)
        val schedule = parseOptionalTimeWindow(payload)
        val dateRange = parseEffectiveDateRange(payload)
        val rawAction = payload.stringOrNullStrict("action")?.trim().orEmpty()
        val action = if (rawAction.isEmpty()) {
            RuleAction.HARD_BLOCK
        } else {
            RuleAction.fromWire(rawAction) ?: throw RuleValidationException("invalid action '$rawAction'")
        }
        if (action == RuleAction.WARN) {
            throw RuleValidationException("blocklist does not allow 'warn' action")
        }
        val label = parseOptionalLabelOrReason(payload)
        return BlocklistPayload(target, schedule, dateRange, action, label)
    }

    fun parseDailyQuota(payload: JsonObject): DailyQuotaPayload {
        val target = parseRuleTarget(payload)
        val rawMode = payload.stringOrNullStrict("quota_mode") ?: ""
        val quotaMode = QuotaMode.fromWire(rawMode)
            ?: throw RuleValidationException("invalid quota_mode '$rawMode'")
        val days = parseOptionalDaysOfWeek(payload)
        val dateRange = parseEffectiveDateRange(payload)
        val wd = payload.longOrNullStrict("weekday_limit_sec")
        val we = payload.longOrNullStrict("weekend_limit_sec")

        val weekdayLimit: Long
        val weekendLimit: Long
        if (wd == null && we == null) {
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
        val label = parseOptionalLabelOrReason(payload)
        return DailyQuotaPayload(target, quotaMode, days, dateRange, weekdayLimit, weekendLimit, warns, action, label)
    }

    fun parseSessionLimit(payload: JsonObject): SessionLimitPayload {
        val target = parseRuleTarget(payload)
        val days = parseOptionalDaysOfWeek(payload)
        val dateRange = parseEffectiveDateRange(payload)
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
        val label = parseOptionalLabelOrReason(payload)
        return SessionLimitPayload(target, days, dateRange, maxContinuous, cooldown, warns, action, label)
    }

    fun validateRule(rule: PolicyRule) {
        if (rule.moduleId != MODULE_ID_APP_USAGE) return
        if (rule.schemaVersion != 1) {
            throw RuleValidationException("unsupported schema_version ${rule.schemaVersion}")
        }
        when (rule.ruleType) {
            RuleTypes.ALLOWLIST -> parseAllowlist(rule.payload)
            RuleTypes.BLOCKLIST -> parseBlocklist(rule.payload)
            RuleTypes.DAILY_QUOTA -> parseDailyQuota(rule.payload)
            RuleTypes.SESSION_LIMIT -> parseSessionLimit(rule.payload)
            else -> throw RuleValidationException("unsupported app_usage rule_type '${rule.ruleType}'")
        }
    }

    /**
     * Allowlist and blocklist intentionally coexist and resolve deterministically by priority.
     */
    fun checkRuleConflict(@Suppress("UNUSED_PARAMETER") candidate: PolicyRule, @Suppress("UNUSED_PARAMETER") existingRules: List<PolicyRule>) {
        // No cross-rule conflict; priority determines winner.
    }

    // --- 7-Tier Precedence Evaluation ---

    private data class AccessCandidate(
        val isBlock: Boolean,
        val bypassQuotas: Boolean,
        val decision: Decision,
        val priority: Int,
        val targetType: TargetType,
        val ruleId: String,
        val ruleType: String,
        val reason: String,
        val endSec: Long,
    )

    private data class InactiveAccessWindow(
        val isBlock: Boolean,
        val bypassQuotas: Boolean,
        val priority: Int,
        val nextStartSec: Long,
    )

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

    private data class ScheduleEvalOutcome(
        val active: Boolean,
        val endSec: Long,
        val nextStartSec: Long,
    )

    private fun decisionRank(d: Decision): Int = when (d) {
        Decision.HARD_BLOCK -> 3
        Decision.SOFT_BLOCK -> 2
        Decision.WARN -> 1
        Decision.ALLOW -> 0
    }

    private fun targetScopeRank(t: TargetType): Int = when (t) {
        TargetType.PACKAGE, TargetType.PACKAGES -> 3
        TargetType.APP_GROUP -> 2
        TargetType.GLOBAL -> 1
    }

    // Higher priority wins strictly; on equal priority, blocklist wins over allowlist.
    private fun isBetterAccessCandidate(a: AccessCandidate, b: AccessCandidate): Boolean {
        if (a.priority != b.priority) return a.priority > b.priority
        if (a.isBlock != b.isBlock) return a.isBlock
        if (a.isBlock) {
            val drA = decisionRank(a.decision)
            val drB = decisionRank(b.decision)
            if (drA != drB) return drA > drB
        } else if (a.bypassQuotas != b.bypassQuotas) {
            return a.bypassQuotas
        }
        val srA = targetScopeRank(a.targetType)
        val srB = targetScopeRank(b.targetType)
        if (srA != srB) return srA > srB
        return a.ruleId < b.ruleId
    }

    private fun pickBestAccessCandidate(candidates: List<AccessCandidate>): AccessCandidate {
        var best = candidates.first()
        for (i in 1 until candidates.size) {
            if (isBetterAccessCandidate(candidates[i], best)) {
                best = candidates[i]
            }
        }
        return best
    }

    private fun isBetterCandidate(a: Candidate, b: Candidate): Boolean {
        val drA = decisionRank(a.result.decision)
        val drB = decisionRank(b.result.decision)
        if (drA != drB) return drA > drB
        if (a.priority != b.priority) return a.priority > b.priority
        val srA = targetScopeRank(a.targetType)
        val srB = targetScopeRank(b.targetType)
        if (srA != srB) return srA > srB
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

    fun matchesTarget(
        target: RuleTarget,
        pkg: String,
        inputGroups: Map<String, List<String>> = emptyMap(),
        extGroups: Map<String, List<String>> = emptyMap(),
    ): Boolean = when (target.type) {
        TargetType.GLOBAL -> true
        TargetType.PACKAGE -> pkg.isNotEmpty() && target.value == pkg
        TargetType.PACKAGES -> pkg.isNotEmpty() && target.packages.contains(pkg)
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
        inputGroups: Map<String, List<String>>,
        extGroups: Map<String, List<String>>,
    ): Boolean {
        val payload = grant.payload
        if (payload == null || payload is JsonNull) return true
        val obj = payload as? JsonObject ?: return false
        if (obj.isEmpty()) return true
        if (obj["category"].let { it != null && it !is JsonNull }) return false

        val hasTarget = obj["target"].let { it != null && it !is JsonNull }
        val hasTargetType = obj["target_type"].let { it != null && it !is JsonNull }
        if (hasTarget || hasTargetType) {
            val target = try {
                parseRuleTarget(obj)
            } catch (_: Exception) {
                return false
            }
            return matchesTarget(target, pkg, inputGroups, extGroups)
        }
        val hasTargetVal = obj["target_value"].let { it != null && it !is JsonNull }
        val hasTargetId = obj["target_id"].let { it != null && it !is JsonNull }
        if (hasTargetVal || hasTargetId) {
            return false
        }

        val (pkgOk, rawPkg) = obj.optionalStringStrictOrFail("package_id")
        if (!pkgOk) return false
        val (grpOk, rawGroup) = obj.optionalStringStrictOrFail("app_group_id")
        if (!grpOk) return false
        val hasPackagesKey = obj["packages"].let { it != null && it !is JsonNull }
        val rawPkgs = try {
            parsePackageList(obj["packages"], "packages")
        } catch (_: Exception) {
            return false
        }

        val shPkg = rawPkg.trim()
        val shGroup = rawGroup.trim()

        if (shPkg.isEmpty() && shGroup.isEmpty() && !hasPackagesKey) return true
        if (shPkg == "*") return true
        if (shPkg.isNotEmpty()) return shPkg == pkg
        if (shGroup.isNotEmpty()) {
            return matchesTarget(RuleTarget(TargetType.APP_GROUP, shGroup, rawPkgs), pkg, inputGroups, extGroups)
        }
        if (hasPackagesKey) {
            return rawPkgs.isNotEmpty() && pkg in rawPkgs
        }
        return false
    }

    private fun resolveUsedTodaySec(
        target: RuleTarget,
        quotaMode: QuotaMode,
        pkg: String,
        input: EvalInput,
        extGroups: Map<String, List<String>>,
    ): Long {
        val pkgUsed = maxOf(input.packageUsedTodaySec, input.packageUsedTodayMap[pkg] ?: 0L)
        val hasMs = input.packageUsedTodayMsMap.isNotEmpty()
        val pkgUsedMs = if (hasMs) {
            maxOf(pkgUsed * 1000L, input.packageUsedTodayMsMap[pkg] ?: 0L)
        } else {
            pkgUsed * 1000L
        }
        fun memberMs(p: String): Long {
            val base = (input.packageUsedTodayMap[p] ?: 0L) * 1000L
            return if (hasMs) maxOf(base, input.packageUsedTodayMsMap[p] ?: 0L) else base
        }

        if (quotaMode == QuotaMode.PER_APP || target.type == TargetType.PACKAGE) {
            return if (hasMs) maxOf(pkgUsed, pkgUsedMs / 1000L) else pkgUsed
        }

        return when (target.type) {
            TargetType.PACKAGES -> {
                val members = LinkedHashSet<String>(target.packages)
                if (pkg.isNotEmpty()) members.add(pkg)
                if (hasMs) {
                    var sumMs = 0L
                    for (p in members) {
                        sumMs += if (p == pkg) pkgUsedMs else memberMs(p)
                    }
                    sumMs / 1000L
                } else {
                    var sum = 0L
                    for (p in members) {
                        sum += if (p == pkg) pkgUsed else (input.packageUsedTodayMap[p] ?: 0L)
                    }
                    sum
                }
            }
            TargetType.APP_GROUP -> {
                val members = LinkedHashSet<String>()
                input.appGroups[target.value]?.let { members.addAll(it) }
                members.addAll(target.packages)
                extGroups[target.value]?.let { members.addAll(it) }
                if (pkg.isNotEmpty()) members.add(pkg)
                val sum = if (hasMs) {
                    var sumMs = 0L
                    for (p in members) {
                        sumMs += if (p == pkg) pkgUsedMs else memberMs(p)
                    }
                    sumMs / 1000L
                } else {
                    var s = 0L
                    for (p in members) {
                        s += if (p == pkg) pkgUsed else (input.packageUsedTodayMap[p] ?: 0L)
                    }
                    s
                }
                maxOf(input.groupUsedTodaySec[target.value] ?: 0L, sum, pkgUsed)
            }
            TargetType.GLOBAL -> {
                val sum = if (hasMs) {
                    val members = LinkedHashSet<String>()
                    members.addAll(input.packageUsedTodayMsMap.keys)
                    members.addAll(input.packageUsedTodayMap.keys)
                    if (pkg.isNotEmpty()) members.add(pkg)
                    var sumMs = 0L
                    for (p in members) {
                        sumMs += if (p == pkg) pkgUsedMs else memberMs(p)
                    }
                    sumMs / 1000L
                } else {
                    var s = 0L
                    var seenPkg = false
                    for ((p, sec) in input.packageUsedTodayMap) {
                        if (p == pkg) {
                            s += pkgUsed
                            seenPkg = true
                        } else {
                            s += sec
                        }
                    }
                    if (!seenPkg && pkg.isNotEmpty()) s += pkgUsed
                    s
                }
                maxOf(input.globalUsedTodaySec, sum, pkgUsed)
            }
            TargetType.PACKAGE -> pkgUsed
        }
    }

    private fun isDateAndWeekdayActive(dr: EffectiveDateRange, days: List<Int>, dateStr: String, isoDay: Int): Boolean =
        dr.containsDate(dateStr) && isoDay in days

    private fun secondsUntilAllDayInactive(
        dr: EffectiveDateRange,
        days: List<Int>,
        today: LocalDate,
        secOfDay: Long,
    ): Long {
        for (offset in 1..7) {
            val cand = today.plusDays(offset.toLong())
            if (!isDateAndWeekdayActive(dr, days, cand.format(DATE_FMT), cand.dayOfWeek.value)) {
                return maxOf(1L, offset * 86_400L - secOfDay)
            }
        }
        val endStr = dr.effectiveTo
        if (!endStr.isNullOrEmpty()) {
            val afterEnd = runCatching { LocalDate.parse(endStr, DATE_FMT).plusDays(1) }.getOrNull()
            if (afterEnd != null) {
                val daysDiff = ChronoUnit.DAYS.between(today, afterEnd)
                if (daysDiff > 0L) {
                    val rem = daysDiff * 86_400L - secOfDay
                    if (rem > 0L) return rem
                }
            }
        }
        return 0L
    }

    private fun secondsUntilNextDayActive(
        dr: EffectiveDateRange,
        days: List<Int>,
        today: LocalDate,
        todayStr: String,
        secOfDay: Long,
    ): Long {
        if (!dr.effectiveTo.isNullOrEmpty() && todayStr >= dr.effectiveTo) return 0L
        var searchStart = today.plusDays(1)
        if (!dr.effectiveFrom.isNullOrEmpty()) {
            val fromDate = runCatching { LocalDate.parse(dr.effectiveFrom, DATE_FMT) }.getOrNull()
            if (fromDate != null && fromDate.isAfter(searchStart)) {
                searchStart = fromDate
            }
        }
        for (offset in 0..6) {
            val cand = searchStart.plusDays(offset.toLong())
            val candStr = cand.format(DATE_FMT)
            if (!dr.effectiveTo.isNullOrEmpty() && candStr > dr.effectiveTo) return 0L
            if (isDateAndWeekdayActive(dr, days, candStr, cand.dayOfWeek.value)) {
                val daysDiff = ChronoUnit.DAYS.between(today, cand)
                val delta = daysDiff * 86_400L - secOfDay
                if (delta > 0L) return delta
            }
        }
        return 0L
    }

    private fun secondsUntilNextTimedStart(
        dr: EffectiveDateRange,
        days: List<Int>,
        startMin: Int,
        today: LocalDate,
        todayStr: String,
        todayISO: Int,
        secOfDay: Long,
    ): Long {
        val startSec = startMin * 60L
        if (!dr.effectiveTo.isNullOrEmpty() && todayStr > dr.effectiveTo) return 0L
        if (startSec > secOfDay && isDateAndWeekdayActive(dr, days, todayStr, todayISO)) {
            return startSec - secOfDay
        }
        var searchStart = today.plusDays(1)
        if (!dr.effectiveFrom.isNullOrEmpty()) {
            val fromDate = runCatching { LocalDate.parse(dr.effectiveFrom, DATE_FMT) }.getOrNull()
            if (fromDate != null && fromDate.isAfter(searchStart)) {
                searchStart = fromDate
            }
        }
        for (offset in 0..6) {
            val cand = searchStart.plusDays(offset.toLong())
            val candStr = cand.format(DATE_FMT)
            if (!dr.effectiveTo.isNullOrEmpty() && candStr > dr.effectiveTo) return 0L
            if (isDateAndWeekdayActive(dr, days, candStr, cand.dayOfWeek.value)) {
                val daysDiff = ChronoUnit.DAYS.between(today, cand)
                val delta = daysDiff * 86_400L + startSec - secOfDay
                if (delta > 0L) return delta
            }
        }
        return 0L
    }

    private fun evaluateScheduleWindow(
        sched: TimeWindow,
        dr: EffectiveDateRange,
        today: LocalDate,
        todayStr: String,
        prevDateStr: String,
        todayISO: Int,
        prevISO: Int,
        nowMin: Int,
        secOfDay: Long,
    ): ScheduleEvalOutcome {
        if (!sched.hasTimeWindow) {
            return if (isDateAndWeekdayActive(dr, sched.daysOfWeek, todayStr, todayISO)) {
                ScheduleEvalOutcome(true, secondsUntilAllDayInactive(dr, sched.daysOfWeek, today, secOfDay), 0L)
            } else {
                ScheduleEvalOutcome(false, 0L, secondsUntilNextDayActive(dr, sched.daysOfWeek, today, todayStr, secOfDay))
            }
        }

        if (sched.startMin < sched.endMin) {
            if (isDateAndWeekdayActive(dr, sched.daysOfWeek, todayStr, todayISO) &&
                nowMin >= sched.startMin && nowMin < sched.endMin
            ) {
                return ScheduleEvalOutcome(true, maxOf(1L, sched.endMin * 60L - secOfDay), 0L)
            }
            return ScheduleEvalOutcome(
                false,
                0L,
                secondsUntilNextTimedStart(dr, sched.daysOfWeek, sched.startMin, today, todayStr, todayISO, secOfDay),
            )
        }

        // Overnight wrap
        if (nowMin >= sched.startMin && isDateAndWeekdayActive(dr, sched.daysOfWeek, todayStr, todayISO)) {
            return ScheduleEvalOutcome(true, maxOf(1L, (86_400L - secOfDay) + sched.endMin * 60L), 0L)
        }
        if (nowMin < sched.endMin && isDateAndWeekdayActive(dr, sched.daysOfWeek, prevDateStr, prevISO)) {
            return ScheduleEvalOutcome(true, maxOf(1L, sched.endMin * 60L - secOfDay), 0L)
        }
        return ScheduleEvalOutcome(
            false,
            0L,
            secondsUntilNextTimedStart(dr, sched.daysOfWeek, sched.startMin, today, todayStr, todayISO, secOfDay),
        )
    }

    fun evaluate(bundle: PolicyBundle, input: EvalInput): EvalResult {
        val adjustedUtcMs = input.nowUtcMs - input.serverSkewMs
        val zone = ZoneOffset.ofTotalSeconds(input.timezoneOffsetMin * 60)
        val localNow = Instant.ofEpochMilli(adjustedUtcMs).atOffset(zone)
        val pkg = input.packageId.trim()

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
        val today = localNow.toLocalDate()
        val todayStr = today.format(DATE_FMT)
        val prevDateStr = today.minusDays(1).format(DATE_FMT)
        val todayISO = localNow.dayOfWeek.value
        val prevISO = ((todayISO + 5) % 7) + 1
        val nowMin = localNow.hour * 60 + localNow.minute
        val secOfDay = localNow.hour * 3600L + localNow.minute * 60L + localNow.second
        val secUntilMidnight = maxOf(1L, 86_400L - secOfDay)

        val activeAccess = mutableListOf<AccessCandidate>()
        val inactiveAccess = mutableListOf<InactiveAccessWindow>()
        val dailyQuotaRules = mutableListOf<Pair<PolicyRule, DailyQuotaPayload>>()
        val sessionLimitRules = mutableListOf<Pair<PolicyRule, SessionLimitPayload>>()

        for (rule in bundle.rules) {
            if (rule.moduleId != MODULE_ID_APP_USAGE || !rule.enabled) continue
            try {
                when (rule.ruleType) {
                    RuleTypes.ALLOWLIST -> {
                        val parsed = parseAllowlist(rule.payload)
                        if (matchesTarget(parsed.target, pkg, input.appGroups, extGroups)) {
                            val outcome = evaluateScheduleWindow(
                                parsed.schedule, parsed.dateRange,
                                today, todayStr, prevDateStr, todayISO, prevISO, nowMin, secOfDay,
                            )
                            if (outcome.active) {
                                activeAccess.add(
                                    AccessCandidate(
                                        isBlock = false,
                                        bypassQuotas = parsed.bypassQuotas,
                                        decision = Decision.ALLOW,
                                        priority = rule.priority,
                                        targetType = parsed.target.type,
                                        ruleId = rule.canonicalId,
                                        ruleType = RuleTypes.ALLOWLIST,
                                        reason = parsed.label.ifBlank { "allowlisted" },
                                        endSec = outcome.endSec,
                                    ),
                                )
                            } else if (outcome.nextStartSec > 0L) {
                                inactiveAccess.add(InactiveAccessWindow(false, parsed.bypassQuotas, rule.priority, outcome.nextStartSec))
                            }
                        }
                    }
                    RuleTypes.BLOCKLIST -> {
                        val parsed = parseBlocklist(rule.payload)
                        if (matchesTarget(parsed.target, pkg, input.appGroups, extGroups)) {
                            val outcome = evaluateScheduleWindow(
                                parsed.schedule, parsed.dateRange,
                                today, todayStr, prevDateStr, todayISO, prevISO, nowMin, secOfDay,
                            )
                            if (outcome.active) {
                                activeAccess.add(
                                    AccessCandidate(
                                        isBlock = true,
                                        bypassQuotas = false,
                                        decision = parsed.action.toDecision(),
                                        priority = rule.priority,
                                        targetType = parsed.target.type,
                                        ruleId = rule.canonicalId,
                                        ruleType = RuleTypes.BLOCKLIST,
                                        reason = parsed.label.ifBlank { "blocklisted" },
                                        endSec = outcome.endSec,
                                    ),
                                )
                            } else if (outcome.nextStartSec > 0L) {
                                inactiveAccess.add(InactiveAccessWindow(true, false, rule.priority, outcome.nextStartSec))
                            }
                        }
                    }
                    RuleTypes.DAILY_QUOTA -> {
                        val parsed = parseDailyQuota(rule.payload)
                        if (matchesTarget(parsed.target, pkg, input.appGroups, extGroups)) {
                            dailyQuotaRules.add(rule to parsed)
                        }
                    }
                    RuleTypes.SESSION_LIMIT -> {
                        val parsed = parseSessionLimit(rule.payload)
                        if (matchesTarget(parsed.target, pkg, input.appGroups, extGroups)) {
                            sessionLimitRules.add(rule to parsed)
                        }
                    }
                }
            } catch (_: Exception) {
                // Ignore malformed payloads for forward compatibility
            }
        }

        val accessWinner = if (activeAccess.isNotEmpty()) pickBestAccessCandidate(activeAccess) else null
        val hasWinningHardBlock = accessWinner != null && accessWinner.isBlock && accessWinner.decision == Decision.HARD_BLOCK

        // Tier 2: Active TemporaryGrant
        var bestOverrideGrant: Pair<TemporaryGrant, Long>? = null
        var bestAnyGrant: Pair<TemporaryGrant, Long>? = null
        for (grant in bundle.activeGrants) {
            if (grant.moduleId != MODULE_ID_APP_USAGE) continue
            val expMs = parseInstantUtcMs(grant.expiresAt) ?: continue
            if (expMs <= adjustedUtcMs) continue
            if (!grantMatches(grant, pkg, input.appGroups, extGroups)) continue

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
        if (bestAnyGrant != null && !hasWinningHardBlock) {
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

        // Tier 3: Winning Allowlist / Blocklist (higher priority wins; tie -> blocklist wins)
        if (accessWinner != null) {
            if (accessWinner.isBlock) {
                var blockDeadline = accessWinner.endSec
                for (inact in inactiveAccess) {
                    if (!inact.isBlock && inact.priority > accessWinner.priority) {
                        if (blockDeadline == 0L || inact.nextStartSec < blockDeadline) {
                            blockDeadline = inact.nextStartSec
                        }
                    }
                }
                return EvalResult(
                    decision = accessWinner.decision,
                    tier = 3,
                    ruleId = accessWinner.ruleId,
                    ruleType = RuleTypes.BLOCKLIST,
                    reason = accessWinner.reason,
                    remainingSec = 0L,
                    nextDeadlineSec = blockDeadline,
                )
            }

            var allowDeadline = accessWinner.endSec
            for (inact in inactiveAccess) {
                if (inact.isBlock && inact.priority >= accessWinner.priority) {
                    if (allowDeadline == 0L || inact.nextStartSec < allowDeadline) {
                        allowDeadline = inact.nextStartSec
                    }
                }
            }
            if (accessWinner.bypassQuotas) {
                return EvalResult(
                    decision = Decision.ALLOW,
                    tier = 3,
                    ruleId = accessWinner.ruleId,
                    ruleType = RuleTypes.ALLOWLIST,
                    reason = accessWinner.reason,
                    remainingSec = -1L,
                    nextDeadlineSec = allowDeadline,
                )
            }
            foldDeadline(allowDeadline)
        } else {
            for (inact in inactiveAccess) {
                if (inact.isBlock) {
                    foldDeadline(inact.nextStartSec)
                }
            }
        }

        // Tier 4: daily_quota (per_app or shared; ANY exhausted quota blocks!)
        val isWeekend = localNow.dayOfWeek == DayOfWeek.SATURDAY || localNow.dayOfWeek == DayOfWeek.SUNDAY
        val tier4Blocks = mutableListOf<Candidate>()
        val tier4Warns = mutableListOf<Candidate>()
        val warningSources = mutableListOf<WarningSource>()

        for ((rule, quota) in dailyQuotaRules) {
            if (!isDateAndWeekdayActive(quota.dateRange, quota.daysOfWeek, todayStr, todayISO)) {
                foldDeadline(secondsUntilNextDayActive(quota.dateRange, quota.daysOfWeek, today, todayStr, secOfDay))
                continue
            }
            val limitSec = if (isWeekend) quota.weekendLimitSec else quota.weekdayLimitSec
            val usedSec = resolveUsedTodaySec(quota.target, quota.quotaMode, pkg, input, extGroups)
            val remSec = limitSec - usedSec
            if (remSec <= 0L) {
                val cand = Candidate(
                    result = EvalResult(
                        decision = quota.action.toDecision(),
                        tier = 4,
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
                    tier4Warns.add(cand)
                } else {
                    tier4Blocks.add(cand)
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
                        WarningSource(rule.canonicalId, RuleTypes.DAILY_QUOTA, remSec, quota.warnThresholdsSec),
                    )
                }
            }
        }

        fun foldUpcomingBypassAllow(baseDeadline: Long): Long {
            var next = baseDeadline
            for (inact in inactiveAccess) {
                if (!inact.isBlock && inact.bypassQuotas && (accessWinner == null || inact.priority > accessWinner.priority)) {
                    if (next == 0L || inact.nextStartSec < next) {
                        next = inact.nextStartSec
                    }
                }
            }
            return next
        }

        if (tier4Blocks.isNotEmpty()) {
            val res = pickBestCandidate(tier4Blocks).result
            return res.copy(nextDeadlineSec = foldUpcomingBypassAllow(res.nextDeadlineSec))
        }

        // Tier 5: session_limit (+ cooldown)
        val tier5Blocks = mutableListOf<Candidate>()
        val tier5Warns = mutableListOf<Candidate>()

        for ((rule, sess) in sessionLimitRules) {
            if (!isDateAndWeekdayActive(sess.dateRange, sess.daysOfWeek, todayStr, todayISO)) {
                foldDeadline(secondsUntilNextDayActive(sess.dateRange, sess.daysOfWeek, today, todayStr, secOfDay))
                continue
            }
            val rId = rule.canonicalId
            val cooldownUntil = input.cooldownUntilByRuleMs[rId]
            if (cooldownUntil != null && cooldownUntil > adjustedUtcMs) {
                val cd = ceilSeconds(cooldownUntil - adjustedUtcMs)
                val cand = Candidate(
                    result = EvalResult(
                        decision = sess.action.toDecision(),
                        tier = 5,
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
                    tier5Warns.add(cand)
                } else {
                    tier5Blocks.add(cand)
                }
                continue
            }

            val remSec = sess.maxContinuousSec - input.continuousSessionSec
            if (remSec <= 0L) {
                val cand = Candidate(
                    result = EvalResult(
                        decision = sess.action.toDecision(),
                        tier = 5,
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
                    tier5Warns.add(cand)
                } else {
                    tier5Blocks.add(cand)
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
                        WarningSource(rId, RuleTypes.SESSION_LIMIT, remSec, sess.warnThresholdsSec),
                    )
                }
            }
        }

        if (tier5Blocks.isNotEmpty()) {
            val res = pickBestCandidate(tier5Blocks).result
            var next = res.nextDeadlineSec
            for (inact in inactiveAccess) {
                if (!inact.isBlock && inact.bypassQuotas && (accessWinner == null || inact.priority > accessWinner.priority)) {
                    if (next == 0L || inact.nextStartSec < next) {
                        next = inact.nextStartSec
                    }
                }
            }
            return res.copy(nextDeadlineSec = next)
        }
        if (tier4Warns.isNotEmpty()) {
            val res = pickBestCandidate(tier4Warns).result
            val dl = if (minNextDeadlineSec > 0L && (res.nextDeadlineSec == 0L || minNextDeadlineSec < res.nextDeadlineSec)) {
                minNextDeadlineSec
            } else {
                res.nextDeadlineSec
            }
            return res.copy(nextDeadlineSec = dl)
        }
        if (tier5Warns.isNotEmpty()) {
            val res = pickBestCandidate(tier5Warns).result
            val dl = if (minNextDeadlineSec > 0L && (res.nextDeadlineSec == 0L || minNextDeadlineSec < res.nextDeadlineSec)) {
                minNextDeadlineSec
            } else {
                res.nextDeadlineSec
            }
            return res.copy(nextDeadlineSec = dl)
        }

        // Tier 6: Warning threshold crossed (once per threshold, ZERO backward firing)
        var bestWarnFound = false
        var bestWarnThreshold = Long.MAX_VALUE
        var bestWarnRem = Long.MAX_VALUE
        var bestWarnRuleId = ""
        var bestWarnRuleType = ""
        var bestWarnKey = ""

        for (ws in warningSources) {
            val sortedThresholds = ws.thresholds.sorted()
            for (w in sortedThresholds) {
                if (w < ws.remSec) continue
                val key = "${ws.ruleId}:$w"
                if (key in input.firedWarnings) {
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
                tier = 6,
                ruleId = bestWarnRuleId,
                ruleType = bestWarnRuleType,
                reason = "quota_warning",
                remainingSec = outRem,
                warnThresholdSec = bestWarnThreshold,
                warnKey = bestWarnKey,
                nextDeadlineSec = minNextDeadlineSec,
            )
        }

        // Tier 7: Default ALLOW
        return EvalResult(
            decision = Decision.ALLOW,
            tier = 7,
            reason = "allowed",
            remainingSec = outRem,
            nextDeadlineSec = minNextDeadlineSec,
        )
    }

    /**
     * Computes effective daily quota limit in seconds for UI progress bars, mirroring `repo.go`.
     */
    fun computeEffectiveDailyLimitSec(
        packageId: String,
        anchorDate: LocalDate = LocalDate.now(),
        bundle: PolicyBundle,
        appGroups: Map<String, List<String>> = emptyMap(),
        extraSystemWhitelist: Set<String> = emptySet(),
    ): Long? {
        val pkg = packageId.trim()
        if (pkg.isEmpty() || pkg in DEFAULT_SYSTEM_MANDATORY_WHITELIST || pkg in extraSystemWhitelist) {
            return null
        }
        val dateStr = anchorDate.format(DATE_FMT)
        val todayISO = anchorDate.dayOfWeek.value
        val isWeekend = anchorDate.dayOfWeek == DayOfWeek.SATURDAY || anchorDate.dayOfWeek == DayOfWeek.SUNDAY
        val extGroups = extractExtensionAppGroups(bundle)

        var hasAllDayAllow = false
        var maxAllowPriority = Int.MIN_VALUE
        var hasAllDayBlock = false
        var maxBlockPriority = Int.MIN_VALUE

        for (rule in bundle.rules) {
            if (rule.moduleId != MODULE_ID_APP_USAGE || !rule.enabled) continue
            when (rule.ruleType) {
                RuleTypes.ALLOWLIST -> {
                    val parsed = runCatching { parseAllowlist(rule.payload) }.getOrNull() ?: continue
                    if (!parsed.bypassQuotas || parsed.schedule.hasTimeWindow) continue
                    if (!isDateAndWeekdayActive(parsed.dateRange, parsed.schedule.daysOfWeek, dateStr, todayISO)) continue
                    if (matchesTarget(parsed.target, pkg, appGroups, extGroups)) {
                        if (!hasAllDayAllow || rule.priority > maxAllowPriority) {
                            hasAllDayAllow = true
                            maxAllowPriority = rule.priority
                        }
                    }
                }
                RuleTypes.BLOCKLIST -> {
                    val parsed = runCatching { parseBlocklist(rule.payload) }.getOrNull() ?: continue
                    if (parsed.schedule.hasTimeWindow) continue
                    if (!isDateAndWeekdayActive(parsed.dateRange, parsed.schedule.daysOfWeek, dateStr, todayISO)) continue
                    if (matchesTarget(parsed.target, pkg, appGroups, extGroups)) {
                        if (!hasAllDayBlock || rule.priority > maxBlockPriority) {
                            hasAllDayBlock = true
                            maxBlockPriority = rule.priority
                        }
                    }
                }
            }
        }
        if (hasAllDayAllow && (!hasAllDayBlock || maxAllowPriority > maxBlockPriority)) {
            return null
        }

        var minLimit: Long? = null
        for (rule in bundle.rules) {
            if (rule.moduleId != MODULE_ID_APP_USAGE || !rule.enabled || rule.ruleType != RuleTypes.DAILY_QUOTA) continue
            val parsed = runCatching { parseDailyQuota(rule.payload) }.getOrNull() ?: continue
            if (!isDateAndWeekdayActive(parsed.dateRange, parsed.daysOfWeek, dateStr, todayISO)) continue
            if (!matchesTarget(parsed.target, pkg, appGroups, extGroups)) continue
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
            val target = runCatching { parseRuleTarget(rule.payload) }.getOrNull() ?: continue
            if (target.type == TargetType.APP_GROUP) return true
        }
        for (grant in bundle.activeGrants) {
            if (grant.moduleId != MODULE_ID_APP_USAGE) continue
            val obj = grant.payload as? JsonObject ?: continue
            val shGroup = (obj["app_group_id"] as? JsonPrimitive)?.takeIf { it.isString }?.content?.trim()
            if (!shGroup.isNullOrEmpty()) return true
            if (obj["target"] != null || obj["target_type"] != null) {
                val target = runCatching { parseRuleTarget(obj) }.getOrNull() ?: continue
                if (target.type == TargetType.APP_GROUP) return true
            }
        }
        return false
    }
}
