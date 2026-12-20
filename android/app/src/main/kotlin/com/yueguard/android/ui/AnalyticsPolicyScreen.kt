package com.yueguard.android.ui

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Search
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.AssistChip
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.InputChip
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.yueguard.android.engine.PolicyEvaluator
import com.yueguard.android.engine.QuotaMode
import com.yueguard.android.engine.RuleTypes
import com.yueguard.android.engine.TargetType
import com.yueguard.android.net.CreatePolicyRuleRequest
import com.yueguard.android.net.InstalledAppDto
import com.yueguard.android.net.MODULE_ID_APP_USAGE
import com.yueguard.android.net.PolicyRule
import com.yueguard.android.net.UpdatePolicyRuleRequest
import java.time.LocalDate
import java.util.Locale
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.longOrNull
import kotlinx.serialization.json.put

private val WEEKDAY_OPTIONS: List<Pair<Int, String>> = listOf(
    1 to "一",
    2 to "二",
    3 to "三",
    4 to "四",
    5 to "五",
    6 to "六",
    7 to "日",
)

private val ALL_DAYS: List<Int> = listOf(1, 2, 3, 4, 5, 6, 7)

private val EDITOR_STEP_TITLES: List<String> = listOf(
    "规则类型",
    "作用对象",
    "规则参数",
    "生效时间",
    "优先级",
)

private data class PriorityListItem(
    val id: String,
    val ruleType: String,
    val title: String,
    val meta: String,
    val enabled: Boolean,
    val isCurrent: Boolean,
)

@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
fun PolicyRuleEditorScreen(
    initialRule: PolicyRule?,
    existingRules: List<PolicyRule>,
    installedApps: List<InstalledAppDto>,
    resolveAppName: (String) -> String,
    onClose: () -> Unit,
    onCreate: (CreatePolicyRuleRequest, List<String>) -> Unit,
    onUpdate: (String, UpdatePolicyRuleRequest, List<String>) -> Unit,
    onDelete: (String) -> Unit,
) {
    val isEditing = initialRule != null
    val initialPayload = initialRule?.payload
    val initialTarget = remember(initialRule) {
        initialPayload?.let { runCatching { PolicyEvaluator.parseRuleTarget(it) }.getOrNull() }
    }
    val initialTimeWindow = remember(initialRule) {
        initialPayload?.let { runCatching { PolicyEvaluator.parseOptionalTimeWindow(it) }.getOrNull() }
    }
    val initialDateRange = remember(initialRule) {
        initialPayload?.let { runCatching { PolicyEvaluator.parseEffectiveDateRange(it) }.getOrNull() }
    }
    val preservedAppGroupTarget = remember(initialRule) {
        initialTarget?.takeIf { it.type == TargetType.APP_GROUP }
    }
    val preservedWarnThresholds = remember(initialRule) {
        initialPayload?.get("warn_thresholds_sec") as? JsonArray
    }

    var currentStep by remember(initialRule) { mutableIntStateOf(0) }
    var validationError by remember { mutableStateOf<String?>(null) }
    var confirmDelete by remember(initialRule) { mutableStateOf(false) }

    // Step 0: 类型与名称
    var ruleType by remember(initialRule) {
        mutableStateOf(
            initialRule?.ruleType?.takeIf {
                it in setOf(RuleTypes.BLOCKLIST, RuleTypes.ALLOWLIST, RuleTypes.DAILY_QUOTA, RuleTypes.SESSION_LIMIT)
            } ?: RuleTypes.BLOCKLIST,
        )
    }
    var ruleLabel by remember(initialRule) {
        val lbl = (initialPayload?.get("label") as? JsonPrimitive)?.contentOrNull?.trim().orEmpty()
        val rsn = (initialPayload?.get("reason") as? JsonPrimitive)?.contentOrNull?.trim().orEmpty()
        mutableStateOf(lbl.ifEmpty { rsn })
    }

    // Step 1: 作用对象（仅从已装应用多选；编辑已有应用分组时可保留原分组）
    var keepLegacyAppGroup by remember(initialRule) {
        mutableStateOf(preservedAppGroupTarget != null)
    }
    var selectedPackages by remember(initialRule) {
        mutableStateOf(
            when (initialTarget?.type) {
                TargetType.PACKAGES -> initialTarget.packages
                TargetType.PACKAGE -> listOf(initialTarget.value)
                TargetType.APP_GROUP -> initialTarget.packages
                else -> emptyList()
            },
        )
    }
    var appSearchQuery by remember { mutableStateOf("") }
    var showSystemApps by remember { mutableStateOf(false) }

    // Step 2: 规则参数
    var useTimeWindow by remember(initialRule) {
        mutableStateOf(initialTimeWindow?.hasTimeWindow ?: false)
    }
    var startTime by remember(initialRule) {
        mutableStateOf(initialTimeWindow?.startLocalTime?.ifBlank { "22:00" } ?: "22:00")
    }
    var endTime by remember(initialRule) {
        mutableStateOf(initialTimeWindow?.endLocalTime?.ifBlank { "07:00" } ?: "07:00")
    }
    var bypassQuotas by remember(initialRule) {
        mutableStateOf((initialPayload?.get("bypass_quotas") as? JsonPrimitive)?.contentOrNull != "false")
    }
    var quotaMode by remember(initialRule) {
        mutableStateOf(
            if ((initialPayload?.get("quota_mode") as? JsonPrimitive)?.contentOrNull == QuotaMode.PER_APP.wireValue) {
                QuotaMode.PER_APP
            } else {
                QuotaMode.SHARED
            },
        )
    }
    val secToMinStr: (Long) -> String = { sec ->
        if (sec % 60L == 0L) {
            (sec / 60L).toString()
        } else {
            String.format(Locale.US, "%.2f", sec / 60.0).trimEnd('0').trimEnd('.')
        }
    }
    var weekdayMin by remember(initialRule) {
        val rawWd = (initialPayload?.get("weekday_limit_sec") as? JsonPrimitive)?.longOrNull
        val rawWe = (initialPayload?.get("weekend_limit_sec") as? JsonPrimitive)?.longOrNull
        val fallback = (initialPayload?.get("daily_limit_sec") as? JsonPrimitive)?.longOrNull
            ?: (initialPayload?.get("limit_sec") as? JsonPrimitive)?.longOrNull
        val sec = rawWd ?: rawWe ?: fallback ?: 3600L
        mutableStateOf(secToMinStr(sec))
    }
    var weekendMin by remember(initialRule) {
        val rawWd = (initialPayload?.get("weekday_limit_sec") as? JsonPrimitive)?.longOrNull
        val rawWe = (initialPayload?.get("weekend_limit_sec") as? JsonPrimitive)?.longOrNull
        val fallback = (initialPayload?.get("daily_limit_sec") as? JsonPrimitive)?.longOrNull
            ?: (initialPayload?.get("limit_sec") as? JsonPrimitive)?.longOrNull
        val sec = rawWe ?: rawWd ?: fallback ?: 5400L
        mutableStateOf(secToMinStr(sec))
    }
    var maxSessionMin by remember(initialRule) {
        val sec = (initialPayload?.get("max_continuous_sec") as? JsonPrimitive)?.longOrNull ?: 1800L
        mutableStateOf(secToMinStr(sec))
    }
    var cooldownMin by remember(initialRule) {
        val sec = (initialPayload?.get("cooldown_sec") as? JsonPrimitive)?.longOrNull ?: 600L
        mutableStateOf(secToMinStr(sec))
    }
    var action by remember(initialRule) {
        mutableStateOf(
            (initialPayload?.get("action") as? JsonPrimitive)?.contentOrNull?.lowercase()
                ?.takeIf { it in setOf("hard_block", "soft_block", "warn") }
                ?: "hard_block",
        )
    }

    // Step 3: 生效时间（仅星期单选 + 临时日期范围）
    var selectedDays by remember(initialRule) {
        mutableStateOf(initialTimeWindow?.daysOfWeek?.ifEmpty { ALL_DAYS } ?: ALL_DAYS)
    }
    var isTemporary by remember(initialRule) {
        mutableStateOf(initialDateRange?.isTemporary ?: false)
    }
    var effectiveFrom by remember(initialRule) {
        mutableStateOf(initialDateRange?.effectiveFrom.orEmpty())
    }
    var effectiveTo by remember(initialRule) {
        mutableStateOf(initialDateRange?.effectiveTo.orEmpty())
    }

    // Step 4: 优先级拖拽排序
    val currentRuleId = initialRule?.canonicalId ?: NEW_RULE_PLACEHOLDER_ID
    var orderedRuleIds by remember(initialRule, existingRules) {
        val baseIds = existingRules.map { it.canonicalId }
        val initialOrder = if (isEditing && baseIds.contains(currentRuleId)) {
            baseIds
        } else {
            listOf(currentRuleId) + baseIds.filterNot { it == currentRuleId }
        }
        mutableStateOf(initialOrder)
    }

    BackHandler {
        if (currentStep > 0) {
            validationError = null
            currentStep--
        } else {
            onClose()
        }
    }

    fun buildTargetObject(): JsonObject? {
        if (keepLegacyAppGroup && preservedAppGroupTarget != null) {
            return buildJsonObject {
                put("type", "app_group")
                put("value", preservedAppGroupTarget.value)
                if (preservedAppGroupTarget.packages.isNotEmpty()) {
                    put("packages", JsonArray(preservedAppGroupTarget.packages.map { JsonPrimitive(it) }))
                }
            }
        }
        val pkgs = selectedPackages.map { it.trim() }.filter { it.isNotEmpty() }.distinct()
        if (pkgs.isEmpty()) {
            validationError = "请至少选择一个应用"
            return null
        }
        return buildJsonObject {
            put("type", "packages")
            put("packages", JsonArray(pkgs.map { JsonPrimitive(it) }))
        }
    }

    fun validateStep(step: Int): Boolean {
        validationError = null
        return when (step) {
            0 -> true
            1 -> buildTargetObject() != null
            2 -> when (ruleType) {
                RuleTypes.ALLOWLIST, RuleTypes.BLOCKLIST -> {
                    if (useTimeWindow) {
                        val parsedStart = runCatching { PolicyEvaluator.parseHHMM(startTime.trim(), allow24 = false) }.getOrNull()
                        val parsedEnd = runCatching { PolicyEvaluator.parseHHMM(endTime.trim(), allow24 = true) }.getOrNull()
                        if (parsedStart == null || parsedEnd == null) {
                            validationError = "时间格式须为 HH:MM"
                            false
                        } else if (parsedStart == parsedEnd) {
                            validationError = "开始和结束时间不能相同"
                            false
                        } else {
                            true
                        }
                    } else {
                        true
                    }
                }
                RuleTypes.DAILY_QUOTA -> {
                    val wdSec = Math.round((weekdayMin.toDoubleOrNull() ?: 0.0) * 60.0)
                    val weSec = Math.round((weekendMin.toDoubleOrNull() ?: 0.0) * 60.0)
                    if (wdSec !in 0L..86_400L || weSec !in 0L..86_400L || (wdSec == 0L && weSec == 0L)) {
                        validationError = "请填写有效限额（1 ~ 1440 分钟）"
                        false
                    } else {
                        true
                    }
                }
                else -> {
                    val maxSec = Math.round((maxSessionMin.toDoubleOrNull() ?: 0.0) * 60.0)
                    val cdSec = Math.round((cooldownMin.toDoubleOrNull() ?: 0.0) * 60.0)
                    if (maxSec !in 60L..86_400L) {
                        validationError = "单次上限须在 1 ~ 1440 分钟之间"
                        false
                    } else if (cdSec !in 0L..86_400L) {
                        validationError = "休息间隔须在 0 ~ 1440 分钟之间"
                        false
                    } else {
                        true
                    }
                }
            }
            3 -> {
                if (selectedDays.isEmpty()) {
                    validationError = "请至少选择一个星期"
                    return false
                }
                if (isTemporary) {
                    val effFrom = effectiveFrom.trim()
                    val effTo = effectiveTo.trim()
                    if (effFrom.isEmpty() && effTo.isEmpty()) {
                        validationError = "请填写开始或结束日期"
                        return false
                    }
                    if (effFrom.isNotEmpty() && runCatching { LocalDate.parse(effFrom) }.isFailure) {
                        validationError = "开始日期格式须为 YYYY-MM-DD"
                        return false
                    }
                    if (effTo.isNotEmpty() && runCatching { LocalDate.parse(effTo) }.isFailure) {
                        validationError = "结束日期格式须为 YYYY-MM-DD"
                        return false
                    }
                    if (effFrom.isNotEmpty() && effTo.isNotEmpty() && effFrom > effTo) {
                        validationError = "开始日期不能晚于结束日期"
                        return false
                    }
                }
                true
            }
            else -> true
        }
    }

    fun buildPayloadOrJumpToInvalidStep(): JsonObject? {
        for (s in 0..3) {
            if (!validateStep(s)) {
                currentStep = s
                return null
            }
        }
        val targetObj = buildTargetObject() ?: run {
            currentStep = 1
            return null
        }
        val effFrom = if (isTemporary) effectiveFrom.trim() else ""
        val effTo = if (isTemporary) effectiveTo.trim() else ""

        return when (ruleType) {
            RuleTypes.ALLOWLIST, RuleTypes.BLOCKLIST -> buildJsonObject {
                put("target", targetObj)
                put("days_of_week", JsonArray(selectedDays.sorted().map { JsonPrimitive(it) }))
                if (useTimeWindow) {
                    put("start_local_time", startTime.trim())
                    put("end_local_time", endTime.trim())
                }
                if (effFrom.isNotEmpty()) put("effective_from", effFrom)
                if (effTo.isNotEmpty()) put("effective_to", effTo)
                if (ruleLabel.trim().isNotEmpty()) put("label", ruleLabel.trim())
                if (ruleType == RuleTypes.ALLOWLIST) {
                    put("bypass_quotas", bypassQuotas)
                } else {
                    put("action", if (action == "soft_block") "soft_block" else "hard_block")
                }
            }
            RuleTypes.DAILY_QUOTA -> {
                val wdSec = Math.round((weekdayMin.toDoubleOrNull() ?: 0.0) * 60.0)
                val weSec = Math.round((weekendMin.toDoubleOrNull() ?: 0.0) * 60.0)
                val warnArr = preservedWarnThresholds
                    ?: if (isEditing) null else JsonArray(listOf(JsonPrimitive(300), JsonPrimitive(60)))
                buildJsonObject {
                    put("target", targetObj)
                    put("quota_mode", quotaMode.wireValue)
                    put("days_of_week", JsonArray(selectedDays.sorted().map { JsonPrimitive(it) }))
                    if (effFrom.isNotEmpty()) put("effective_from", effFrom)
                    if (effTo.isNotEmpty()) put("effective_to", effTo)
                    if (ruleLabel.trim().isNotEmpty()) put("label", ruleLabel.trim())
                    put("weekday_limit_sec", wdSec)
                    put("weekend_limit_sec", weSec)
                    if (warnArr != null) put("warn_thresholds_sec", warnArr)
                    put("action", action)
                }
            }
            else -> {
                val maxSec = Math.round((maxSessionMin.toDoubleOrNull() ?: 0.0) * 60.0)
                val cdSec = Math.round((cooldownMin.toDoubleOrNull() ?: 0.0) * 60.0)
                buildJsonObject {
                    put("target", targetObj)
                    put("days_of_week", JsonArray(selectedDays.sorted().map { JsonPrimitive(it) }))
                    if (effFrom.isNotEmpty()) put("effective_from", effFrom)
                    if (effTo.isNotEmpty()) put("effective_to", effTo)
                    if (ruleLabel.trim().isNotEmpty()) put("label", ruleLabel.trim())
                    put("max_continuous_sec", maxSec)
                    put("cooldown_sec", cdSec)
                    if (preservedWarnThresholds != null) put("warn_thresholds_sec", preservedWarnThresholds)
                    put("action", action)
                }
            }
        }
    }

    fun submitRule() {
        val payload = buildPayloadOrJumpToInvalidStep() ?: return
        val priorities = computeDescendingPriorities(orderedRuleIds.size)
        val idx = orderedRuleIds.indexOf(currentRuleId).coerceAtLeast(0)
        val assignedPriority = priorities.getOrElse(idx) { 100 }
        if (initialRule != null) {
            onUpdate(
                initialRule.canonicalId,
                UpdatePolicyRuleRequest(
                    moduleId = MODULE_ID_APP_USAGE,
                    ruleType = ruleType,
                    schemaVersion = 1,
                    enabled = initialRule.enabled,
                    priority = assignedPriority,
                    payload = payload,
                ),
                orderedRuleIds,
            )
        } else {
            onCreate(
                CreatePolicyRuleRequest(
                    moduleId = MODULE_ID_APP_USAGE,
                    ruleType = ruleType,
                    schemaVersion = 1,
                    enabled = true,
                    priority = assignedPriority,
                    payload = payload,
                ),
                orderedRuleIds,
            )
        }
    }

    val currentPreviewPair = remember(
        ruleLabel,
        ruleType,
        selectedPackages,
        keepLegacyAppGroup,
        preservedAppGroupTarget,
        useTimeWindow,
        startTime,
        endTime,
        selectedDays,
        bypassQuotas,
        quotaMode,
        weekdayMin,
        weekendMin,
        maxSessionMin,
        cooldownMin,
        action,
    ) {
        val targetLabel = if (keepLegacyAppGroup && preservedAppGroupTarget != null) {
            "分组 ${preservedAppGroupTarget.value}"
        } else if (selectedPackages.isEmpty()) {
            "未选择应用"
        } else {
            val names = selectedPackages.take(2).map(resolveAppName)
            if (selectedPackages.size > 2) "${names.joinToString("、")} 等${selectedPackages.size}个" else names.joinToString("、")
        }
        val title = ruleLabel.trim().ifEmpty { targetLabel }
        val targetPrefix = if (ruleLabel.trim().isNotEmpty()) "$targetLabel · " else ""
        val meta = when (ruleType) {
            RuleTypes.ALLOWLIST, RuleTypes.BLOCKLIST -> {
                val timePart = if (useTimeWindow) "$startTime–$endTime" else "全天"
                "$targetPrefix$timePart"
            }
            RuleTypes.DAILY_QUOTA -> "$targetPrefix${weekdayMin}/${weekendMin}分"
            else -> "${targetPrefix}单次 ${maxSessionMin}分"
        }
        title to meta
    }

    val existingById = remember(existingRules) {
        existingRules.associateBy { it.canonicalId }
    }
    val priorityItems = remember(orderedRuleIds, existingById, ruleType, currentPreviewPair, initialRule) {
        orderedRuleIds.map { id ->
            if (id == currentRuleId) {
                PriorityListItem(
                    id = id,
                    ruleType = ruleType,
                    title = currentPreviewPair.first,
                    meta = currentPreviewPair.second,
                    enabled = initialRule?.enabled ?: true,
                    isCurrent = true,
                )
            } else {
                val existing = existingById[id]
                val (t, m) = existing?.let { formatRuleTitleAndMeta(it, resolveAppName) } ?: ("" to "")
                PriorityListItem(
                    id = id,
                    ruleType = existing?.ruleType ?: RuleTypes.BLOCKLIST,
                    title = t,
                    meta = m,
                    enabled = existing?.enabled ?: true,
                    isCurrent = false,
                )
            }
        }
    }

    val totalSteps = EDITOR_STEP_TITLES.size
    val isLastStep = currentStep == totalSteps - 1

    Scaffold(
        topBar = {
            TopAppBar(
                navigationIcon = {
                    IconButton(
                        onClick = {
                            if (currentStep > 0) {
                                validationError = null
                                currentStep--
                            } else {
                                onClose()
                            }
                        },
                    ) {
                        Icon(
                            imageVector = if (currentStep > 0) {
                                Icons.AutoMirrored.Filled.ArrowBack
                            } else {
                                Icons.Filled.Close
                            },
                            contentDescription = if (currentStep > 0) "上一步" else "关闭",
                        )
                    }
                },
                title = {
                    Column {
                        Text(
                            text = if (isEditing) "编辑规则" else "添加规则",
                            style = MaterialTheme.typography.titleLarge,
                        )
                        Text(
                            text = "${currentStep + 1}/$totalSteps · ${EDITOR_STEP_TITLES[currentStep]}",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                },
                actions = {
                    if (isEditing && initialRule != null) {
                        IconButton(onClick = { confirmDelete = true }) {
                            Icon(
                                imageVector = Icons.Filled.Delete,
                                contentDescription = "删除规则",
                                tint = MaterialTheme.colorScheme.error,
                            )
                        }
                        TextButton(onClick = { submitRule() }) {
                            Text("保存")
                        }
                    }
                },
            )
        },
        bottomBar = {
            Surface(
                color = MaterialTheme.colorScheme.surfaceContainerLow,
                tonalElevation = 2.dp,
            ) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 16.dp, vertical = 12.dp),
                    horizontalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    if (currentStep > 0) {
                        OutlinedButton(
                            onClick = {
                                validationError = null
                                currentStep--
                            },
                            modifier = Modifier.weight(1f),
                        ) {
                            Text("上一步")
                        }
                    } else {
                        OutlinedButton(
                            onClick = onClose,
                            modifier = Modifier.weight(1f),
                        ) {
                            Text("取消")
                        }
                    }

                    Button(
                        onClick = {
                            if (isLastStep) {
                                submitRule()
                            } else if (validateStep(currentStep)) {
                                currentStep++
                            }
                        },
                        modifier = Modifier.weight(1f),
                    ) {
                        Text(
                            when {
                                isLastStep && isEditing -> "保存修改"
                                isLastStep -> "创建规则"
                                else -> "下一步"
                            },
                        )
                    }
                }
            }
        },
    ) { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding),
        ) {
            LinearProgressIndicator(
                progress = { (currentStep + 1).toFloat() / totalSteps.toFloat() },
                modifier = Modifier.fillMaxWidth(),
            )

            if (isEditing) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .horizontalScroll(rememberScrollState())
                        .padding(horizontal = 16.dp, vertical = 8.dp),
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    EDITOR_STEP_TITLES.forEachIndexed { idx, title ->
                        FilterChip(
                            selected = currentStep == idx,
                            onClick = {
                                validationError = null
                                currentStep = idx
                            },
                            label = { Text(title) },
                        )
                    }
                }
            }

            if (!validationError.isNullOrBlank()) {
                Surface(
                    color = MaterialTheme.colorScheme.errorContainer,
                    shape = MaterialTheme.shapes.small,
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 16.dp, vertical = 8.dp),
                ) {
                    Text(
                        text = validationError!!,
                        color = MaterialTheme.colorScheme.onErrorContainer,
                        style = MaterialTheme.typography.bodySmall,
                        modifier = Modifier.padding(12.dp),
                    )
                }
            }

            Box(modifier = Modifier.weight(1f)) {
                when (currentStep) {
                    0 -> RuleTypeStep(
                        ruleType = ruleType,
                        ruleLabel = ruleLabel,
                        onRuleTypeChange = { next ->
                            ruleType = next
                            if (next == RuleTypes.BLOCKLIST && action == "warn") {
                                action = "hard_block"
                            }
                        },
                        onRuleLabelChange = { ruleLabel = it },
                    )
                    1 -> RuleTargetStep(
                        installedApps = installedApps,
                        selectedPackages = selectedPackages,
                        searchQuery = appSearchQuery,
                        showSystemApps = showSystemApps,
                        legacyAppGroupName = if (keepLegacyAppGroup) preservedAppGroupTarget?.value else null,
                        hasLegacyAppGroup = preservedAppGroupTarget != null,
                        resolveAppName = resolveAppName,
                        onSearchQueryChange = { appSearchQuery = it },
                        onToggleShowSystem = { showSystemApps = it },
                        onTogglePackage = { pkg ->
                            keepLegacyAppGroup = false
                            selectedPackages = if (pkg in selectedPackages) {
                                selectedPackages.filterNot { it == pkg }
                            } else {
                                selectedPackages + pkg
                            }
                        },
                        onSelectAllFiltered = { pkgs ->
                            keepLegacyAppGroup = false
                            selectedPackages = (selectedPackages + pkgs).distinct()
                        },
                        onClearSelected = {
                            keepLegacyAppGroup = false
                            selectedPackages = emptyList()
                        },
                        onRestoreLegacyGroup = {
                            keepLegacyAppGroup = true
                        },
                    )
                    2 -> RuleParamsStep(
                        ruleType = ruleType,
                        useTimeWindow = useTimeWindow,
                        startTime = startTime,
                        endTime = endTime,
                        bypassQuotas = bypassQuotas,
                        quotaMode = quotaMode,
                        weekdayMin = weekdayMin,
                        weekendMin = weekendMin,
                        maxSessionMin = maxSessionMin,
                        cooldownMin = cooldownMin,
                        action = action,
                        onUseTimeWindowChange = { useTimeWindow = it },
                        onStartTimeChange = { startTime = it },
                        onEndTimeChange = { endTime = it },
                        onBypassQuotasChange = { bypassQuotas = it },
                        onQuotaModeChange = { quotaMode = it },
                        onWeekdayMinChange = { weekdayMin = it.filter(Char::isDigit) },
                        onWeekendMinChange = { weekendMin = it.filter(Char::isDigit) },
                        onMaxSessionMinChange = { maxSessionMin = it.filter(Char::isDigit) },
                        onCooldownMinChange = { cooldownMin = it.filter(Char::isDigit) },
                        onActionChange = { action = it },
                    )
                    3 -> RuleScheduleStep(
                        selectedDays = selectedDays,
                        isTemporary = isTemporary,
                        effectiveFrom = effectiveFrom,
                        effectiveTo = effectiveTo,
                        onToggleDay = { iso ->
                            selectedDays = if (iso in selectedDays) {
                                selectedDays.filterNot { it == iso }
                            } else {
                                (selectedDays + iso).sorted()
                            }
                        },
                        onToggleTemporary = { checked ->
                            isTemporary = checked
                            if (checked && effectiveFrom.isBlank() && effectiveTo.isBlank()) {
                                val today = LocalDate.now().toString()
                                effectiveFrom = today
                                effectiveTo = today
                            }
                        },
                        onEffectiveFromChange = { effectiveFrom = it },
                        onEffectiveToChange = { effectiveTo = it },
                    )
                    else -> RulePriorityStep(
                        items = priorityItems,
                        onReorder = { reordered ->
                            orderedRuleIds = reordered.map { it.id }
                        },
                    )
                }
            }
        }
    }

    if (confirmDelete && initialRule != null) {
        AlertDialog(
            onDismissRequest = { confirmDelete = false },
            title = { Text("确认删除规则？") },
            text = { Text(currentPreviewPair.first) },
            confirmButton = {
                Button(
                    colors = ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.error),
                    onClick = {
                        confirmDelete = false
                        onDelete(initialRule.canonicalId)
                    },
                ) {
                    Text("删除")
                }
            },
            dismissButton = {
                TextButton(onClick = { confirmDelete = false }) {
                    Text("取消")
                }
            },
        )
    }
}

@Composable
private fun RuleTypeStep(
    ruleType: String,
    ruleLabel: String,
    onRuleTypeChange: (String) -> Unit,
    onRuleLabelChange: (String) -> Unit,
) {
    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp),
    ) {
        Text("规则类型", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
        Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
            listOf(
                RuleTypes.BLOCKLIST to "黑名单",
                RuleTypes.ALLOWLIST to "白名单",
                RuleTypes.DAILY_QUOTA to "每日限额",
                RuleTypes.SESSION_LIMIT to "单次时长",
            ).forEach { (type, label) ->
                val selected = ruleType == type
                Surface(
                    onClick = { onRuleTypeChange(type) },
                    modifier = Modifier.fillMaxWidth(),
                    shape = MaterialTheme.shapes.medium,
                    color = if (selected) {
                        MaterialTheme.colorScheme.primaryContainer
                    } else {
                        MaterialTheme.colorScheme.surfaceContainer
                    },
                    border = if (selected) {
                        BorderStroke(1.5.dp, MaterialTheme.colorScheme.primary)
                    } else {
                        null
                    },
                ) {
                    Text(
                        text = label,
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Normal,
                        color = if (selected) {
                            MaterialTheme.colorScheme.onPrimaryContainer
                        } else {
                            MaterialTheme.colorScheme.onSurface
                        },
                        modifier = Modifier.padding(horizontal = 16.dp, vertical = 18.dp),
                    )
                }
            }
        }

        Spacer(Modifier.height(4.dp))

        OutlinedTextField(
            value = ruleLabel,
            onValueChange = onRuleLabelChange,
            label = { Text("规则名称（选填）") },
            singleLine = true,
            modifier = Modifier.fillMaxWidth(),
        )
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun RuleTargetStep(
    installedApps: List<InstalledAppDto>,
    selectedPackages: List<String>,
    searchQuery: String,
    showSystemApps: Boolean,
    legacyAppGroupName: String?,
    hasLegacyAppGroup: Boolean,
    resolveAppName: (String) -> String,
    onSearchQueryChange: (String) -> Unit,
    onToggleShowSystem: (Boolean) -> Unit,
    onTogglePackage: (String) -> Unit,
    onSelectAllFiltered: (List<String>) -> Unit,
    onClearSelected: () -> Unit,
    onRestoreLegacyGroup: () -> Unit,
) {
    val selectedSet = remember(selectedPackages) { selectedPackages.toSet() }
    val filteredApps = remember(installedApps, searchQuery, showSystemApps) {
        val q = searchQuery.trim().lowercase()
        installedApps
            .filter { showSystemApps || !it.isSystemApp }
            .filter {
                q.isEmpty() ||
                    it.displayName.lowercase().contains(q) ||
                    it.packageId.lowercase().contains(q)
            }
            .sortedBy { it.displayName.ifBlank { it.packageId }.lowercase() }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(horizontal = 16.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        Text(
            text = if (legacyAppGroupName != null) {
                "作用对象 · 应用分组（$legacyAppGroupName）"
            } else {
                "已选应用 (${selectedPackages.size})"
            },
            style = MaterialTheme.typography.titleMedium,
            fontWeight = FontWeight.SemiBold,
        )

        if (hasLegacyAppGroup && legacyAppGroupName == null) {
            AssistChip(
                onClick = onRestoreLegacyGroup,
                label = { Text("保留原应用分组") },
            )
        }

        if (legacyAppGroupName == null && selectedPackages.isNotEmpty()) {
            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(6.dp),
                verticalArrangement = Arrangement.spacedBy(4.dp),
            ) {
                selectedPackages.forEach { pkg ->
                    InputChip(
                        selected = true,
                        onClick = { onTogglePackage(pkg) },
                        label = { Text(resolveAppName(pkg)) },
                        trailingIcon = {
                            Icon(
                                imageVector = Icons.Filled.Close,
                                contentDescription = "移除",
                                modifier = Modifier.size(16.dp),
                            )
                        },
                    )
                }
            }
        }

        OutlinedTextField(
            value = searchQuery,
            onValueChange = onSearchQueryChange,
            placeholder = { Text("搜索应用名称或包名") },
            leadingIcon = { Icon(Icons.Filled.Search, contentDescription = null) },
            singleLine = true,
            modifier = Modifier.fillMaxWidth(),
        )

        Row(
            modifier = Modifier.horizontalScroll(rememberScrollState()),
            horizontalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            if (installedApps.any { it.isSystemApp }) {
                FilterChip(
                    selected = showSystemApps,
                    onClick = { onToggleShowSystem(!showSystemApps) },
                    label = { Text("显示系统应用") },
                )
            }
            if (filteredApps.isNotEmpty()) {
                AssistChip(
                    onClick = { onSelectAllFiltered(filteredApps.map { it.packageId }) },
                    label = { Text("全选当前") },
                )
            }
            if (selectedPackages.isNotEmpty() && legacyAppGroupName == null) {
                AssistChip(
                    onClick = onClearSelected,
                    label = { Text("清空") },
                )
            }
        }

        if (filteredApps.isEmpty()) {
            Card(
                modifier = Modifier.fillMaxWidth(),
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainerLow),
            ) {
                Text(
                    text = if (installedApps.isEmpty()) "暂无已安装应用" else "未找到匹配的应用",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.padding(16.dp),
                )
            }
        } else {
            Surface(
                modifier = Modifier
                    .fillMaxWidth()
                    .weight(1f),
                shape = MaterialTheme.shapes.medium,
                color = MaterialTheme.colorScheme.surfaceContainerLow,
            ) {
                LazyColumn(contentPadding = PaddingValues(vertical = 4.dp)) {
                    items(filteredApps, key = { it.packageId }) { app ->
                        val isSelected = legacyAppGroupName == null && app.packageId in selectedSet
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clickable { onTogglePackage(app.packageId) }
                                .padding(horizontal = 10.dp, vertical = 8.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            Checkbox(
                                checked = isSelected,
                                onCheckedChange = { onTogglePackage(app.packageId) },
                            )
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = app.displayName.ifBlank { app.packageId },
                                    style = MaterialTheme.typography.bodyMedium,
                                    fontWeight = if (isSelected) FontWeight.SemiBold else FontWeight.Normal,
                                )
                                Text(
                                    text = app.packageId,
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                        }
                        HorizontalDivider()
                    }
                }
            }
        }
    }
}

@Composable
private fun RuleParamsStep(
    ruleType: String,
    useTimeWindow: Boolean,
    startTime: String,
    endTime: String,
    bypassQuotas: Boolean,
    quotaMode: QuotaMode,
    weekdayMin: String,
    weekendMin: String,
    maxSessionMin: String,
    cooldownMin: String,
    action: String,
    onUseTimeWindowChange: (Boolean) -> Unit,
    onStartTimeChange: (String) -> Unit,
    onEndTimeChange: (String) -> Unit,
    onBypassQuotasChange: (Boolean) -> Unit,
    onQuotaModeChange: (QuotaMode) -> Unit,
    onWeekdayMinChange: (String) -> Unit,
    onWeekendMinChange: (String) -> Unit,
    onMaxSessionMinChange: (String) -> Unit,
    onCooldownMinChange: (String) -> Unit,
    onActionChange: (String) -> Unit,
) {
    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp),
    ) {
        when (ruleType) {
            RuleTypes.ALLOWLIST, RuleTypes.BLOCKLIST -> {
                Text("生效时段", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    FilterChip(
                        selected = !useTimeWindow,
                        onClick = { onUseTimeWindowChange(false) },
                        label = { Text("全天生效") },
                    )
                    FilterChip(
                        selected = useTimeWindow,
                        onClick = { onUseTimeWindowChange(true) },
                        label = { Text("指定时间段") },
                    )
                }
                if (useTimeWindow) {
                    Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                        OutlinedTextField(
                            value = startTime,
                            onValueChange = onStartTimeChange,
                            label = { Text("开始时间") },
                            placeholder = { Text("22:00") },
                            singleLine = true,
                            modifier = Modifier.weight(1f),
                        )
                        OutlinedTextField(
                            value = endTime,
                            onValueChange = onEndTimeChange,
                            label = { Text("结束时间") },
                            placeholder = { Text("07:00") },
                            singleLine = true,
                            modifier = Modifier.weight(1f),
                        )
                    }
                }

                HorizontalDivider()

                if (ruleType == RuleTypes.ALLOWLIST) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text("同时免除时长限额", style = MaterialTheme.typography.titleMedium)
                        Switch(checked = bypassQuotas, onCheckedChange = onBypassQuotasChange)
                    }
                } else {
                    Text("触发动作", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        listOf("hard_block" to "强制拦截", "soft_block" to "提醒可跳过").forEach { (act, lbl) ->
                            FilterChip(
                                selected = action == act,
                                onClick = { onActionChange(act) },
                                label = { Text(lbl) },
                            )
                        }
                    }
                }
            }
            RuleTypes.DAILY_QUOTA -> {
                Text("配额计算方式", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    FilterChip(
                        selected = quotaMode == QuotaMode.SHARED,
                        onClick = { onQuotaModeChange(QuotaMode.SHARED) },
                        label = { Text("统一配额") },
                    )
                    FilterChip(
                        selected = quotaMode == QuotaMode.PER_APP,
                        onClick = { onQuotaModeChange(QuotaMode.PER_APP) },
                        label = { Text("每个应用独立") },
                    )
                }

                Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                    OutlinedTextField(
                        value = weekdayMin,
                        onValueChange = onWeekdayMinChange,
                        label = { Text("工作日（分）") },
                        singleLine = true,
                        modifier = Modifier.weight(1f),
                    )
                    OutlinedTextField(
                        value = weekendMin,
                        onValueChange = onWeekendMinChange,
                        label = { Text("周末（分）") },
                        singleLine = true,
                        modifier = Modifier.weight(1f),
                    )
                }

                HorizontalDivider()

                Text("触发动作", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                Row(
                    modifier = Modifier.horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    listOf(
                        "hard_block" to "强制拦截",
                        "soft_block" to "提醒可跳过",
                        "warn" to "仅提醒",
                    ).forEach { (act, lbl) ->
                        FilterChip(
                            selected = action == act,
                            onClick = { onActionChange(act) },
                            label = { Text(lbl) },
                        )
                    }
                }
            }
            else -> {
                Text("时长限制", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                    OutlinedTextField(
                        value = maxSessionMin,
                        onValueChange = onMaxSessionMinChange,
                        label = { Text("单次上限（分）") },
                        singleLine = true,
                        modifier = Modifier.weight(1f),
                    )
                    OutlinedTextField(
                        value = cooldownMin,
                        onValueChange = onCooldownMinChange,
                        label = { Text("休息间隔（分）") },
                        singleLine = true,
                        modifier = Modifier.weight(1f),
                    )
                }

                HorizontalDivider()

                Text("触发动作", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                Row(
                    modifier = Modifier.horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    listOf(
                        "hard_block" to "强制拦截",
                        "soft_block" to "提醒可跳过",
                        "warn" to "仅提醒",
                    ).forEach { (act, lbl) ->
                        FilterChip(
                            selected = action == act,
                            onClick = { onActionChange(act) },
                            label = { Text(lbl) },
                        )
                    }
                }
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun RuleScheduleStep(
    selectedDays: List<Int>,
    isTemporary: Boolean,
    effectiveFrom: String,
    effectiveTo: String,
    onToggleDay: (Int) -> Unit,
    onToggleTemporary: (Boolean) -> Unit,
    onEffectiveFromChange: (String) -> Unit,
    onEffectiveToChange: (String) -> Unit,
) {
    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp),
    ) {
        Text("生效星期", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
        FlowRow(
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            WEEKDAY_OPTIONS.forEach { (iso, lbl) ->
                FilterChip(
                    selected = iso in selectedDays,
                    onClick = { onToggleDay(iso) },
                    label = { Text("周$lbl") },
                )
            }
        }

        HorizontalDivider()

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text("临时规则", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
            Switch(checked = isTemporary, onCheckedChange = onToggleTemporary)
        }

        if (isTemporary) {
            Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                OutlinedTextField(
                    value = effectiveFrom,
                    onValueChange = onEffectiveFromChange,
                    label = { Text("开始日期") },
                    placeholder = { Text("2026-12-20") },
                    singleLine = true,
                    modifier = Modifier.weight(1f),
                )
                OutlinedTextField(
                    value = effectiveTo,
                    onValueChange = onEffectiveToChange,
                    label = { Text("结束日期") },
                    placeholder = { Text("2026-12-25") },
                    singleLine = true,
                    modifier = Modifier.weight(1f),
                )
            }
        }
    }
}

@Composable
private fun RulePriorityStep(
    items: List<PriorityListItem>,
    onReorder: (List<PriorityListItem>) -> Unit,
) {
    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Text("拖拽调整优先级", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)

        DraggableReorderableColumn(
            items = items,
            keyOf = { it.id },
            dragEnabled = items.size > 1,
            itemSpacing = 10.dp,
            onReorderCommit = onReorder,
        ) { item, isDragging, dragHandleModifier ->
            val (badgeBg, badgeFg) = when (item.ruleType) {
                RuleTypes.ALLOWLIST -> MaterialTheme.colorScheme.primaryContainer to MaterialTheme.colorScheme.onPrimaryContainer
                RuleTypes.BLOCKLIST -> MaterialTheme.colorScheme.errorContainer to MaterialTheme.colorScheme.onErrorContainer
                RuleTypes.DAILY_QUOTA -> MaterialTheme.colorScheme.secondaryContainer to MaterialTheme.colorScheme.onSecondaryContainer
                else -> MaterialTheme.colorScheme.tertiaryContainer to MaterialTheme.colorScheme.onTertiaryContainer
            }
            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = MaterialTheme.shapes.medium,
                color = when {
                    isDragging -> MaterialTheme.colorScheme.surfaceContainerHighest
                    item.isCurrent -> MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.45f)
                    else -> MaterialTheme.colorScheme.surfaceContainer
                },
                border = if (item.isCurrent) {
                    BorderStroke(1.5.dp, MaterialTheme.colorScheme.primary)
                } else {
                    null
                },
            ) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(start = if (items.size > 1) 4.dp else 12.dp, end = 12.dp, top = 8.dp, bottom = 8.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    if (items.size > 1) {
                        DragGripHandle(modifier = dragHandleModifier)
                    }
                    Column(
                        modifier = Modifier.weight(1f),
                        verticalArrangement = Arrangement.spacedBy(3.dp),
                    ) {
                        Row(
                            horizontalArrangement = Arrangement.spacedBy(6.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Surface(color = badgeBg, shape = MaterialTheme.shapes.extraSmall) {
                                Text(
                                    text = formatRuleTypeLabel(item.ruleType),
                                    style = MaterialTheme.typography.labelSmall,
                                    color = badgeFg,
                                    fontWeight = FontWeight.SemiBold,
                                    modifier = Modifier.padding(horizontal = 6.dp, vertical = 1.dp),
                                )
                            }
                            Text(
                                text = item.title,
                                style = MaterialTheme.typography.bodyMedium,
                                fontWeight = if (item.isCurrent) FontWeight.SemiBold else FontWeight.Medium,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                                modifier = Modifier.weight(1f),
                            )
                            if (item.isCurrent) {
                                Surface(
                                    color = MaterialTheme.colorScheme.primary,
                                    shape = MaterialTheme.shapes.extraSmall,
                                ) {
                                    Text(
                                        text = "当前",
                                        style = MaterialTheme.typography.labelSmall,
                                        color = MaterialTheme.colorScheme.onPrimary,
                                        modifier = Modifier.padding(horizontal = 5.dp, vertical = 1.dp),
                                    )
                                }
                            } else if (!item.enabled) {
                                Text(
                                    text = "已停用",
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                        }
                        if (item.meta.isNotBlank()) {
                            Text(
                                text = item.meta,
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                        }
                    }
                }
            }
        }
    }
}
