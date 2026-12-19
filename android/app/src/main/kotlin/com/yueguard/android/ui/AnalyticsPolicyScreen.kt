package com.yueguard.android.ui

import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material.icons.filled.Search
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.AssistChip
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.ElevatedCard
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.InputChip
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.yueguard.android.engine.EffectiveDateRange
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

@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
fun AnalyticsPolicyScreen(
    uiState: AppUiState,
    viewModel: AppViewModel,
) {
    var showRuleDialog by remember { mutableStateOf(false) }
    var editingRule by remember { mutableStateOf<PolicyRule?>(null) }
    var ruleFilter by remember { mutableStateOf("all") }

    val selectedDeviceId = uiState.selectedDeviceId ?: uiState.devices.firstOrNull()?.id
    val installedApps = remember(uiState.deviceAppsByDevice, selectedDeviceId) {
        selectedDeviceId?.let { uiState.deviceAppsByDevice[it] }.orEmpty()
    }
    val allRules = remember(uiState.selectedDevicePolicy) {
        uiState.selectedDevicePolicy?.rules
            .orEmpty()
            .filter { it.moduleId == MODULE_ID_APP_USAGE }
            .sortedWith(compareByDescending<PolicyRule> { it.priority }.thenBy { it.canonicalId })
    }
    val filteredRules = remember(allRules, ruleFilter) {
        if (ruleFilter == "all") allRules else allRules.filter { it.ruleType == ruleFilter }
    }
    val todayDateStr = remember { LocalDate.now().toString() }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        // 设备选择
        if (uiState.devices.isNotEmpty()) {
            item {
                LazyRow(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    items(uiState.devices, key = { it.id }) { dev ->
                        FilterChip(
                            selected = dev.id == selectedDeviceId,
                            onClick = { viewModel.selectDevice(dev.id) },
                            label = { Text(dev.canonicalName) },
                        )
                    }
                }
            }
        }

        // 统计周期
        item {
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                listOf("daily", "weekly", "monthly").forEach { period ->
                    FilterChip(
                        selected = uiState.selectedPeriod == period,
                        onClick = { viewModel.selectSummaryPeriod(period) },
                        label = { Text("${formatPeriodLabel(period)}统计") },
                    )
                }
            }
        }

        // 使用概览
        val summary = uiState.usageSummary
        item {
            ElevatedCard(
                modifier = Modifier.fillMaxWidth(),
                colors = CardDefaults.elevatedCardColors(containerColor = MaterialTheme.colorScheme.surfaceContainerLow),
            ) {
                Column(
                    modifier = Modifier.padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    Text("使用概览", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                    if (summary == null) {
                        Text(
                            text = "请选择一台已绑定的设备查看使用情况",
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    } else {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.Bottom,
                        ) {
                            Column {
                                Text(
                                    text = formatDurationMs(summary.totalDurationMs),
                                    style = MaterialTheme.typography.headlineMedium,
                                    fontWeight = FontWeight.Bold,
                                )
                                Text(
                                    text = "${formatPeriodLabel(summary.period)}统计 · ${summary.startDate}",
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                            val deltaLabel = if (summary.deltaMs >= 0L) "多 " else "少 "
                            Text(
                                text = "较上期$deltaLabel${formatDurationMs(kotlin.math.abs(summary.deltaMs))}",
                                style = MaterialTheme.typography.labelMedium,
                                color = MaterialTheme.colorScheme.primary,
                            )
                        }
                        Spacer(Modifier.height(4.dp))
                        HourlyUsageBarChart(hourlyMs = summary.hourlyMs)
                    }
                }
            }
        }

        // 应用使用排行
        if (summary != null && summary.byApp.isNotEmpty()) {
            item {
                Text("应用使用", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
            }
            items(summary.byApp, key = { it.packageId }) { app ->
                val appLabel = app.displayName.ifBlank { uiState.resolveAppDisplayName(app.packageId, selectedDeviceId) }
                Card(
                    modifier = Modifier.fillMaxWidth(),
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
                ) {
                    Column(
                        modifier = Modifier.padding(14.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                        ) {
                            Text(appLabel, fontWeight = FontWeight.Medium)
                            Text(formatDurationMs(app.durationMs), style = MaterialTheme.typography.labelLarge)
                        }
                        if (app.dailyLimitSec != null && app.dailyLimitSec > 0L) {
                            val fraction = ((app.durationMs / 1000.0) / app.dailyLimitSec.toDouble()).toFloat().coerceIn(0f, 1f)
                            LinearProgressIndicator(
                                progress = { fraction },
                                modifier = Modifier.fillMaxWidth(),
                            )
                            Text(
                                text = "限额 ${formatDurationSec(app.dailyLimitSec)}（已用 ${app.utilizationPct.toInt()}%）",
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                    }
                }
            }
        }

        // 管控规则头部
        item {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text("管控规则", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                        Text(
                            text = "黑白名单按优先级生效（数值大优先），限额任意耗尽即拦截",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                    FilledTonalButton(
                        enabled = selectedDeviceId != null,
                        onClick = {
                            editingRule = null
                            showRuleDialog = true
                        },
                    ) {
                        Icon(Icons.Filled.Add, contentDescription = null)
                        Text("添加规则")
                    }
                }

                if (allRules.isNotEmpty()) {
                    Row(
                        modifier = Modifier.horizontalScroll(rememberScrollState()),
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        listOf(
                            "all" to "全部 (${allRules.size})",
                            RuleTypes.BLOCKLIST to "黑名单",
                            RuleTypes.ALLOWLIST to "白名单",
                            RuleTypes.DAILY_QUOTA to "每日限额",
                            RuleTypes.SESSION_LIMIT to "单次时长",
                        ).forEach { (key, lbl) ->
                            FilterChip(
                                selected = ruleFilter == key,
                                onClick = { ruleFilter = key },
                                label = { Text(lbl) },
                            )
                        }
                    }
                }
            }
        }

        if (filteredRules.isEmpty()) {
            item {
                Card(
                    modifier = Modifier.fillMaxWidth(),
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainerLow),
                ) {
                    Text(
                        text = if (allRules.isEmpty()) "暂无管控规则，点击右上角“添加规则”创建" else "该分类下暂无规则",
                        modifier = Modifier.padding(16.dp),
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
        } else {
            items(filteredRules, key = { it.canonicalId }) { rule ->
                val dateRange = remember(rule.payload) {
                    runCatching { PolicyEvaluator.parseEffectiveDateRange(rule.payload) }.getOrDefault(EffectiveDateRange())
                }
                val tempBadge = remember(dateRange, todayDateStr) {
                    formatRuleDateRangeBadge(dateRange, todayDateStr)
                }
                val (badgeBg, badgeFg) = when (rule.ruleType) {
                    RuleTypes.ALLOWLIST -> MaterialTheme.colorScheme.primaryContainer to MaterialTheme.colorScheme.onPrimaryContainer
                    RuleTypes.BLOCKLIST -> MaterialTheme.colorScheme.errorContainer to MaterialTheme.colorScheme.onErrorContainer
                    RuleTypes.DAILY_QUOTA -> MaterialTheme.colorScheme.secondaryContainer to MaterialTheme.colorScheme.onSecondaryContainer
                    else -> MaterialTheme.colorScheme.tertiaryContainer to MaterialTheme.colorScheme.onTertiaryContainer
                }

                Card(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable(enabled = selectedDeviceId != null) {
                            editingRule = rule
                            showRuleDialog = true
                        },
                    colors = CardDefaults.cardColors(
                        containerColor = if (rule.enabled) {
                            MaterialTheme.colorScheme.surfaceContainer
                        } else {
                            MaterialTheme.colorScheme.surfaceContainerLow
                        },
                    ),
                ) {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(14.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            FlowRow(
                                modifier = Modifier.weight(1f),
                                horizontalArrangement = Arrangement.spacedBy(6.dp),
                                verticalArrangement = Arrangement.spacedBy(4.dp),
                            ) {
                                Surface(
                                    color = badgeBg,
                                    shape = MaterialTheme.shapes.small,
                                ) {
                                    Text(
                                        text = formatRuleTypeLabel(rule.ruleType),
                                        style = MaterialTheme.typography.labelMedium,
                                        color = badgeFg,
                                        fontWeight = FontWeight.SemiBold,
                                        modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp),
                                    )
                                }
                                Surface(
                                    color = MaterialTheme.colorScheme.surfaceContainerHighest,
                                    shape = MaterialTheme.shapes.small,
                                ) {
                                    Text(
                                        text = "优先级 ${rule.priority}",
                                        style = MaterialTheme.typography.labelSmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                        modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp),
                                    )
                                }
                                if (tempBadge != null) {
                                    Surface(
                                        color = MaterialTheme.colorScheme.tertiaryContainer,
                                        shape = MaterialTheme.shapes.small,
                                    ) {
                                        Text(
                                            text = tempBadge,
                                            style = MaterialTheme.typography.labelSmall,
                                            color = MaterialTheme.colorScheme.onTertiaryContainer,
                                            modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp),
                                        )
                                    }
                                }
                                if (!rule.enabled) {
                                    Surface(
                                        color = MaterialTheme.colorScheme.surfaceVariant,
                                        shape = MaterialTheme.shapes.small,
                                    ) {
                                        Text(
                                            text = "已停用",
                                            style = MaterialTheme.typography.labelSmall,
                                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                                            modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp),
                                        )
                                    }
                                }
                            }

                            if (selectedDeviceId != null) {
                                Row(verticalAlignment = Alignment.CenterVertically) {
                                    Switch(
                                        checked = rule.enabled,
                                        onCheckedChange = { checked ->
                                            viewModel.togglePolicyRuleEnabled(selectedDeviceId, rule, checked)
                                        },
                                    )
                                    IconButton(
                                        onClick = {
                                            editingRule = rule
                                            showRuleDialog = true
                                        },
                                    ) {
                                        Icon(
                                            imageVector = Icons.Filled.Edit,
                                            contentDescription = "编辑规则",
                                            tint = MaterialTheme.colorScheme.primary,
                                        )
                                    }
                                    IconButton(
                                        onClick = { viewModel.deletePolicyRule(selectedDeviceId, rule.canonicalId) },
                                    ) {
                                        Icon(
                                            imageVector = Icons.Filled.Delete,
                                            contentDescription = "删除规则",
                                            tint = MaterialTheme.colorScheme.error,
                                        )
                                    }
                                }
                            }
                        }

                        Text(
                            text = formatRuleSummary(rule) { pkg ->
                                uiState.resolveAppDisplayName(pkg, selectedDeviceId)
                            },
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
            }
        }
    }

    if (showRuleDialog && selectedDeviceId != null) {
        PolicyRuleEditorDialog(
            initialRule = editingRule,
            installedApps = installedApps,
            resolveAppName = { pkg -> uiState.resolveAppDisplayName(pkg, selectedDeviceId) },
            onDismiss = {
                showRuleDialog = false
                editingRule = null
            },
            onCreate = { req ->
                showRuleDialog = false
                editingRule = null
                viewModel.createPolicyRule(selectedDeviceId, req)
            },
            onUpdate = { ruleId, req ->
                showRuleDialog = false
                editingRule = null
                viewModel.updatePolicyRule(selectedDeviceId, ruleId, req)
            },
        )
    }
}

private enum class RuleTargetScope { APPS, ALL, APP_GROUP }

@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
private fun PolicyRuleEditorDialog(
    initialRule: PolicyRule?,
    installedApps: List<InstalledAppDto>,
    resolveAppName: (String) -> String,
    onDismiss: () -> Unit,
    onCreate: (CreatePolicyRuleRequest) -> Unit,
    onUpdate: (String, UpdatePolicyRuleRequest) -> Unit,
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
    var targetScope by remember(initialRule) {
        mutableStateOf(
            when (initialTarget?.type) {
                TargetType.GLOBAL -> RuleTargetScope.ALL
                TargetType.APP_GROUP -> RuleTargetScope.APP_GROUP
                else -> RuleTargetScope.APPS
            },
        )
    }
    val preservedAppGroupTarget = remember(initialRule) {
        initialTarget?.takeIf { it.type == TargetType.APP_GROUP }
    }
    val preservedWarnThresholds = remember(initialRule) {
        initialPayload?.get("warn_thresholds_sec") as? JsonArray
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
    var manualPackageInput by remember { mutableStateOf("") }
    var showAppPicker by remember { mutableStateOf(false) }

    var priorityText by remember(initialRule) {
        mutableStateOf((initialRule?.priority ?: 100).toString())
    }
    var useTimeWindow by remember(initialRule) {
        mutableStateOf(initialTimeWindow?.hasTimeWindow ?: false)
    }
    var startTime by remember(initialRule) {
        mutableStateOf(initialTimeWindow?.startLocalTime?.ifBlank { "22:00" } ?: "22:00")
    }
    var endTime by remember(initialRule) {
        mutableStateOf(initialTimeWindow?.endLocalTime?.ifBlank { "07:00" } ?: "07:00")
    }
    var selectedDays by remember(initialRule) {
        mutableStateOf(initialTimeWindow?.daysOfWeek?.ifEmpty { ALL_DAYS } ?: ALL_DAYS)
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
            String.format(java.util.Locale.US, "%.2f", sec / 60.0).trimEnd('0').trimEnd('.')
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

    var isTemporary by remember(initialRule) {
        mutableStateOf(initialDateRange?.isTemporary ?: false)
    }
    var effectiveFrom by remember(initialRule) {
        mutableStateOf(initialDateRange?.effectiveFrom.orEmpty())
    }
    var effectiveTo by remember(initialRule) {
        mutableStateOf(initialDateRange?.effectiveTo.orEmpty())
    }
    var validationError by remember { mutableStateOf<String?>(null) }

    fun addManualPackages() {
        val parts = manualPackageInput
            .split(',', ' ', '\n', '\t')
            .map { it.trim() }
            .filter { it.isNotEmpty() }
        if (parts.isEmpty()) return
        selectedPackages = (selectedPackages + parts).distinct()
        manualPackageInput = ""
    }

    fun buildAndValidatePayload(): JsonObject? {
        validationError = null
        val targetObj = when (targetScope) {
            RuleTargetScope.ALL -> buildJsonObject {
                put("type", "global")
                put("value", "*")
            }
            RuleTargetScope.APP_GROUP -> {
                val grp = preservedAppGroupTarget
                if (grp == null) {
                    validationError = "未找到原应用分组信息。"
                    return null
                }
                buildJsonObject {
                    put("type", "app_group")
                    put("value", grp.value)
                    if (grp.packages.isNotEmpty()) {
                        put("packages", JsonArray(grp.packages.map { JsonPrimitive(it) }))
                    }
                }
            }
            RuleTargetScope.APPS -> {
                val pendingManual = manualPackageInput
                    .split(',', ' ', '\n', '\t')
                    .map { it.trim() }
                    .filter { it.isNotEmpty() }
                val pkgs = (selectedPackages.map { it.trim() }.filter { it.isNotEmpty() } + pendingManual).distinct()
                if (pendingManual.isNotEmpty()) {
                    selectedPackages = pkgs
                    manualPackageInput = ""
                }
                if (pkgs.isEmpty()) {
                    validationError = "请至少选择一个应用，或切换到“全部应用”。"
                    return null
                }
                buildJsonObject {
                    put("type", "packages")
                    put("packages", JsonArray(pkgs.map { JsonPrimitive(it) }))
                }
            }
        }

        if (selectedDays.isEmpty()) {
            validationError = "请至少选择一个生效星期。"
            return null
        }

        val effFrom = if (isTemporary) effectiveFrom.trim() else ""
        val effTo = if (isTemporary) effectiveTo.trim() else ""
        if (isTemporary) {
            if (effFrom.isEmpty() && effTo.isEmpty()) {
                validationError = "临时规则请填写开始日期或结束日期。"
                return null
            }
            if (effFrom.isNotEmpty() && runCatching { LocalDate.parse(effFrom) }.isFailure) {
                validationError = "开始日期格式须为 YYYY-MM-DD。"
                return null
            }
            if (effTo.isNotEmpty() && runCatching { LocalDate.parse(effTo) }.isFailure) {
                validationError = "结束日期格式须为 YYYY-MM-DD。"
                return null
            }
            if (effFrom.isNotEmpty() && effTo.isNotEmpty() && effFrom > effTo) {
                validationError = "开始日期不能晚于结束日期。"
                return null
            }
        }

        val payload = when (ruleType) {
            RuleTypes.ALLOWLIST, RuleTypes.BLOCKLIST -> {
                if (useTimeWindow) {
                    val s = startTime.trim()
                    val e = endTime.trim()
                    val parsedStart = runCatching { PolicyEvaluator.parseHHMM(s, allow24 = false) }.getOrNull()
                    val parsedEnd = runCatching { PolicyEvaluator.parseHHMM(e, allow24 = true) }.getOrNull()
                    if (parsedStart == null || parsedEnd == null) {
                        validationError = "时间格式须为 HH:MM（例如 22:00 和 07:00）。"
                        return null
                    }
                    if (parsedStart == parsedEnd) {
                        validationError = "开始时间和结束时间不能相同。"
                        return null
                    }
                }
                buildJsonObject {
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
            }
            RuleTypes.DAILY_QUOTA -> {
                val wdSec = Math.round((weekdayMin.toDoubleOrNull() ?: 0.0) * 60.0)
                val weSec = Math.round((weekendMin.toDoubleOrNull() ?: 0.0) * 60.0)
                if (wdSec !in 0L..86_400L || weSec !in 0L..86_400L || (wdSec == 0L && weSec == 0L)) {
                    validationError = "工作日或周末限额至少需有一项大于 0 分钟，且不超过 1440 分钟。"
                    return null
                }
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
                if (maxSec !in 60L..86_400L) {
                    validationError = "单次时长上限需在 1 ~ 1440 分钟之间。"
                    return null
                }
                if (cdSec !in 0L..86_400L) {
                    validationError = "休息间隔需在 0 ~ 1440 分钟之间。"
                    return null
                }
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
        return payload
    }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(if (isEditing) "编辑管控规则" else "添加管控规则") },
        text = {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                if (!validationError.isNullOrBlank()) {
                    Surface(
                        color = MaterialTheme.colorScheme.errorContainer,
                        shape = MaterialTheme.shapes.small,
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text(
                            text = validationError!!,
                            color = MaterialTheme.colorScheme.onErrorContainer,
                            style = MaterialTheme.typography.bodySmall,
                            modifier = Modifier.padding(10.dp),
                        )
                    }
                }

                // 规则类型
                Text("规则类型", style = MaterialTheme.typography.labelLarge)
                Row(
                    modifier = Modifier.horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    listOf(
                        RuleTypes.BLOCKLIST to "黑名单",
                        RuleTypes.ALLOWLIST to "白名单",
                        RuleTypes.DAILY_QUOTA to "每日限额",
                        RuleTypes.SESSION_LIMIT to "单次时长",
                    ).forEach { (type, lbl) ->
                        FilterChip(
                            selected = ruleType == type,
                            onClick = {
                                ruleType = type
                                if (!isEditing) {
                                    if (type == RuleTypes.ALLOWLIST && priorityText == "100") {
                                        priorityText = "200"
                                    } else if (type != RuleTypes.ALLOWLIST && priorityText == "200") {
                                        priorityText = "100"
                                    }
                                }
                                if (type == RuleTypes.BLOCKLIST && action == "warn") {
                                    action = "hard_block"
                                }
                            },
                            label = { Text(lbl) },
                        )
                    }
                }

                OutlinedTextField(
                    value = ruleLabel,
                    onValueChange = { ruleLabel = it },
                    label = { Text("规则名称 / 备注（可选）") },
                    placeholder = {
                        Text(
                            when (ruleType) {
                                RuleTypes.BLOCKLIST -> "如：睡前禁用、考试周管控"
                                RuleTypes.ALLOWLIST -> "如：学习应用放行、周末奖励"
                                RuleTypes.DAILY_QUOTA -> "如：游戏总限额"
                                else -> "如：防沉迷提醒"
                            },
                        )
                    },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )

                // 作用对象（支持多选应用 / 全部应用，编辑已有应用分组时保留原分组绑定）
                Text("作用对象", style = MaterialTheme.typography.labelLarge)
                Row(
                    modifier = Modifier.horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    FilterChip(
                        selected = targetScope == RuleTargetScope.APPS,
                        onClick = { targetScope = RuleTargetScope.APPS },
                        label = { Text("指定应用（可多选）") },
                    )
                    FilterChip(
                        selected = targetScope == RuleTargetScope.ALL,
                        onClick = { targetScope = RuleTargetScope.ALL },
                        label = { Text("全部应用") },
                    )
                    if (preservedAppGroupTarget != null) {
                        FilterChip(
                            selected = targetScope == RuleTargetScope.APP_GROUP,
                            onClick = { targetScope = RuleTargetScope.APP_GROUP },
                            label = { Text("原应用分组") },
                        )
                    }
                }

                if (targetScope == RuleTargetScope.ALL) {
                    Text(
                        text = "对设备上所有应用生效（系统必要应用除外）",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                } else if (targetScope == RuleTargetScope.APP_GROUP) {
                    Text(
                        text = "保留原有应用分组绑定：${preservedAppGroupTarget?.value.orEmpty()}（如需改为指定应用，请切换上方标签）",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                } else {
                    if (selectedPackages.isNotEmpty()) {
                        FlowRow(
                            horizontalArrangement = Arrangement.spacedBy(6.dp),
                            verticalArrangement = Arrangement.spacedBy(4.dp),
                        ) {
                            selectedPackages.forEach { pkg ->
                                InputChip(
                                    selected = true,
                                    onClick = { selectedPackages = selectedPackages.filterNot { it == pkg } },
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

                    if (installedApps.isNotEmpty()) {
                        OutlinedButton(
                            onClick = { showAppPicker = true },
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Text(
                                if (selectedPackages.isEmpty()) {
                                    "从已装应用多选"
                                } else {
                                    "编辑已选应用（当前已选 ${selectedPackages.size} 个）"
                                },
                            )
                        }
                    }

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        OutlinedTextField(
                            value = manualPackageInput,
                            onValueChange = { manualPackageInput = it },
                            label = { Text("手动添加包名") },
                            placeholder = { Text("com.example.app") },
                            singleLine = true,
                            modifier = Modifier.weight(1f),
                        )
                        FilledTonalButton(
                            enabled = manualPackageInput.isNotBlank(),
                            onClick = { addManualPackages() },
                        ) {
                            Text("添加")
                        }
                    }
                }

                HorizontalDivider()

                // 黑白名单专属：优先级 + 时间段 + 星期
                if (ruleType == RuleTypes.ALLOWLIST || ruleType == RuleTypes.BLOCKLIST) {
                    OutlinedTextField(
                        value = priorityText,
                        onValueChange = { priorityText = it.filter(Char::isDigit).take(4) },
                        label = { Text("优先级（1~1000，数值越大越优先）") },
                        supportingText = { Text("白名单优先级大于黑名单时放行；同优先级时黑名单优先") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    Row(
                        modifier = Modifier.horizontalScroll(rememberScrollState()),
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        listOf(50, 100, 200, 500).forEach { pVal ->
                            FilterChip(
                                selected = priorityText == pVal.toString(),
                                onClick = { priorityText = pVal.toString() },
                                label = { Text("优先级 $pVal") },
                            )
                        }
                    }

                    Text("生效时段", style = MaterialTheme.typography.labelLarge)
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        FilterChip(
                            selected = !useTimeWindow,
                            onClick = { useTimeWindow = false },
                            label = { Text("全天生效") },
                        )
                        FilterChip(
                            selected = useTimeWindow,
                            onClick = { useTimeWindow = true },
                            label = { Text("指定时间段") },
                        )
                    }

                    if (useTimeWindow) {
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            OutlinedTextField(
                                value = startTime,
                                onValueChange = { startTime = it },
                                label = { Text("开始时间") },
                                placeholder = { Text("22:00") },
                                singleLine = true,
                                modifier = Modifier.weight(1f),
                            )
                            OutlinedTextField(
                                value = endTime,
                                onValueChange = { endTime = it },
                                label = { Text("结束时间") },
                                placeholder = { Text("07:00") },
                                singleLine = true,
                                modifier = Modifier.weight(1f),
                            )
                        }
                        Text(
                            text = "支持跨午夜时段（如 22:00 至 07:00）",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }

                    if (ruleType == RuleTypes.ALLOWLIST) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text("同时免除时长限额", style = MaterialTheme.typography.bodyMedium)
                                Text(
                                    text = "关闭后仅覆盖低优先级黑名单，仍受每日/单次限额约束",
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                            Switch(checked = bypassQuotas, onCheckedChange = { bypassQuotas = it })
                        }
                    } else {
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            listOf("hard_block" to "强制拦截", "soft_block" to "提醒可跳过").forEach { (act, lbl) ->
                                FilterChip(
                                    selected = action == act,
                                    onClick = { action = act },
                                    label = { Text(lbl) },
                                )
                            }
                        }
                    }
                }

                // 每日限额专属：配额模式 + 工作日/周末分钟数
                if (ruleType == RuleTypes.DAILY_QUOTA) {
                    Text("配额计算方式", style = MaterialTheme.typography.labelLarge)
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        FilterChip(
                            selected = quotaMode == QuotaMode.SHARED,
                            onClick = { quotaMode = QuotaMode.SHARED },
                            label = { Text("统一配额") },
                        )
                        FilterChip(
                            selected = quotaMode == QuotaMode.PER_APP,
                            onClick = { quotaMode = QuotaMode.PER_APP },
                            label = { Text("每个应用独立") },
                        )
                    }
                    Text(
                        text = if (quotaMode == QuotaMode.SHARED) {
                            "所选应用合并计算总时长；任意限额耗尽后均不可继续使用"
                        } else {
                            "所选每个应用各自拥有独立限额；任意限额耗尽后均不可继续使用"
                        },
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedTextField(
                            value = weekdayMin,
                            onValueChange = { weekdayMin = it.filter(Char::isDigit) },
                            label = { Text("工作日（分）") },
                            singleLine = true,
                            modifier = Modifier.weight(1f),
                        )
                        OutlinedTextField(
                            value = weekendMin,
                            onValueChange = { weekendMin = it.filter(Char::isDigit) },
                            label = { Text("周末（分）") },
                            singleLine = true,
                            modifier = Modifier.weight(1f),
                        )
                    }
                }

                // 单次时长专属
                if (ruleType == RuleTypes.SESSION_LIMIT) {
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedTextField(
                            value = maxSessionMin,
                            onValueChange = { maxSessionMin = it.filter(Char::isDigit) },
                            label = { Text("单次上限（分）") },
                            singleLine = true,
                            modifier = Modifier.weight(1f),
                        )
                        OutlinedTextField(
                            value = cooldownMin,
                            onValueChange = { cooldownMin = it.filter(Char::isDigit) },
                            label = { Text("休息间隔（分）") },
                            singleLine = true,
                            modifier = Modifier.weight(1f),
                        )
                    }
                }

                if (ruleType == RuleTypes.DAILY_QUOTA || ruleType == RuleTypes.SESSION_LIMIT) {
                    Row(
                        modifier = Modifier.horizontalScroll(rememberScrollState()),
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        listOf(
                            "hard_block" to "强制拦截",
                            "soft_block" to "提醒可跳过",
                            "warn" to "仅提醒",
                        ).forEach { (act, lbl) ->
                            FilterChip(
                                selected = action == act,
                                onClick = { action = act },
                                label = { Text(lbl) },
                            )
                        }
                    }
                }

                // 星期选择（所有规则类型通用）
                Text("生效星期", style = MaterialTheme.typography.labelLarge)
                Row(
                    modifier = Modifier.horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    AssistChip(onClick = { selectedDays = ALL_DAYS }, label = { Text("每天") })
                    AssistChip(onClick = { selectedDays = listOf(1, 2, 3, 4, 5) }, label = { Text("工作日") })
                    AssistChip(onClick = { selectedDays = listOf(6, 7) }, label = { Text("周末") })
                }
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp),
                ) {
                    WEEKDAY_OPTIONS.forEach { (iso, lbl) ->
                        val active = iso in selectedDays
                        FilterChip(
                            selected = active,
                            onClick = {
                                selectedDays = if (active) {
                                    selectedDays.filterNot { it == iso }
                                } else {
                                    (selectedDays + iso).sorted()
                                }
                            },
                            label = { Text("周$lbl") },
                        )
                    }
                }

                HorizontalDivider()

                // 临时规则（生效日期范围，所有规则类型通用）
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text("临时规则（指定生效日期）", style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.Medium)
                        Text(
                            text = "仅在指定日期区间内生效（含起止日）",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                    Switch(
                        checked = isTemporary,
                        onCheckedChange = { checked ->
                            isTemporary = checked
                            if (checked && effectiveFrom.isBlank() && effectiveTo.isBlank()) {
                                val today = LocalDate.now().toString()
                                effectiveFrom = today
                                effectiveTo = today
                            }
                        },
                    )
                }

                if (isTemporary) {
                    Row(
                        modifier = Modifier.horizontalScroll(rememberScrollState()),
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        AssistChip(
                            onClick = {
                                val today = LocalDate.now()
                                effectiveFrom = today.toString()
                                effectiveTo = today.toString()
                            },
                            label = { Text("仅今天") },
                        )
                        AssistChip(
                            onClick = {
                                val today = LocalDate.now()
                                effectiveFrom = today.toString()
                                effectiveTo = today.plusDays(2).toString()
                            },
                            label = { Text("今天起3天") },
                        )
                        AssistChip(
                            onClick = {
                                val today = LocalDate.now()
                                effectiveFrom = today.toString()
                                effectiveTo = today.plusDays(6).toString()
                            },
                            label = { Text("今天起7天") },
                        )
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedTextField(
                            value = effectiveFrom,
                            onValueChange = { effectiveFrom = it },
                            label = { Text("开始日期") },
                            placeholder = { Text("2026-12-20") },
                            singleLine = true,
                            modifier = Modifier.weight(1f),
                        )
                        OutlinedTextField(
                            value = effectiveTo,
                            onValueChange = { effectiveTo = it },
                            label = { Text("结束日期") },
                            placeholder = { Text("2026-12-25") },
                            singleLine = true,
                            modifier = Modifier.weight(1f),
                        )
                    }
                }
            }
        },
        confirmButton = {
            Button(
                onClick = {
                    val payload = buildAndValidatePayload() ?: return@Button
                    val prio = (priorityText.toIntOrNull() ?: 100).coerceIn(1, 1000)
                    if (initialRule != null) {
                        onUpdate(
                            initialRule.canonicalId,
                            UpdatePolicyRuleRequest(
                                moduleId = MODULE_ID_APP_USAGE,
                                ruleType = ruleType,
                                schemaVersion = 1,
                                enabled = initialRule.enabled,
                                priority = prio,
                                payload = payload,
                            ),
                        )
                    } else {
                        onCreate(
                            CreatePolicyRuleRequest(
                                moduleId = MODULE_ID_APP_USAGE,
                                ruleType = ruleType,
                                schemaVersion = 1,
                                enabled = true,
                                priority = prio,
                                payload = payload,
                            ),
                        )
                    }
                },
            ) {
                Text(if (isEditing) "保存修改" else "创建规则")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("取消") }
        },
    )

    if (showAppPicker) {
        MultiSelectInstalledAppPickerDialog(
            apps = installedApps,
            initialSelectedPackages = selectedPackages,
            onDismiss = { showAppPicker = false },
            onConfirm = { picked ->
                selectedPackages = picked
                showAppPicker = false
            },
        )
    }
}

@Composable
private fun MultiSelectInstalledAppPickerDialog(
    apps: List<InstalledAppDto>,
    initialSelectedPackages: List<String>,
    onDismiss: () -> Unit,
    onConfirm: (List<String>) -> Unit,
) {
    var query by remember { mutableStateOf("") }
    var showSystemApps by remember { mutableStateOf(false) }
    var draftSelected by remember(initialSelectedPackages) {
        mutableStateOf(initialSelectedPackages.toSet())
    }

    val filtered = remember(apps, query, showSystemApps) {
        val q = query.trim().lowercase()
        apps
            .filter { showSystemApps || !it.isSystemApp }
            .filter {
                q.isEmpty() ||
                    it.displayName.lowercase().contains(q) ||
                    it.packageId.lowercase().contains(q)
            }
            .sortedBy { it.displayName.ifBlank { it.packageId }.lowercase() }
    }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("多选应用（已选 ${draftSelected.size} 个）") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedTextField(
                    value = query,
                    onValueChange = { query = it },
                    placeholder = { Text("搜索应用名称或包名") },
                    leadingIcon = { Icon(Icons.Filled.Search, contentDescription = null) },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                Row(
                    modifier = Modifier.horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    if (apps.any { it.isSystemApp }) {
                        FilterChip(
                            selected = showSystemApps,
                            onClick = { showSystemApps = !showSystemApps },
                            label = { Text("显示系统应用") },
                        )
                    }
                    AssistChip(
                        onClick = { draftSelected = draftSelected + filtered.map { it.packageId } },
                        label = { Text("全选当前") },
                    )
                    if (draftSelected.isNotEmpty()) {
                        AssistChip(
                            onClick = { draftSelected = emptySet() },
                            label = { Text("清空") },
                        )
                    }
                }
                if (filtered.isEmpty()) {
                    Text(
                        text = "未找到匹配的应用",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.padding(vertical = 12.dp),
                    )
                } else {
                    Surface(
                        modifier = Modifier
                            .fillMaxWidth()
                            .heightIn(max = 320.dp),
                        shape = MaterialTheme.shapes.medium,
                        color = MaterialTheme.colorScheme.surfaceContainerLow,
                    ) {
                        LazyColumn {
                            items(filtered, key = { it.packageId }) { app ->
                                val isSelected = app.packageId in draftSelected
                                Row(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .clickable {
                                            draftSelected = if (isSelected) {
                                                draftSelected - app.packageId
                                            } else {
                                                draftSelected + app.packageId
                                            }
                                        }
                                        .padding(horizontal = 10.dp, vertical = 8.dp),
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                                ) {
                                    Checkbox(
                                        checked = isSelected,
                                        onCheckedChange = { checked ->
                                            draftSelected = if (checked) {
                                                draftSelected + app.packageId
                                            } else {
                                                draftSelected - app.packageId
                                            }
                                        },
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
        },
        confirmButton = {
            Button(onClick = { onConfirm(draftSelected.toList()) }) {
                Text("确定 (${draftSelected.size})")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("取消") }
        },
    )
}
