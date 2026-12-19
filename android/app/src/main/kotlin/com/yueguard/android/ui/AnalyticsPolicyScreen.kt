package com.yueguard.android.ui

import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Search
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ElevatedCard
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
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
import com.yueguard.android.engine.RuleTypes
import com.yueguard.android.net.CreatePolicyRuleRequest
import com.yueguard.android.net.InstalledAppDto
import com.yueguard.android.net.MODULE_ID_APP_USAGE
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun AnalyticsPolicyScreen(
    uiState: AppUiState,
    viewModel: AppViewModel,
) {
    var showAddRuleDialog by remember { mutableStateOf(false) }
    val selectedDeviceId = uiState.selectedDeviceId ?: uiState.devices.firstOrNull()?.id
    val installedApps = remember(uiState.deviceAppsByDevice, selectedDeviceId) {
        selectedDeviceId?.let { uiState.deviceAppsByDevice[it] }.orEmpty()
    }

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

        // 管控规则
        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text("管控规则", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                FilledTonalButton(
                    enabled = selectedDeviceId != null,
                    onClick = { showAddRuleDialog = true },
                ) {
                    Icon(Icons.Filled.Add, contentDescription = null)
                    Text("添加规则")
                }
            }
        }

        val rules = uiState.selectedDevicePolicy?.rules.orEmpty()
        if (rules.isEmpty()) {
            item {
                Card(
                    modifier = Modifier.fillMaxWidth(),
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainerLow),
                ) {
                    Text(
                        text = "暂无规则",
                        modifier = Modifier.padding(16.dp),
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
        } else {
            items(rules, key = { it.canonicalId }) { rule ->
                Card(
                    modifier = Modifier.fillMaxWidth(),
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(14.dp),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Column(
                            modifier = Modifier.weight(1f),
                            verticalArrangement = Arrangement.spacedBy(2.dp),
                        ) {
                            Text(
                                text = formatRuleTypeLabel(rule.ruleType),
                                style = MaterialTheme.typography.titleSmall,
                                fontWeight = FontWeight.SemiBold,
                            )
                            Text(
                                text = formatRuleSummary(rule) { pkg ->
                                    uiState.resolveAppDisplayName(pkg, selectedDeviceId)
                                },
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                        if (selectedDeviceId != null) {
                            IconButton(onClick = { viewModel.deletePolicyRule(selectedDeviceId, rule.canonicalId) }) {
                                Icon(Icons.Filled.Delete, contentDescription = "删除规则", tint = MaterialTheme.colorScheme.error)
                            }
                        }
                    }
                }
            }
        }
    }

    if (showAddRuleDialog && selectedDeviceId != null) {
        AddPolicyRuleDialog(
            installedApps = installedApps,
            onDismiss = { showAddRuleDialog = false },
            onSubmit = { req ->
                showAddRuleDialog = false
                viewModel.createPolicyRule(selectedDeviceId, req)
            },
        )
    }
}

private enum class RuleTargetMode { APP, CATEGORY, ALL, MANUAL }

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun AddPolicyRuleDialog(
    installedApps: List<InstalledAppDto>,
    onDismiss: () -> Unit,
    onSubmit: (CreatePolicyRuleRequest) -> Unit,
) {
    var ruleType by remember { mutableStateOf(RuleTypes.DAILY_QUOTA) }
    var targetMode by remember {
        mutableStateOf(
            when {
                installedApps.isNotEmpty() -> RuleTargetMode.APP
                else -> RuleTargetMode.CATEGORY
            },
        )
    }
    var selectedApp by remember(installedApps) { mutableStateOf(installedApps.firstOrNull()) }
    var selectedCategory by remember { mutableStateOf("games") }
    var manualPackageId by remember { mutableStateOf("") }
    var showAppPicker by remember { mutableStateOf(false) }

    var weekdayMin by remember { mutableStateOf("60") }
    var weekendMin by remember { mutableStateOf("120") }
    var maxSessionMin by remember { mutableStateOf("30") }
    var cooldownMin by remember { mutableStateOf("10") }
    var startTime by remember { mutableStateOf("22:00") }
    var endTime by remember { mutableStateOf("07:00") }
    var action by remember { mutableStateOf("hard_block") }

    val canSubmit = when (targetMode) {
        RuleTargetMode.APP -> selectedApp != null
        RuleTargetMode.CATEGORY -> selectedCategory.isNotBlank()
        RuleTargetMode.ALL -> ruleType != RuleTypes.WHITELIST && ruleType != RuleTypes.APP_BLOCK
        RuleTargetMode.MANUAL -> manualPackageId.trim().isNotEmpty()
    }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("添加管控规则") },
        text = {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                Row(
                    modifier = Modifier.horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    listOf(
                        RuleTypes.DAILY_QUOTA to "每日限额",
                        RuleTypes.SCHEDULE_BLOCK to "禁玩时段",
                        RuleTypes.APP_BLOCK to "禁止使用",
                        RuleTypes.SESSION_LIMIT to "单次时长",
                        RuleTypes.WHITELIST to "白名单",
                    ).forEach { (type, lbl) ->
                        FilterChip(
                            selected = ruleType == type,
                            onClick = {
                                ruleType = type
                                if (type == RuleTypes.WHITELIST && (targetMode == RuleTargetMode.ALL || targetMode == RuleTargetMode.CATEGORY)) {
                                    targetMode = if (installedApps.isNotEmpty()) RuleTargetMode.APP else RuleTargetMode.MANUAL
                                } else if (type == RuleTypes.APP_BLOCK && targetMode == RuleTargetMode.ALL) {
                                    targetMode = if (installedApps.isNotEmpty()) RuleTargetMode.APP else RuleTargetMode.CATEGORY
                                }
                            },
                            label = { Text(lbl) },
                        )
                    }
                }

                Text("作用对象", style = MaterialTheme.typography.labelLarge)
                Row(
                    modifier = Modifier.horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    if (installedApps.isNotEmpty()) {
                        FilterChip(
                            selected = targetMode == RuleTargetMode.APP,
                            onClick = { targetMode = RuleTargetMode.APP },
                            label = { Text("已装应用") },
                        )
                    }
                    if (ruleType != RuleTypes.WHITELIST) {
                        FilterChip(
                            selected = targetMode == RuleTargetMode.CATEGORY,
                            onClick = { targetMode = RuleTargetMode.CATEGORY },
                            label = { Text("应用分类") },
                        )
                    }
                    if (ruleType != RuleTypes.WHITELIST && ruleType != RuleTypes.APP_BLOCK) {
                        FilterChip(
                            selected = targetMode == RuleTargetMode.ALL,
                            onClick = { targetMode = RuleTargetMode.ALL },
                            label = { Text("全部应用") },
                        )
                    }
                    FilterChip(
                        selected = targetMode == RuleTargetMode.MANUAL,
                        onClick = { targetMode = RuleTargetMode.MANUAL },
                        label = { Text("手动输入") },
                    )
                }

                when (targetMode) {
                    RuleTargetMode.APP -> {
                        OutlinedButton(
                            onClick = { showAppPicker = true },
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Text(
                                text = selectedApp?.displayName?.ifBlank { selectedApp?.packageId.orEmpty() }
                                    ?: "选择应用",
                            )
                        }
                    }
                    RuleTargetMode.CATEGORY -> {
                        Row(
                            modifier = Modifier.horizontalScroll(rememberScrollState()),
                            horizontalArrangement = Arrangement.spacedBy(6.dp),
                        ) {
                            listOf("games", "video", "social", "browser", "communication", "other").forEach { cat ->
                                FilterChip(
                                    selected = selectedCategory == cat,
                                    onClick = { selectedCategory = cat },
                                    label = { Text(formatCategoryLabel(cat)) },
                                )
                            }
                        }
                    }
                    RuleTargetMode.ALL -> {
                        Text(
                            text = "对设备上所有应用生效",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                    RuleTargetMode.MANUAL -> {
                        if (installedApps.isEmpty()) {
                            Text(
                                text = "设备尚未同步应用列表，可先按分类设置，或手动填写包名。",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                        OutlinedTextField(
                            value = manualPackageId,
                            onValueChange = { manualPackageId = it },
                            label = { Text("应用包名") },
                            placeholder = { Text("com.example.app") },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth(),
                        )
                    }
                }

                when (ruleType) {
                    RuleTypes.DAILY_QUOTA -> {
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
                    RuleTypes.SESSION_LIMIT -> {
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
                    RuleTypes.SCHEDULE_BLOCK -> {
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
                    }
                }

                if (ruleType != RuleTypes.WHITELIST) {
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
        },
        confirmButton = {
            Button(
                enabled = canSubmit,
                onClick = {
                    val targetObj = when (targetMode) {
                        RuleTargetMode.ALL -> buildJsonObject {
                            put("type", "global")
                            put("value", "*")
                        }
                        RuleTargetMode.CATEGORY -> buildJsonObject {
                            put("type", "category")
                            put("value", selectedCategory)
                        }
                        RuleTargetMode.APP -> buildJsonObject {
                            put("type", "package")
                            put("value", selectedApp!!.packageId)
                        }
                        RuleTargetMode.MANUAL -> buildJsonObject {
                            put("type", "package")
                            put("value", manualPackageId.trim())
                        }
                    }
                    val payload = when (ruleType) {
                        RuleTypes.DAILY_QUOTA -> buildJsonObject {
                            put("target", targetObj)
                            put("weekday_limit_sec", (weekdayMin.toLongOrNull() ?: 60L) * 60L)
                            put("weekend_limit_sec", (weekendMin.toLongOrNull() ?: 120L) * 60L)
                            put("warn_thresholds_sec", JsonArray(listOf(JsonPrimitive(300), JsonPrimitive(60))))
                            put("action", action)
                        }
                        RuleTypes.SESSION_LIMIT -> buildJsonObject {
                            put("target", targetObj)
                            put("max_continuous_sec", (maxSessionMin.toLongOrNull() ?: 30L).coerceAtLeast(1L) * 60L)
                            put("cooldown_sec", (cooldownMin.toLongOrNull() ?: 10L) * 60L)
                            put("action", action)
                        }
                        RuleTypes.SCHEDULE_BLOCK -> buildJsonObject {
                            put("target", targetObj)
                            put("days_of_week", JsonArray((1..7).map { JsonPrimitive(it) }))
                            put("start_local_time", startTime.trim())
                            put("end_local_time", endTime.trim())
                            put("action", action)
                            put("label", "禁玩时段")
                        }
                        RuleTypes.APP_BLOCK -> buildJsonObject {
                            put("target", targetObj)
                            put("action", action)
                            put("reason", "家长已禁用此应用")
                        }
                        else -> buildJsonObject {
                            put("target", targetObj)
                            put("always_allowed", true)
                            put("reason", "白名单应用")
                        }
                    }
                    onSubmit(
                        CreatePolicyRuleRequest(
                            moduleId = MODULE_ID_APP_USAGE,
                            ruleType = ruleType,
                            schemaVersion = 1,
                            enabled = true,
                            priority = 100,
                            payload = payload,
                        ),
                    )
                },
            ) {
                Text("保存")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("取消") }
        },
    )

    if (showAppPicker) {
        InstalledAppPickerDialog(
            apps = installedApps,
            selectedPackageId = selectedApp?.packageId,
            onDismiss = { showAppPicker = false },
            onSelect = { app ->
                selectedApp = app
                showAppPicker = false
            },
        )
    }
}

@Composable
private fun InstalledAppPickerDialog(
    apps: List<InstalledAppDto>,
    selectedPackageId: String?,
    onDismiss: () -> Unit,
    onSelect: (InstalledAppDto) -> Unit,
) {
    var query by remember { mutableStateOf("") }
    var showSystemApps by remember { mutableStateOf(false) }

    val filtered = remember(apps, query, showSystemApps) {
        val q = query.trim().lowercase()
        apps
            .filter { showSystemApps || !it.isSystemApp }
            .filter {
                q.isEmpty() ||
                    it.displayName.lowercase().contains(q) ||
                    it.packageId.lowercase().contains(q)
            }
            .sortedBy { it.displayName.lowercase() }
    }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("选择应用") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedTextField(
                    value = query,
                    onValueChange = { query = it },
                    placeholder = { Text("搜索应用名称") },
                    leadingIcon = { Icon(Icons.Filled.Search, contentDescription = null) },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                if (apps.any { it.isSystemApp }) {
                    FilterChip(
                        selected = showSystemApps,
                        onClick = { showSystemApps = !showSystemApps },
                        label = { Text("显示系统应用") },
                    )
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
                                val isSelected = app.packageId == selectedPackageId
                                Row(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .clickable { onSelect(app) }
                                        .padding(horizontal = 14.dp, vertical = 12.dp),
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                ) {
                                    Column(modifier = Modifier.weight(1f)) {
                                        Text(
                                            text = app.displayName.ifBlank { app.packageId },
                                            style = MaterialTheme.typography.bodyMedium,
                                            fontWeight = if (isSelected) FontWeight.SemiBold else FontWeight.Normal,
                                        )
                                        Text(
                                            text = formatCategoryLabel(app.category),
                                            style = MaterialTheme.typography.labelSmall,
                                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                                        )
                                    }
                                    if (isSelected) {
                                        Icon(
                                            imageVector = Icons.Filled.Check,
                                            contentDescription = "已选",
                                            tint = MaterialTheme.colorScheme.primary,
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
            TextButton(onClick = onDismiss) { Text("关闭") }
        },
    )
}
