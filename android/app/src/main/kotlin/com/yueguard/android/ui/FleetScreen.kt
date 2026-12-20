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
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.KeyboardArrowRight
import androidx.compose.material.icons.filled.Add
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ElevatedCard
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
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
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.yueguard.android.engine.EffectiveDateRange
import com.yueguard.android.engine.PolicyEvaluator
import com.yueguard.android.engine.RuleTypes
import com.yueguard.android.net.DeviceSummary
import com.yueguard.android.net.MODULE_ID_APP_USAGE
import com.yueguard.android.net.PolicyRule
import com.yueguard.android.net.PresenceStates
import java.time.LocalDate

@Composable
fun FleetScreen(
    uiState: AppUiState,
    onDeviceClick: (DeviceSummary) -> Unit,
) {
    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        if (uiState.devices.isEmpty()) {
            item {
                Card(
                    modifier = Modifier.fillMaxWidth(),
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainerLow),
                ) {
                    Column(
                        modifier = Modifier.padding(20.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Text("还没有已绑定设备", style = MaterialTheme.typography.titleMedium)
                        Text(
                            text = "请在「设置」中生成配对码，然后在被控端输入配对码完成绑定。",
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
            }
        } else {
            items(uiState.devices, key = { it.id }) { device ->
                FleetDeviceRowCard(
                    device = device,
                    onClick = { onDeviceClick(device) },
                )
            }
        }
    }
}

@Composable
private fun FleetDeviceRowCard(
    device: DeviceSummary,
    onClick: () -> Unit,
) {
    ElevatedCard(
        onClick = onClick,
        modifier = Modifier.fillMaxWidth(),
        colors = CardDefaults.elevatedCardColors(containerColor = MaterialTheme.colorScheme.surfaceContainerLow),
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(16.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Column(
                modifier = Modifier.weight(1f),
                verticalArrangement = Arrangement.spacedBy(4.dp),
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(
                        text = device.canonicalName,
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.SemiBold,
                        modifier = Modifier.weight(1f),
                    )
                    PresenceStateBadge(device.presenceState)
                }
                Text(
                    text = formatPlatformLabel(device.platform),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                if (!device.standbySince.isNullOrBlank() && device.presenceState == PresenceStates.STANDBY) {
                    Text(
                        text = "待机开始于 ${formatFriendlyTime(device.standbySince)}",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                } else if (!device.lastSeenAt.isNullOrBlank()) {
                    Text(
                        text = "最近活跃：${formatFriendlyTime(device.lastSeenAt)}",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
            Icon(
                imageVector = Icons.AutoMirrored.Filled.KeyboardArrowRight,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun DeviceDetailScreen(
    device: DeviceSummary,
    uiState: AppUiState,
    viewModel: AppViewModel,
    onAddRule: () -> Unit,
    onEditRule: (PolicyRule) -> Unit,
    onUnpaired: () -> Unit,
) {
    var showInterruptions by remember(device.id) { mutableStateOf(false) }
    var confirmUnpair by remember(device.id) { mutableStateOf(false) }
    var ruleFilter by remember(device.id) { mutableStateOf("all") }

    val interruptions = uiState.interruptionsByDevice[device.id]
    val summary = uiState.usageSummary.takeIf { uiState.selectedDeviceId == device.id }
    val allRules = remember(uiState.selectedDevicePolicy, device.id) {
        if (uiState.selectedDevicePolicy?.deviceId == device.id) {
            uiState.selectedDevicePolicy.rules
                .filter { it.moduleId == MODULE_ID_APP_USAGE }
                .sortedWith(compareByDescending<PolicyRule> { it.priority }.thenBy { it.canonicalId })
        } else {
            emptyList()
        }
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
        // 设备概览与操作卡片（状态、暂停、中断记录、解绑）
        item {
            ElevatedCard(
                modifier = Modifier.fillMaxWidth(),
                colors = CardDefaults.elevatedCardColors(containerColor = MaterialTheme.colorScheme.surfaceContainerLow),
            ) {
                Column(
                    modifier = Modifier.padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = device.canonicalName,
                                style = MaterialTheme.typography.titleMedium,
                                fontWeight = FontWeight.SemiBold,
                            )
                            val timeText = if (!device.standbySince.isNullOrBlank() && device.presenceState == PresenceStates.STANDBY) {
                                "待机开始于 ${formatFriendlyTime(device.standbySince)}"
                            } else if (!device.lastSeenAt.isNullOrBlank()) {
                                "最近活跃：${formatFriendlyTime(device.lastSeenAt)}"
                            } else {
                                formatPlatformLabel(device.platform)
                            }
                            Text(
                                text = timeText,
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                        PresenceStateBadge(device.presenceState)
                    }

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        if (device.presenceState == PresenceStates.PAUSED) {
                            FilledTonalButton(onClick = { viewModel.resumeDevice(device.id) }) {
                                Text("恢复")
                            }
                        } else {
                            FilledTonalButton(onClick = { viewModel.pauseDevice(device.id) }) {
                                Text("暂停 30 分")
                            }
                        }
                        OutlinedButton(
                            onClick = {
                                showInterruptions = !showInterruptions
                                if (showInterruptions && interruptions == null) {
                                    viewModel.loadDeviceInterruptions(device.id)
                                }
                            },
                        ) {
                            Text(if (showInterruptions) "收起记录" else "中断记录")
                        }
                        Spacer(Modifier.weight(1f))
                        TextButton(
                            onClick = { confirmUnpair = true },
                            colors = ButtonDefaults.textButtonColors(contentColor = MaterialTheme.colorScheme.error),
                        ) {
                            Text("解绑")
                        }
                    }

                    if (showInterruptions) {
                        HorizontalDivider()
                        Text("中断记录", style = MaterialTheme.typography.labelLarge)
                        if (interruptions.isNullOrEmpty()) {
                            Text(
                                text = "暂无中断记录",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        } else {
                            interruptions.take(10).forEach { log ->
                                Column(modifier = Modifier.padding(vertical = 4.dp)) {
                                    Text(
                                        text = "${formatPresenceStateLabel(log.stateEntered)} · ${formatInterruptionReason(log.reason)}",
                                        style = MaterialTheme.typography.bodySmall,
                                        fontWeight = FontWeight.Medium,
                                    )
                                    Text(
                                        text = formatFriendlyTime(log.startedAt) +
                                            (log.downtimeMs?.let { " · 持续 ${formatDurationMs(it)}" } ?: "") +
                                            (log.lastExitInfo?.let { " · ${formatExitReason(it.reason)}" } ?: ""),
                                        style = MaterialTheme.typography.labelSmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    )
                                }
                            }
                        }
                    }
                }
            }
        }

        // 使用统计周期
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
                            text = "暂无使用数据",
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
                val appLabel = app.displayName.ifBlank { uiState.resolveAppDisplayName(app.packageId, device.id) }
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

        // 管控规则头部（已移除描述文本）
        item {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(
                        text = "管控规则",
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.SemiBold,
                    )
                    FilledTonalButton(onClick = onAddRule) {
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
                        text = if (allRules.isEmpty()) "暂无管控规则" else "该分类下暂无规则",
                        modifier = Modifier.padding(16.dp),
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
        } else {
            item {
                DraggableReorderableColumn(
                    items = filteredRules,
                    keyOf = { it.canonicalId },
                    dragEnabled = ruleFilter == "all" && filteredRules.size > 1,
                    onReorderCommit = { reordered ->
                        viewModel.reorderPolicyRules(device.id, reordered)
                    },
                ) { rule, isDragging, dragHandleModifier ->
                    PolicyRuleCard(
                        rule = rule,
                        todayDateStr = todayDateStr,
                        isDragging = isDragging,
                        showDragHandle = ruleFilter == "all" && filteredRules.size > 1,
                        dragHandleModifier = dragHandleModifier,
                        resolveAppName = { pkg -> uiState.resolveAppDisplayName(pkg, device.id) },
                        onEdit = { onEditRule(rule) },
                        onToggleEnabled = { checked ->
                            viewModel.togglePolicyRuleEnabled(device.id, rule, checked)
                        },
                    )
                }
            }
        }
    }

    if (confirmUnpair) {
        AlertDialog(
            onDismissRequest = { confirmUnpair = false },
            title = { Text("确认解绑设备？") },
            text = { Text(device.canonicalName) },
            confirmButton = {
                Button(
                    colors = ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.error),
                    onClick = {
                        confirmUnpair = false
                        viewModel.unpairDeviceFromGuardian(device.id)
                        onUnpaired()
                    },
                ) {
                    Text("解绑")
                }
            },
            dismissButton = {
                TextButton(onClick = { confirmUnpair = false }) {
                    Text("取消")
                }
            },
        )
    }
}

@Composable
private fun PolicyRuleCard(
    rule: PolicyRule,
    todayDateStr: String,
    isDragging: Boolean,
    showDragHandle: Boolean,
    dragHandleModifier: Modifier,
    resolveAppName: (String) -> String,
    onEdit: () -> Unit,
    onToggleEnabled: (Boolean) -> Unit,
) {
    val dateRange = remember(rule.payload) {
        runCatching { PolicyEvaluator.parseEffectiveDateRange(rule.payload) }.getOrDefault(EffectiveDateRange())
    }
    val tempBadge = remember(dateRange, todayDateStr) {
        formatRuleDateRangeBadge(dateRange, todayDateStr)
    }
    val (title, meta) = remember(rule, resolveAppName) {
        formatRuleTitleAndMeta(rule, resolveAppName)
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
            .clickable(onClick = onEdit),
        colors = CardDefaults.cardColors(
            containerColor = when {
                isDragging -> MaterialTheme.colorScheme.surfaceContainerHighest
                rule.enabled -> MaterialTheme.colorScheme.surfaceContainer
                else -> MaterialTheme.colorScheme.surfaceContainerLow
            },
        ),
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(start = if (showDragHandle) 4.dp else 12.dp, end = 12.dp, top = 8.dp, bottom = 8.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            if (showDragHandle) {
                DragGripHandle(modifier = dragHandleModifier)
            }
            Column(
                modifier = Modifier.weight(1f),
                verticalArrangement = Arrangement.spacedBy(3.dp),
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    Surface(
                        color = badgeBg,
                        shape = MaterialTheme.shapes.extraSmall,
                    ) {
                        Text(
                            text = formatRuleTypeLabel(rule.ruleType),
                            style = MaterialTheme.typography.labelSmall,
                            color = badgeFg,
                            fontWeight = FontWeight.SemiBold,
                            modifier = Modifier.padding(horizontal = 6.dp, vertical = 1.dp),
                        )
                    }
                    Text(
                        text = title,
                        style = MaterialTheme.typography.bodyMedium,
                        fontWeight = FontWeight.Medium,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.weight(1f),
                    )
                    if (!rule.enabled) {
                        Text(
                            text = "已停用",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
                val secondLine = buildString {
                    if (meta.isNotBlank()) append(meta)
                    if (tempBadge != null) {
                        if (isNotEmpty()) append(" · ")
                        append(tempBadge)
                    }
                }
                if (secondLine.isNotBlank()) {
                    Text(
                        text = secondLine,
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
            }

            Switch(
                checked = rule.enabled,
                onCheckedChange = onToggleEnabled,
            )
        }
    }
}
