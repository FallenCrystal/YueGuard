package com.yueguard.android.ui

import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.ElevatedCard
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.FilterChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Tab
import androidx.compose.material3.TabRow
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun AlertsScreen(
    uiState: AppUiState,
    viewModel: AppViewModel,
) {
    var subTab by remember { mutableIntStateOf(0) } // 0 = 提醒, 1 = 延时与解锁码
    var severityFilter by remember { mutableStateOf("all") }
    var showClearConfirm by remember { mutableStateOf(false) }

    val deviceNameById = remember(uiState.devices) {
        uiState.devices.associate { it.id to it.canonicalName }
    }

    Column(modifier = Modifier.fillMaxSize()) {
        TabRow(selectedTabIndex = subTab) {
            Tab(
                selected = subTab == 0,
                onClick = { subTab = 0 },
                text = { Text("提醒（${uiState.unacknowledgedAlertCount}）") },
            )
            Tab(
                selected = subTab == 1,
                onClick = { subTab = 1 },
                text = { Text("延时与解锁码") },
            )
        }

        if (subTab == 0) {
            val filteredAlerts = remember(uiState.alerts, severityFilter) {
                if (severityFilter == "all") uiState.alerts else uiState.alerts.filter { it.severity == severityFilter }
            }
            LazyColumn(
                modifier = Modifier.fillMaxSize(),
                contentPadding = PaddingValues(16.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                item {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .horizontalScroll(rememberScrollState()),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        listOf("all" to "全部", "critical" to "严重", "warning" to "警告", "info" to "通知").forEach { (sev, label) ->
                            FilterChip(
                                selected = severityFilter == sev,
                                onClick = { severityFilter = sev },
                                label = { Text(label) },
                            )
                        }
                        if (uiState.unacknowledgedAlertCount > 0) {
                            TextButton(onClick = { viewModel.acknowledgeAllAlerts() }) {
                                Text("全部已读")
                            }
                        }
                        if (uiState.alerts.isNotEmpty()) {
                            TextButton(
                                onClick = { showClearConfirm = true },
                                colors = ButtonDefaults.textButtonColors(contentColor = MaterialTheme.colorScheme.error),
                            ) {
                                Text("清空")
                            }
                        }
                    }
                }

                if (filteredAlerts.isEmpty()) {
                    item {
                        Card(
                            modifier = Modifier.fillMaxWidth(),
                            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainerLow),
                        ) {
                            Text(
                                text = "暂无提醒",
                                modifier = Modifier.padding(18.dp),
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                    }
                } else {
                    items(filteredAlerts, key = { it.canonicalId }) { alert ->
                        val statusColors = LocalYueGuardStatusColors.current
                        val container = when (alert.severity) {
                            "critical" -> MaterialTheme.colorScheme.errorContainer
                            "warning" -> statusColors.warningContainer
                            else -> MaterialTheme.colorScheme.surfaceContainerLow
                        }
                        val contentColor = when (alert.severity) {
                            "critical" -> MaterialTheme.colorScheme.onErrorContainer
                            "warning" -> statusColors.onWarningContainer
                            else -> MaterialTheme.colorScheme.onSurface
                        }
                        val deviceLabel = alert.deviceId?.let { deviceNameById[it] }
                        Card(
                            modifier = Modifier.fillMaxWidth(),
                            colors = CardDefaults.cardColors(containerColor = container),
                        ) {
                            Column(
                                modifier = Modifier.padding(14.dp),
                                verticalArrangement = Arrangement.spacedBy(6.dp),
                            ) {
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                    verticalAlignment = Alignment.CenterVertically,
                                ) {
                                    Text(
                                        text = formatAlertDisplayTitle(alert),
                                        style = MaterialTheme.typography.titleSmall,
                                        fontWeight = FontWeight.SemiBold,
                                        color = contentColor,
                                        modifier = Modifier.weight(1f),
                                    )
                                    Text(
                                        text = formatSeverityLabel(alert.severity),
                                        style = MaterialTheme.typography.labelSmall,
                                        color = contentColor,
                                    )
                                }
                                if (alert.message.isNotBlank()) {
                                    Text(
                                        text = alert.message,
                                        style = MaterialTheme.typography.bodySmall,
                                        color = contentColor,
                                    )
                                }
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                    verticalAlignment = Alignment.CenterVertically,
                                ) {
                                    Text(
                                        text = listOfNotNull(
                                            deviceLabel,
                                            formatFriendlyTime(alert.occurredAt),
                                        ).joinToString(" · "),
                                        style = MaterialTheme.typography.labelSmall,
                                        color = contentColor.copy(alpha = 0.8f),
                                    )
                                    if (alert.acknowledgedAt == null) {
                                        TextButton(onClick = { viewModel.acknowledgeAlert(alert.canonicalId) }) {
                                            Text("已读")
                                        }
                                    } else {
                                        Text(
                                            text = "已读",
                                            style = MaterialTheme.typography.labelSmall,
                                            color = contentColor.copy(alpha = 0.7f),
                                        )
                                    }
                                }
                            }
                        }
                    }
                }
            }
        } else {
            UnlocksAndOfflineCodeTab(uiState, viewModel)
        }
    }

    if (showClearConfirm) {
        AlertDialog(
            onDismissRequest = { showClearConfirm = false },
            title = { Text("清空全部提醒？") },
            text = { Text("清空后将删除当前家庭组的全部提醒记录，无法恢复。") },
            confirmButton = {
                Button(
                    colors = ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.error),
                    onClick = {
                        showClearConfirm = false
                        viewModel.clearAllAlerts()
                    },
                ) {
                    Text("清空")
                }
            },
            dismissButton = {
                TextButton(onClick = { showClearConfirm = false }) {
                    Text("取消")
                }
            },
        )
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun UnlocksAndOfflineCodeTab(
    uiState: AppUiState,
    viewModel: AppViewModel,
) {
    var selectedBucket by remember { mutableIntStateOf(15) }
    var targetDeviceId by remember(uiState.devices, uiState.selectedDeviceId) {
        mutableStateOf(uiState.selectedDeviceId ?: uiState.devices.firstOrNull()?.id.orEmpty())
    }
    val deviceNameById = remember(uiState.devices) {
        uiState.devices.associate { it.id to it.canonicalName }
    }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        // 8 位临时解锁码
        item {
            ElevatedCard(
                modifier = Modifier.fillMaxWidth(),
                colors = CardDefaults.elevatedCardColors(containerColor = MaterialTheme.colorScheme.surfaceContainerLow),
            ) {
                Column(
                    modifier = Modifier.padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    Text(
                        text = "临时解锁码",
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.SemiBold,
                    )
                    if (uiState.devices.isNotEmpty()) {
                        LazyRow(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            items(uiState.devices, key = { it.id }) { dev ->
                                FilterChip(
                                    selected = targetDeviceId == dev.id,
                                    onClick = { targetDeviceId = dev.id },
                                    label = { Text(dev.canonicalName) },
                                )
                            }
                        }
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        listOf(15, 30, 60).forEach { mins ->
                            FilterChip(
                                selected = selectedBucket == mins,
                                onClick = { selectedBucket = mins },
                                label = { Text("${mins} 分钟") },
                            )
                        }
                    }
                    Button(
                        enabled = targetDeviceId.isNotBlank(),
                        onClick = { viewModel.generateOfflineUnlockCode(targetDeviceId, selectedBucket) },
                    ) {
                        Text("生成解锁码")
                    }

                    val codeResp = uiState.latestOfflineCode
                    if (codeResp != null) {
                        Card(
                            modifier = Modifier.fillMaxWidth(),
                            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.primaryContainer),
                        ) {
                            Column(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(16.dp),
                                horizontalAlignment = Alignment.CenterHorizontally,
                            ) {
                                Text(
                                    text = codeResp.code.chunked(4).joinToString(" "),
                                    style = MaterialTheme.typography.headlineMedium,
                                    fontFamily = FontFamily.Monospace,
                                    fontWeight = FontWeight.Bold,
                                    color = MaterialTheme.colorScheme.onPrimaryContainer,
                                )
                                Text(
                                    text = "可用 ${codeResp.durationBucketMin} 分钟 · 有效期至 ${formatExpiryTime(codeResp.validUntil)}",
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onPrimaryContainer,
                                )
                            }
                        }
                    }
                }
            }
        }

        // 延时申请列表
        item {
            Text(
                text = "延时申请",
                style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.SemiBold,
            )
        }

        if (uiState.unlockRequests.isEmpty()) {
            item {
                Card(
                    modifier = Modifier.fillMaxWidth(),
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainerLow),
                ) {
                    Text(
                        text = "暂无延时申请",
                        modifier = Modifier.padding(16.dp),
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
        } else {
            items(uiState.unlockRequests, key = { it.id }) { req ->
                var grantMin by remember(req.id) { mutableIntStateOf(((req.requestedSec / 60L).toInt()).coerceIn(5, 60)) }
                var overrideHard by remember(req.id) { mutableStateOf(false) }
                val appLabel = uiState.resolveAppDisplayName(req.packageId, req.deviceId)
                val deviceLabel = deviceNameById[req.deviceId]

                Card(
                    modifier = Modifier.fillMaxWidth(),
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
                ) {
                    Column(
                        modifier = Modifier.padding(14.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Text(
                                text = appLabel,
                                style = MaterialTheme.typography.titleSmall,
                                fontWeight = FontWeight.SemiBold,
                                modifier = Modifier.weight(1f),
                            )
                            Text(
                                text = formatUnlockStatusLabel(req.status),
                                style = MaterialTheme.typography.labelMedium,
                            )
                        }
                        Text(
                            text = listOfNotNull(
                                deviceLabel,
                                "申请 ${formatDurationSec(req.requestedSec)}",
                                formatFriendlyTime(req.createdAt),
                            ).joinToString(" · "),
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                        if (req.reason.isNotBlank()) {
                            Text(
                                text = "备注：${req.reason}",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                        if (req.status == "pending") {
                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                listOf(15, 30, 60).forEach { mins ->
                                    FilterChip(
                                        selected = grantMin == mins,
                                        onClick = { grantMin = mins },
                                        label = { Text("${mins} 分钟") },
                                    )
                                }
                            }
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Checkbox(checked = overrideHard, onCheckedChange = { overrideHard = it })
                                Text("临时允许已禁用应用", style = MaterialTheme.typography.bodySmall)
                            }
                            Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                                FilledTonalButton(
                                    onClick = {
                                        viewModel.decideUnlockRequest(
                                            requestId = req.id,
                                            approve = true,
                                            grantedSec = grantMin * 60L,
                                            overrideHardBlock = overrideHard,
                                        )
                                    },
                                ) {
                                    Text("同意（${grantMin} 分钟）")
                                }
                                OutlinedButton(
                                    onClick = { viewModel.decideUnlockRequest(req.id, approve = false) },
                                ) {
                                    Text("拒绝")
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
