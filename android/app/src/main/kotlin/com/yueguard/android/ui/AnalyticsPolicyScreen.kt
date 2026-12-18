package com.yueguard.android.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ElevatedCard
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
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

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        // Device selector chips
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

        // Period selector
        item {
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                listOf("daily", "weekly", "monthly").forEach { period ->
                    FilterChip(
                        selected = uiState.selectedPeriod == period,
                        onClick = { viewModel.selectSummaryPeriod(period) },
                        label = { Text(period.replaceFirstChar { it.uppercase() }) },
                    )
                }
            }
        }

        // Usage KPI + 24-hour Bar Chart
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
                    Text("Usage Overview", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                    if (summary == null) {
                        Text(
                            text = "Select a paired device to view usage analytics.",
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    } else {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                        ) {
                            Column {
                                Text(
                                    text = formatDurationMs(summary.totalDurationMs),
                                    style = MaterialTheme.typography.headlineMedium,
                                    fontWeight = FontWeight.Bold,
                                )
                                Text(
                                    text = "${summary.period.uppercase()} (${summary.startDate})",
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                            val deltaSign = if (summary.deltaMs >= 0L) "+" else "-"
                            Text(
                                text = "vs prior: $deltaSign${formatDurationMs(kotlin.math.abs(summary.deltaMs))}",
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

        // Per-App Usage & Quota Progress Bars
        if (summary != null && summary.byApp.isNotEmpty()) {
            item {
                Text("Per-App Usage", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
            }
            items(summary.byApp, key = { it.packageId }) { app ->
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
                            Text(app.displayName.ifBlank { app.packageId }, fontWeight = FontWeight.Medium)
                            Text(formatDurationMs(app.durationMs), style = MaterialTheme.typography.labelLarge)
                        }
                        if (app.dailyLimitSec != null && app.dailyLimitSec > 0L) {
                            val fraction = ((app.durationMs / 1000.0) / app.dailyLimitSec.toDouble()).toFloat().coerceIn(0f, 1f)
                            LinearProgressIndicator(
                                progress = { fraction },
                                modifier = Modifier.fillMaxWidth(),
                            )
                            Text(
                                text = "Quota: ${formatDurationSec(app.dailyLimitSec)} (${app.utilizationPct.toInt()}%)",
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                    }
                }
            }
        }

        // Policy & Bedtime Rule Editor Header
        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column {
                    Text("Policy & Bedtime Rules", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                    val ver = uiState.selectedDevicePolicy?.policyVersion ?: 0L
                    Text("Version v$ver", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
                FilledTonalButton(
                    enabled = selectedDeviceId != null,
                    onClick = { showAddRuleDialog = true },
                ) {
                    Icon(Icons.Filled.Add, contentDescription = null)
                    Text("Add Rule")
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
                        text = "No active rules configured for this device.",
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
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = "${rule.ruleType} (priority ${rule.priority})",
                                style = MaterialTheme.typography.titleSmall,
                                fontWeight = FontWeight.SemiBold,
                            )
                            Text(
                                text = rule.payload.toString(),
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                maxLines = 2,
                            )
                        }
                        if (selectedDeviceId != null) {
                            IconButton(onClick = { viewModel.deletePolicyRule(selectedDeviceId, rule.canonicalId) }) {
                                Icon(Icons.Filled.Delete, contentDescription = "Delete Rule", tint = MaterialTheme.colorScheme.error)
                            }
                        }
                    }
                }
            }
        }
    }

    if (showAddRuleDialog && selectedDeviceId != null) {
        AddPolicyRuleDialog(
            onDismiss = { showAddRuleDialog = false },
            onSubmit = { req ->
                showAddRuleDialog = false
                viewModel.createPolicyRule(selectedDeviceId, req)
            },
        )
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun AddPolicyRuleDialog(
    onDismiss: () -> Unit,
    onSubmit: (CreatePolicyRuleRequest) -> Unit,
) {
    var ruleType by remember { mutableStateOf(RuleTypes.DAILY_QUOTA) }
    var packageId by remember { mutableStateOf("com.example.game") }
    var weekdayMin by remember { mutableStateOf("60") }
    var weekendMin by remember { mutableStateOf("120") }
    var maxSessionMin by remember { mutableStateOf("30") }
    var cooldownMin by remember { mutableStateOf("10") }
    var startTime by remember { mutableStateOf("22:00") }
    var endTime by remember { mutableStateOf("07:00") }
    var action by remember { mutableStateOf("hard_block") }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Create App Usage Rule") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    listOf(
                        RuleTypes.DAILY_QUOTA to "Quota",
                        RuleTypes.SCHEDULE_BLOCK to "Bedtime",
                        RuleTypes.APP_BLOCK to "Block",
                    ).forEach { (type, lbl) ->
                        FilterChip(
                            selected = ruleType == type,
                            onClick = { ruleType = type },
                            label = { Text(lbl) },
                        )
                    }
                }
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    listOf(
                        RuleTypes.SESSION_LIMIT to "Session",
                        RuleTypes.WHITELIST to "Whitelist",
                    ).forEach { (type, lbl) ->
                        FilterChip(
                            selected = ruleType == type,
                            onClick = { ruleType = type },
                            label = { Text(lbl) },
                        )
                    }
                }

                OutlinedTextField(
                    value = packageId,
                    onValueChange = { packageId = it },
                    label = { Text(if (ruleType == RuleTypes.SCHEDULE_BLOCK) "Package ID or * for all" else "Package ID") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )

                when (ruleType) {
                    RuleTypes.DAILY_QUOTA -> {
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            OutlinedTextField(
                                value = weekdayMin,
                                onValueChange = { weekdayMin = it.filter(Char::isDigit) },
                                label = { Text("Weekday (m)") },
                                singleLine = true,
                                modifier = Modifier.weight(1f),
                            )
                            OutlinedTextField(
                                value = weekendMin,
                                onValueChange = { weekendMin = it.filter(Char::isDigit) },
                                label = { Text("Weekend (m)") },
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
                                label = { Text("Max (m)") },
                                singleLine = true,
                                modifier = Modifier.weight(1f),
                            )
                            OutlinedTextField(
                                value = cooldownMin,
                                onValueChange = { cooldownMin = it.filter(Char::isDigit) },
                                label = { Text("Cooldown (m)") },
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
                                label = { Text("Start HH:MM") },
                                singleLine = true,
                                modifier = Modifier.weight(1f),
                            )
                            OutlinedTextField(
                                value = endTime,
                                onValueChange = { endTime = it },
                                label = { Text("End HH:MM") },
                                singleLine = true,
                                modifier = Modifier.weight(1f),
                            )
                        }
                    }
                }

                if (ruleType != RuleTypes.WHITELIST) {
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        listOf("hard_block" to "Hard Block", "soft_block" to "Soft Block").forEach { (act, lbl) ->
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
                onClick = {
                    val targetObj = if (packageId.trim() == "*") {
                        buildJsonObject {
                            put("type", "global")
                            put("value", "*")
                        }
                    } else {
                        buildJsonObject {
                            put("type", "package")
                            put("value", packageId.trim())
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
                            put("label", "Bedtime")
                        }
                        RuleTypes.APP_BLOCK -> buildJsonObject {
                            put("target", targetObj)
                            put("action", action)
                            put("reason", "Blocked by Guardian")
                        }
                        else -> buildJsonObject {
                            put("target", targetObj)
                            put("always_allowed", true)
                            put("reason", "Always allowed")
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
                        )
                    )
                },
            ) {
                Text("Save Rule")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("Cancel") }
        },
    )
}
