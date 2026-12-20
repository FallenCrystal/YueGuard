package com.yueguard.android.ui

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Home
import androidx.compose.material.icons.filled.Notifications
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material3.Badge
import androidx.compose.material3.BadgedBox
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import com.yueguard.android.net.MODULE_ID_APP_USAGE
import com.yueguard.android.net.PolicyRule

private data class RuleEditorRoute(
    val deviceId: String,
    val editingRule: PolicyRule?,
)

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun GuardianShell(
    uiState: AppUiState,
    viewModel: AppViewModel,
) {
    var selectedTab by remember { mutableIntStateOf(0) }
    var detailDeviceId by remember { mutableStateOf<String?>(null) }
    var ruleEditorRoute by remember { mutableStateOf<RuleEditorRoute?>(null) }

    val pendingUnlocks = uiState.unlockRequests.count { it.status == "pending" }
    val alertBadgeCount = uiState.unacknowledgedAlertCount + pendingUnlocks
    val activeDetailDevice = detailDeviceId?.let { id ->
        uiState.devices.firstOrNull { it.id == id }
    }

    LaunchedEffect(detailDeviceId, uiState.devices) {
        if (detailDeviceId != null && uiState.devices.none { it.id == detailDeviceId }) {
            ruleEditorRoute = null
            detailDeviceId = null
        }
    }

    if (ruleEditorRoute != null) {
        val route = ruleEditorRoute!!
        val deviceRules = remember(uiState.selectedDevicePolicy, route.deviceId) {
            if (uiState.selectedDevicePolicy?.deviceId == route.deviceId) {
                uiState.selectedDevicePolicy.rules
                    .filter { it.moduleId == MODULE_ID_APP_USAGE }
                    .sortedWith(compareByDescending<PolicyRule> { it.priority }.thenBy { it.canonicalId })
            } else {
                emptyList()
            }
        }
        val installedApps = remember(uiState.deviceAppsByDevice, route.deviceId) {
            uiState.deviceAppsByDevice[route.deviceId].orEmpty()
        }
        PolicyRuleEditorScreen(
            initialRule = route.editingRule,
            existingRules = deviceRules,
            installedApps = installedApps,
            resolveAppName = { pkg -> uiState.resolveAppDisplayName(pkg, route.deviceId) },
            onClose = { ruleEditorRoute = null },
            onCreate = { req, orderedIds ->
                ruleEditorRoute = null
                viewModel.createPolicyRule(route.deviceId, req, orderedIds)
            },
            onUpdate = { ruleId, req, orderedIds ->
                ruleEditorRoute = null
                viewModel.updatePolicyRule(route.deviceId, ruleId, req, orderedIds)
            },
            onDelete = { ruleId ->
                ruleEditorRoute = null
                viewModel.deletePolicyRule(route.deviceId, ruleId)
            },
        )
        return
    }

    val showingDeviceDetail = selectedTab == 0 && activeDetailDevice != null
    BackHandler(enabled = showingDeviceDetail) {
        detailDeviceId = null
    }

    Scaffold(
        topBar = {
            if (showingDeviceDetail) {
                val device = activeDetailDevice!!
                TopAppBar(
                    navigationIcon = {
                        IconButton(onClick = { detailDeviceId = null }) {
                            Icon(
                                imageVector = Icons.AutoMirrored.Filled.ArrowBack,
                                contentDescription = "返回",
                            )
                        }
                    },
                    title = {
                        Column {
                            Text(
                                text = device.canonicalName,
                                style = MaterialTheme.typography.titleLarge,
                            )
                            Text(
                                text = formatPlatformLabel(device.platform),
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                    },
                    actions = {
                        IconButton(
                            onClick = {
                                viewModel.loadDeviceAnalyticsAndPolicy(device.id)
                                viewModel.loadDeviceInterruptions(device.id)
                            },
                        ) {
                            Icon(Icons.Filled.Refresh, contentDescription = "刷新")
                        }
                    },
                )
            } else {
                TopAppBar(
                    title = {
                        Column {
                            Text(
                                text = uiState.guardianGroup?.name?.ifBlank { "月宝守护" } ?: "月宝守护",
                                style = MaterialTheme.typography.titleLarge,
                            )
                            Text(
                                text = if (uiState.guardianWsConnected) "已连接" else "正在连接…",
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                    },
                    actions = {
                        IconButton(onClick = { viewModel.refreshGuardianData() }) {
                            Icon(Icons.Filled.Refresh, contentDescription = "刷新")
                        }
                    },
                )
            }
        },
        bottomBar = {
            NavigationBar {
                NavigationBarItem(
                    selected = selectedTab == 0,
                    onClick = {
                        if (selectedTab == 0) {
                            detailDeviceId = null
                        } else {
                            selectedTab = 0
                        }
                    },
                    icon = { Icon(Icons.Filled.Home, contentDescription = null) },
                    label = { Text("设备") },
                )
                NavigationBarItem(
                    selected = selectedTab == 1,
                    onClick = { selectedTab = 1 },
                    icon = {
                        BadgedBox(
                            badge = {
                                if (alertBadgeCount > 0) {
                                    Badge { Text(alertBadgeCount.coerceAtMost(99).toString()) }
                                }
                            },
                        ) {
                            Icon(Icons.Filled.Notifications, contentDescription = null)
                        }
                    },
                    label = { Text("提醒") },
                )
                NavigationBarItem(
                    selected = selectedTab == 2,
                    onClick = { selectedTab = 2 },
                    icon = { Icon(Icons.Filled.Settings, contentDescription = null) },
                    label = { Text("设置") },
                )
            }
        },
    ) { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding),
        ) {
            if (uiState.errorMessage != null) {
                Card(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 16.dp, vertical = 6.dp),
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.errorContainer),
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(start = 12.dp, top = 4.dp, bottom = 4.dp, end = 4.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text(
                            text = uiState.errorMessage,
                            modifier = Modifier.weight(1f),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onErrorContainer,
                        )
                        IconButton(onClick = { viewModel.clearBannerMessages() }) {
                            Icon(
                                imageVector = Icons.Filled.Close,
                                contentDescription = "关闭",
                                tint = MaterialTheme.colorScheme.onErrorContainer,
                            )
                        }
                    }
                }
            }
            if (uiState.statusMessage != null) {
                Card(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 16.dp, vertical = 6.dp),
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.secondaryContainer),
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(start = 12.dp, top = 4.dp, bottom = 4.dp, end = 4.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text(
                            text = uiState.statusMessage,
                            modifier = Modifier.weight(1f),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSecondaryContainer,
                        )
                        IconButton(onClick = { viewModel.clearBannerMessages() }) {
                            Icon(
                                imageVector = Icons.Filled.Close,
                                contentDescription = "关闭",
                                tint = MaterialTheme.colorScheme.onSecondaryContainer,
                            )
                        }
                    }
                }
            }

            Box(modifier = Modifier.weight(1f)) {
                when {
                    selectedTab == 0 && activeDetailDevice != null -> DeviceDetailScreen(
                        device = activeDetailDevice,
                        uiState = uiState,
                        viewModel = viewModel,
                        onAddRule = {
                            ruleEditorRoute = RuleEditorRoute(
                                deviceId = activeDetailDevice.id,
                                editingRule = null,
                            )
                        },
                        onEditRule = { rule ->
                            ruleEditorRoute = RuleEditorRoute(
                                deviceId = activeDetailDevice.id,
                                editingRule = rule,
                            )
                        },
                        onUnpaired = { detailDeviceId = null },
                    )
                    selectedTab == 0 -> FleetScreen(
                        uiState = uiState,
                        onDeviceClick = { device ->
                            detailDeviceId = device.id
                            viewModel.selectDevice(device.id)
                            viewModel.loadDeviceInterruptions(device.id)
                        },
                    )
                    selectedTab == 1 -> AlertsScreen(uiState, viewModel)
                    else -> SettingsScreen(uiState, viewModel)
                }
            }
        }
    }
}
