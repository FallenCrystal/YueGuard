package com.yueguard.android.ui

import android.Manifest
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.PowerManager
import android.provider.Settings
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ElevatedCard
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalLifecycleOwner
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import com.yueguard.android.engine.GateState
import com.yueguard.android.guard.GuardCoordinator
import com.yueguard.android.guard.GuardKeepAliveService
import com.yueguard.android.guard.PinVerifyUiResult
import kotlinx.coroutines.launch

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun GuardedScreen(
    uiState: AppUiState,
    viewModel: AppViewModel,
) {
    val context = LocalContext.current
    val lifecycleOwner = LocalLifecycleOwner.current
    val scope = rememberCoroutineScope()
    val snap = uiState.guardSnapshot

    var pairCode by remember { mutableStateOf("") }
    var deviceName by remember { mutableStateOf("我的设备") }

    var showUnpairPinDialog by remember { mutableStateOf(false) }
    var pinDialogError by remember { mutableStateOf<String?>(null) }
    var pinBusy by remember { mutableStateOf(false) }

    var hasNotifPermission by remember {
        mutableStateOf(GuardKeepAliveService.hasNotificationPermission(context))
    }
    var isIgnoringBatteryOpt by remember {
        mutableStateOf(isIgnoringBatteryOptimizations(context))
    }
    var a11yEnabledInSettings by remember {
        mutableStateOf(GuardCoordinator.isAccessibilityEnabledInSettings(context))
    }
    val isColorOsFamily = remember { isColorOsDevice() }

    DisposableEffect(lifecycleOwner, context) {
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_RESUME) {
                hasNotifPermission = GuardKeepAliveService.hasNotificationPermission(context)
                isIgnoringBatteryOpt = isIgnoringBatteryOptimizations(context)
                a11yEnabledInSettings = GuardCoordinator.isAccessibilityEnabledInSettings(context)
            }
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose { lifecycleOwner.lifecycle.removeObserver(observer) }
    }

    val notificationPermissionLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.RequestPermission(),
    ) { granted ->
        hasNotifPermission = granted
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = {
                    Column {
                        Text("月宝守护", style = MaterialTheme.typography.titleLarge)
                        Text(
                            text = if (snap.paired) snap.deviceName else "未绑定",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                },
                actions = {
                    IconButton(
                        onClick = {
                            viewModel.refreshGuardedPermissions()
                            hasNotifPermission = GuardKeepAliveService.hasNotificationPermission(context)
                            isIgnoringBatteryOpt = isIgnoringBatteryOptimizations(context)
                            a11yEnabledInSettings = GuardCoordinator.isAccessibilityEnabledInSettings(context)
                        },
                    ) {
                        Icon(Icons.Filled.Refresh, contentDescription = "刷新")
                    }
                },
            )
        },
    ) { padding ->
        LazyColumn(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding),
            contentPadding = PaddingValues(16.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp),
        ) {
            if (!uiState.statusMessage.isNullOrBlank()) {
                item {
                    Card(
                        modifier = Modifier.fillMaxWidth(),
                        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.secondaryContainer),
                    ) {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(start = 14.dp, top = 4.dp, bottom = 4.dp, end = 4.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Text(
                                text = uiState.statusMessage,
                                modifier = Modifier.weight(1f),
                                color = MaterialTheme.colorScheme.onSecondaryContainer,
                                style = MaterialTheme.typography.bodySmall,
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
            }
            if (!uiState.errorMessage.isNullOrBlank()) {
                item {
                    Card(
                        modifier = Modifier.fillMaxWidth(),
                        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.errorContainer),
                    ) {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(start = 14.dp, top = 4.dp, bottom = 4.dp, end = 4.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Text(
                                text = uiState.errorMessage,
                                modifier = Modifier.weight(1f),
                                color = MaterialTheme.colorScheme.onErrorContainer,
                                style = MaterialTheme.typography.bodySmall,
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
            }

            if (!snap.paired) {
                item {
                    ElevatedCard(
                        modifier = Modifier.fillMaxWidth(),
                        colors = CardDefaults.elevatedCardColors(containerColor = MaterialTheme.colorScheme.surfaceContainerLow),
                    ) {
                        Column(
                            modifier = Modifier.padding(16.dp),
                            verticalArrangement = Arrangement.spacedBy(12.dp),
                        ) {
                            Text("绑定设备", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                            OutlinedTextField(
                                value = pairCode,
                                onValueChange = { pairCode = it.uppercase() },
                                label = { Text("配对码") },
                                placeholder = { Text("YUE-XXXX-XX") },
                                singleLine = true,
                                modifier = Modifier.fillMaxWidth(),
                            )
                            OutlinedTextField(
                                value = deviceName,
                                onValueChange = { deviceName = it },
                                label = { Text("设备名称") },
                                singleLine = true,
                                modifier = Modifier.fillMaxWidth(),
                            )
                            Button(
                                modifier = Modifier.fillMaxWidth(),
                                enabled = !uiState.isLoading && pairCode.isNotBlank() && deviceName.isNotBlank(),
                                onClick = { viewModel.pairGuardedDevice(pairCode, deviceName) },
                            ) {
                                Text("绑定")
                            }
                            OutlinedButton(
                                modifier = Modifier.fillMaxWidth(),
                                onClick = { viewModel.switchToOnboardingAfterPinVerified() },
                            ) {
                                Text("返回角色选择")
                            }
                        }
                    }
                }
            } else {
                // 1. 守护状态
                item {
                    ElevatedCard(
                        modifier = Modifier.fillMaxWidth(),
                        colors = CardDefaults.elevatedCardColors(containerColor = MaterialTheme.colorScheme.surfaceContainerLow),
                    ) {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(16.dp),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Text("守护状态", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                            PresenceStateBadge(snap.presenceState)
                        }
                    }
                }

                // 2. 系统权限
                item {
                    Card(
                        modifier = Modifier.fillMaxWidth(),
                        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
                    ) {
                        Column(
                            modifier = Modifier.padding(16.dp),
                            verticalArrangement = Arrangement.spacedBy(10.dp),
                        ) {
                            Text("系统权限", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                            PermissionRow(
                                name = "使用情况访问",
                                granted = snap.permissions.usageStats,
                                onGrantClick = {
                                    runCatching { context.startActivity(Intent(Settings.ACTION_USAGE_ACCESS_SETTINGS)) }
                                },
                            )
                            PermissionRow(
                                name = "无障碍服务",
                                granted = snap.permissions.accessibility,
                                onGrantClick = {
                                    runCatching { context.startActivity(Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS)) }
                                },
                            )
                            if (!snap.permissions.accessibility && a11yEnabledInSettings) {
                                Text(
                                    text = "系统设置中已勾选无障碍，但服务未运行（可能被系统回收），请关闭后重新开启。",
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.error,
                                )
                            }
                            PermissionRow(
                                name = "悬浮窗权限",
                                granted = snap.permissions.overlay,
                                onGrantClick = {
                                    runCatching {
                                        val intent = Intent(
                                            Settings.ACTION_MANAGE_OVERLAY_PERMISSION,
                                            Uri.parse("package:${context.packageName}"),
                                        )
                                        context.startActivity(intent)
                                    }
                                },
                            )
                            PermissionRow(
                                name = "忽略电池优化",
                                granted = isIgnoringBatteryOpt,
                                onGrantClick = {
                                    openBatteryOptimizationSettings(context)
                                },
                            )
                        }
                    }
                }

                // 3. 运行设置
                item {
                    Card(
                        modifier = Modifier.fillMaxWidth(),
                        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
                    ) {
                        Column(
                            modifier = Modifier.padding(16.dp),
                            verticalArrangement = Arrangement.spacedBy(12.dp),
                        ) {
                            Text("运行设置", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                            ToggleSettingRow(
                                title = "通知常驻",
                                description = "在通知栏显示守护状态，提升后台稳定性",
                                checked = uiState.persistentNotification,
                                onCheckedChange = { enabled ->
                                    viewModel.setPersistentNotification(enabled)
                                    if (enabled && Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
                                        !GuardKeepAliveService.hasNotificationPermission(context)
                                    ) {
                                        notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
                                    }
                                },
                            )
                            if (uiState.persistentNotification && !hasNotifPermission) {
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                    verticalAlignment = Alignment.CenterVertically,
                                ) {
                                    Text(
                                        text = "未授予通知权限，系统可能不显示常驻通知",
                                        style = MaterialTheme.typography.labelSmall,
                                        color = MaterialTheme.colorScheme.error,
                                        modifier = Modifier.weight(1f),
                                    )
                                    TextButton(
                                        onClick = {
                                            runCatching {
                                                val intent = Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS).apply {
                                                    putExtra(Settings.EXTRA_APP_PACKAGE, context.packageName)
                                                }
                                                context.startActivity(intent)
                                            }
                                        },
                                    ) {
                                        Text("去开启")
                                    }
                                }
                            }
                            ToggleSettingRow(
                                title = "从后台隐藏",
                                description = "在多任务列表中隐藏，仍可从桌面图标或常驻通知打开",
                                checked = uiState.hideFromRecents,
                                onCheckedChange = { enabled -> viewModel.setHideFromRecents(enabled) },
                            )
                            if (isColorOsFamily) {
                                Card(
                                    modifier = Modifier.fillMaxWidth(),
                                    colors = CardDefaults.cardColors(
                                        containerColor = MaterialTheme.colorScheme.secondaryContainer,
                                    ),
                                ) {
                                    Column(
                                        modifier = Modifier.padding(12.dp),
                                        verticalArrangement = Arrangement.spacedBy(4.dp),
                                    ) {
                                        Text(
                                            text = "ColorOS 后台保活建议",
                                            style = MaterialTheme.typography.labelLarge,
                                            fontWeight = FontWeight.SemiBold,
                                            color = MaterialTheme.colorScheme.onSecondaryContainer,
                                        )
                                        Text(
                                            text = "请在系统设置中：① 允许「完全允许后台行为 / 不优化」；② 开启「自启动」；③ 允许「后台弹出界面」；④ 在多任务界面「锁定」月宝守护。",
                                            style = MaterialTheme.typography.labelSmall,
                                            color = MaterialTheme.colorScheme.onSecondaryContainer,
                                        )
                                    }
                                }
                            }
                        }
                    }
                }

                // 4. 家长管理
                item {
                    Card(
                        modifier = Modifier.fillMaxWidth(),
                        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainerLow),
                    ) {
                        Column(
                            modifier = Modifier.padding(16.dp),
                            verticalArrangement = Arrangement.spacedBy(10.dp),
                        ) {
                            Text("家长管理", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                            Button(
                                modifier = Modifier.fillMaxWidth(),
                                colors = ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.error),
                                onClick = {
                                    pinDialogError = null
                                    showUnpairPinDialog = true
                                },
                            ) {
                                Text("解除绑定")
                            }
                        }
                    }
                }
            }
        }
    }

    if (showUnpairPinDialog) {
        PinVerificationDialog(
            title = "解除绑定",
            subtitle = "请输入家长端设置的保护密码。",
            errorMessage = pinDialogError,
            isBusy = pinBusy,
            onDismiss = { showUnpairPinDialog = false },
            onSubmitPin = { pin ->
                if (snap.gateState != GateState.ACTIVE_ONLINE) {
                    pinDialogError = "当前处于待机状态，请亮屏联网后再解绑。"
                    return@PinVerificationDialog
                }
                pinBusy = true
                pinDialogError = null
                scope.launch {
                    val res = viewModel.verifyGuardedPin(pin)
                    pinBusy = false
                    when (res) {
                        is PinVerifyUiResult.Valid -> {
                            showUnpairPinDialog = false
                            viewModel.unpairGuardedDevice(pin)
                        }
                        is PinVerifyUiResult.Invalid -> {
                            pinDialogError = "密码错误，还可尝试 ${res.attemptsRemaining} 次"
                        }
                        is PinVerifyUiResult.Locked -> {
                            pinDialogError = "错误次数过多，请 ${res.retryAfterSec} 秒后再试"
                        }
                        is PinVerifyUiResult.NotConfigured -> {
                            pinDialogError = res.message
                        }
                        is PinVerifyUiResult.Error -> {
                            pinDialogError = res.message
                        }
                    }
                }
            },
        )
    }
}

@Composable
private fun ToggleSettingRow(
    title: String,
    description: String,
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit,
) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.spacedBy(12.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Column(
            modifier = Modifier.weight(1f),
            verticalArrangement = Arrangement.spacedBy(2.dp),
        ) {
            Text(title, style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.Medium)
            Text(
                text = description,
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        Switch(
            checked = checked,
            onCheckedChange = onCheckedChange,
        )
    }
}

@Composable
private fun PermissionRow(
    name: String,
    granted: Boolean,
    onGrantClick: () -> Unit,
) {
    val statusColors = LocalYueGuardStatusColors.current
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Row(
            modifier = Modifier.weight(1f),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Icon(
                imageVector = if (granted) Icons.Filled.CheckCircle else Icons.Filled.Warning,
                contentDescription = null,
                tint = if (granted) statusColors.active else MaterialTheme.colorScheme.error,
            )
            Text(name, style = MaterialTheme.typography.bodySmall)
        }
        if (!granted) {
            FilledTonalButton(onClick = onGrantClick) {
                Text("去开启")
            }
        } else {
            Text(
                text = "已开启",
                style = MaterialTheme.typography.labelMedium,
                color = statusColors.active,
            )
        }
    }
}

private fun isIgnoringBatteryOptimizations(context: Context): Boolean {
    val pm = context.getSystemService(Context.POWER_SERVICE) as? PowerManager ?: return false
    return runCatching { pm.isIgnoringBatteryOptimizations(context.packageName) }.getOrDefault(false)
}

private fun openBatteryOptimizationSettings(context: Context) {
    val direct = Intent(
        Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS,
        Uri.parse("package:${context.packageName}"),
    )
    if (runCatching { context.startActivity(direct) }.isSuccess) return
    runCatching { context.startActivity(Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS)) }
}

private fun isColorOsDevice(): Boolean {
    val manufacturer = Build.MANUFACTURER.orEmpty().lowercase()
    val brand = Build.BRAND.orEmpty().lowercase()
    val keywords = listOf("oppo", "oneplus", "realme")
    return keywords.any { manufacturer.contains(it) || brand.contains(it) }
}
