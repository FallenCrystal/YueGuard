package com.yueguard.android.ui

import android.content.Intent
import android.net.Uri
import android.provider.Settings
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
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.yueguard.android.engine.GateState
import com.yueguard.android.engine.PolicyEvaluator
import com.yueguard.android.guard.OfflineUnlockResult
import com.yueguard.android.guard.PinVerifyUiResult
import java.time.DayOfWeek
import java.time.LocalDate
import kotlinx.coroutines.launch

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun GuardedScreen(
    uiState: AppUiState,
    viewModel: AppViewModel,
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val snap = uiState.guardSnapshot

    var pairCode by remember { mutableStateOf("") }
    var deviceName by remember { mutableStateOf("我的设备") }

    var showOfflineUnlockDialog by remember { mutableStateOf(false) }
    var offlineUnlockError by remember { mutableStateOf<String?>(null) }

    var pinDialogPurpose by remember { mutableStateOf<String?>(null) } // "switch" | "unpair"
    var pinDialogError by remember { mutableStateOf<String?>(null) }
    var pinBusy by remember { mutableStateOf(false) }
    var localBanner by remember { mutableStateOf<String?>(null) }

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
                    IconButton(onClick = { viewModel.refreshGuardedPermissions() }) {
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
            val bannerText = localBanner ?: uiState.statusMessage
            if (!bannerText.isNullOrBlank()) {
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
                                text = bannerText,
                                modifier = Modifier.weight(1f),
                                color = MaterialTheme.colorScheme.onSecondaryContainer,
                                style = MaterialTheme.typography.bodySmall,
                            )
                            IconButton(
                                onClick = {
                                    localBanner = null
                                    viewModel.clearBannerMessages()
                                },
                            ) {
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
                        Column(
                            modifier = Modifier.padding(16.dp),
                            verticalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Text("守护状态", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                                PresenceStateBadge(snap.presenceState)
                            }
                            val activeLabel = snap.activeApp?.let { viewModel.guardCoordinator.displayNameForPackage(it) } ?: "无"
                            Text(
                                text = "当前应用：$activeLabel",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                    }
                }

                // 2. 所需权限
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
                        }
                    }
                }

                // 3. 今日使用限额
                item {
                    val isWeekend = remember {
                        val dow = LocalDate.now().dayOfWeek
                        dow == DayOfWeek.SATURDAY || dow == DayOfWeek.SUNDAY
                    }
                    Card(
                        modifier = Modifier.fillMaxWidth(),
                        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
                    ) {
                        Column(
                            modifier = Modifier.padding(16.dp),
                            verticalArrangement = Arrangement.spacedBy(10.dp),
                        ) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Text("今日使用", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                                FilledTonalButton(
                                    onClick = {
                                        offlineUnlockError = null
                                        showOfflineUnlockDialog = true
                                    },
                                ) {
                                    Text("输入解锁码")
                                }
                            }
                            if (snap.dailyAppUsedMs.isEmpty()) {
                                Text(
                                    text = "今日暂无使用记录",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            } else {
                                snap.dailyAppUsedMs.entries.sortedByDescending { it.value }.take(6).forEach { (pkg, usedMs) ->
                                    val appName = viewModel.guardCoordinator.displayNameForPackage(pkg)
                                    val limitSec = PolicyEvaluator.computeEffectiveDailyLimitSec(
                                        packageId = pkg,
                                        category = viewModel.guardCoordinator.categoryForPackage(pkg),
                                        isWeekend = isWeekend,
                                        bundle = snap.policyBundle,
                                        appGroups = snap.appGroups,
                                    )
                                    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                        Row(
                                            modifier = Modifier.fillMaxWidth(),
                                            horizontalArrangement = Arrangement.SpaceBetween,
                                        ) {
                                            Text(appName, style = MaterialTheme.typography.bodySmall, fontWeight = FontWeight.Medium)
                                            Text(
                                                text = formatDurationMs(usedMs) +
                                                    (limitSec?.let { " / ${formatDurationSec(it)}" } ?: ""),
                                                style = MaterialTheme.typography.labelSmall,
                                            )
                                        }
                                        if (limitSec != null && limitSec > 0L) {
                                            LinearProgressIndicator(
                                                progress = { ((usedMs / 1000f) / limitSec.toFloat()).coerceIn(0f, 1f) },
                                                modifier = Modifier.fillMaxWidth(),
                                            )
                                        }
                                    }
                                }
                            }
                        }
                    }
                }

                // 4. 管理操作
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
                            OutlinedButton(
                                modifier = Modifier.fillMaxWidth(),
                                onClick = {
                                    pinDialogError = null
                                    pinDialogPurpose = "switch"
                                },
                            ) {
                                Text("切换为管控端")
                            }
                            Button(
                                modifier = Modifier.fillMaxWidth(),
                                colors = ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.error),
                                onClick = {
                                    pinDialogError = null
                                    pinDialogPurpose = "unpair"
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

    if (showOfflineUnlockDialog) {
        OfflineUnlockDialog(
            errorMessage = offlineUnlockError,
            onDismiss = { showOfflineUnlockDialog = false },
            onSubmitCode = { code ->
                when (val res = viewModel.redeemOfflineCodeInGuarded(code)) {
                    is OfflineUnlockResult.Success -> {
                        showOfflineUnlockDialog = false
                        localBanner = "已解锁，可用 ${res.durationBucketMin} 分钟"
                    }
                    is OfflineUnlockResult.AlreadyUsed -> offlineUnlockError = res.reason
                    is OfflineUnlockResult.Invalid -> offlineUnlockError = res.reason
                }
            },
        )
    }

    val activePurpose = pinDialogPurpose
    if (activePurpose != null) {
        PinVerificationDialog(
            title = if (activePurpose == "unpair") "解除绑定" else "切换模式",
            subtitle = "请输入家长端设置的保护密码。",
            errorMessage = pinDialogError,
            isBusy = pinBusy,
            onDismiss = { pinDialogPurpose = null },
            onSubmitPin = { pin ->
                if (activePurpose == "unpair" && snap.gateState != GateState.ACTIVE_ONLINE) {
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
                            pinDialogPurpose = null
                            if (activePurpose == "unpair") {
                                viewModel.unpairGuardedDevice(pin)
                            } else {
                                viewModel.switchToOnboardingAfterPinVerified()
                            }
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
