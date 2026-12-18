package com.yueguard.android.ui

import android.content.Intent
import android.net.Uri
import android.provider.Settings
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
    var deviceName by remember { mutableStateOf("Android Guarded") }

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
                        Text("YueGuard Shield", style = MaterialTheme.typography.titleLarge)
                        Text(
                            text = if (snap.paired) snap.deviceName else "Unpaired Guarded Device",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                },
                actions = {
                    IconButton(onClick = { viewModel.refreshGuardedPermissions() }) {
                        Icon(Icons.Filled.Refresh, contentDescription = "Refresh Permissions")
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
                                    contentDescription = "Dismiss status",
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
                                    contentDescription = "Dismiss error",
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
                            Text("Claim Pairing Code", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                            OutlinedTextField(
                                value = pairCode,
                                onValueChange = { pairCode = it.uppercase() },
                                label = { Text("Pairing Code (YUE-XXXX-XX)") },
                                singleLine = true,
                                modifier = Modifier.fillMaxWidth(),
                            )
                            OutlinedTextField(
                                value = deviceName,
                                onValueChange = { deviceName = it },
                                label = { Text("Device Name") },
                                singleLine = true,
                                modifier = Modifier.fillMaxWidth(),
                            )
                            Button(
                                modifier = Modifier.fillMaxWidth(),
                                enabled = !uiState.isLoading && pairCode.isNotBlank() && deviceName.isNotBlank(),
                                onClick = { viewModel.pairGuardedDevice(pairCode, deviceName) },
                            ) {
                                Text("Pair This Device")
                            }
                            OutlinedButton(
                                modifier = Modifier.fillMaxWidth(),
                                onClick = { viewModel.switchToOnboardingAfterPinVerified() },
                            ) {
                                Text("Back to Role Chooser")
                            }
                        }
                    }
                }
            } else {
                // 1. Protection Shield Status Card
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
                                Text("Protection Shield Status", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                                PresenceStateBadge(snap.presenceState)
                            }
                            Text(
                                text = "Device ID: ${snap.deviceId} • Policy v${snap.policyVersion}",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                            Text(
                                text = "WebSocket: ${if (snap.wsConnected) "Connected" else "Disconnected"} • Active App: ${snap.activeApp ?: "None"}",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                    }
                }

                // 2. Android Permission Wizard
                item {
                    Card(
                        modifier = Modifier.fillMaxWidth(),
                        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
                    ) {
                        Column(
                            modifier = Modifier.padding(16.dp),
                            verticalArrangement = Arrangement.spacedBy(10.dp),
                        ) {
                            Text("Android OS Permissions", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                            PermissionRow(
                                name = "Usage Access (PACKAGE_USAGE_STATS)",
                                granted = snap.permissions.usageStats,
                                onGrantClick = {
                                    runCatching { context.startActivity(Intent(Settings.ACTION_USAGE_ACCESS_SETTINGS)) }
                                },
                            )
                            PermissionRow(
                                name = "Accessibility Service (Foreground Events)",
                                granted = snap.permissions.accessibility,
                                onGrantClick = {
                                    runCatching { context.startActivity(Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS)) }
                                },
                            )
                            PermissionRow(
                                name = "Display Over Apps (Lock Shield)",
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

                // 3. Standby Zero-Network Telemetry Card
                item {
                    Card(
                        modifier = Modifier.fillMaxWidth(),
                        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
                    ) {
                        Column(
                            modifier = Modifier.padding(16.dp),
                            verticalArrangement = Arrangement.spacedBy(6.dp),
                        ) {
                            Text("Standby Zero-Network Telemetry", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                            Text("NetworkGate State: ${snap.gateState.name}", style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.Medium)
                            Text(
                                text = "HTTP Requests Sent: ${snap.networkRequestsSent} • WS Frames Sent: ${snap.wsFramesSent}",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                            Text(
                                text = "Standby Blocked Attempts: ${snap.standbyBlockedAttempts} • Outbox Queued: ${snap.outboxLen}",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                    }
                }

                // 4. Today's App Quotas & Offline Unlock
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
                                Text("Today's App Quotas", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                                FilledTonalButton(
                                    onClick = {
                                        offlineUnlockError = null
                                        showOfflineUnlockDialog = true
                                    },
                                ) {
                                    Text("8-Digit Unlock")
                                }
                            }
                            if (snap.dailyAppUsedMs.isEmpty()) {
                                Text(
                                    text = "No foreground app usage recorded yet today.",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            } else {
                                snap.dailyAppUsedMs.entries.sortedByDescending { it.value }.take(6).forEach { (pkg, usedMs) ->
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
                                            Text(pkg, style = MaterialTheme.typography.bodySmall, fontWeight = FontWeight.Medium)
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

                // 5. PIN-Protected Mode Switch & Unpair
                item {
                    Card(
                        modifier = Modifier.fillMaxWidth(),
                        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainerLow),
                    ) {
                        Column(
                            modifier = Modifier.padding(16.dp),
                            verticalArrangement = Arrangement.spacedBy(10.dp),
                        ) {
                            Text("Guardian Controls (PIN Protected)", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                            OutlinedButton(
                                modifier = Modifier.fillMaxWidth(),
                                onClick = {
                                    pinDialogError = null
                                    pinDialogPurpose = "switch"
                                },
                            ) {
                                Text("Switch to Guardian Mode (PIN Required)")
                            }
                            Button(
                                modifier = Modifier.fillMaxWidth(),
                                colors = ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.error),
                                onClick = {
                                    pinDialogError = null
                                    pinDialogPurpose = "unpair"
                                },
                            ) {
                                Text("Unpair Device (PIN Required)")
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
                        localBanner = "Offline unlock granted for ${res.durationBucketMin} minutes!"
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
            title = if (activePurpose == "unpair") "Unpair Guarded Device" else "Switch App Mode",
            subtitle = "Enter the Guardian Protection PIN. Verified online or offline via Argon2id (3 failures trigger lockout & critical tamper alert).",
            errorMessage = pinDialogError,
            isBusy = pinBusy,
            onDismiss = { pinDialogPurpose = null },
            onSubmitPin = { pin ->
                if (activePurpose == "unpair" && snap.gateState != GateState.ACTIVE_ONLINE) {
                    pinDialogError = "Device is in Standby Silent. Wake online to verify PIN and revoke device token."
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
                            pinDialogError = "Invalid PIN. ${res.attemptsRemaining} attempts remaining."
                        }
                        is PinVerifyUiResult.Locked -> {
                            pinDialogError = "PIN locked for ${res.retryAfterSec}s (Guardian notified)."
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
                Text("Grant")
            }
        } else {
            Text(
                text = "Granted",
                style = MaterialTheme.typography.labelMedium,
                color = statusColors.active,
            )
        }
    }
}
