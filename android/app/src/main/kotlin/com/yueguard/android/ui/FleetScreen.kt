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
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ElevatedCard
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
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
import com.yueguard.android.net.DeviceSummary
import com.yueguard.android.net.PresenceStates

@Composable
fun FleetScreen(
    uiState: AppUiState,
    viewModel: AppViewModel,
) {
    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        item {
            FleetSummaryHeader(uiState.devices)
        }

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
                        Text("No Guarded Devices Paired", style = MaterialTheme.typography.titleMedium)
                        Text(
                            text = "Open Settings to generate a single-use pairing code and link a Guarded device.",
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
            }
        } else {
            items(uiState.devices, key = { it.id }) { device ->
                FleetDeviceCard(
                    device = device,
                    interruptions = uiState.interruptionsByDevice[device.id],
                    onPause = { viewModel.pauseDevice(device.id) },
                    onResume = { viewModel.resumeDevice(device.id) },
                    onUnpair = { viewModel.unpairDeviceFromGuardian(device.id) },
                    onLoadInterruptions = { viewModel.loadDeviceInterruptions(device.id) },
                )
            }
        }
    }
}

@Composable
private fun FleetSummaryHeader(devices: List<DeviceSummary>) {
    val active = devices.count { it.presenceState == PresenceStates.ACTIVE }
    val standby = devices.count { it.presenceState == PresenceStates.STANDBY }
    val disrupted = devices.count {
        it.presenceState == PresenceStates.INTERRUPTED_KILLED ||
            it.presenceState == PresenceStates.OFFLINE_TIMEOUT ||
            it.presenceState == PresenceStates.PERMISSION_REVOKED
    }

    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        StatPill("Total", devices.size.toString(), Modifier.weight(1f))
        StatPill("Active", active.toString(), Modifier.weight(1f))
        StatPill("Standby", standby.toString(), Modifier.weight(1f))
        StatPill("Alert", disrupted.toString(), Modifier.weight(1f))
    }
}

@Composable
private fun StatPill(label: String, value: String, modifier: Modifier = Modifier) {
    Card(
        modifier = modifier,
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
    ) {
        Column(
            modifier = Modifier.padding(vertical = 12.dp, horizontal = 10.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            Text(value, style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
            Text(label, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
}

@Composable
private fun FleetDeviceCard(
    device: DeviceSummary,
    interruptions: List<com.yueguard.android.net.InterruptionLog>?,
    onPause: () -> Unit,
    onResume: () -> Unit,
    onUnpair: () -> Unit,
    onLoadInterruptions: () -> Unit,
) {
    var expanded by remember { mutableStateOf(false) }

    ElevatedCard(
        modifier = Modifier.fillMaxWidth(),
        colors = CardDefaults.elevatedCardColors(containerColor = MaterialTheme.colorScheme.surfaceContainerLow),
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
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = device.canonicalName,
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.SemiBold,
                    )
                    Text(
                        text = "${device.platform.uppercase()} • Policy v${device.policyVersion}",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                PresenceStateBadge(device.presenceState)
            }

            if (!device.standbySince.isNullOrBlank() && device.presenceState == PresenceStates.STANDBY) {
                Text(
                    text = "Silent standby since ${device.standbySince}",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            } else if (!device.lastSeenAt.isNullOrBlank()) {
                Text(
                    text = "Last seen: ${device.lastSeenAt}",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                if (device.presenceState == PresenceStates.PAUSED) {
                    FilledTonalButton(onClick = onResume) { Text("Resume") }
                } else {
                    FilledTonalButton(onClick = onPause) { Text("Pause 30m") }
                }
                OutlinedButton(
                    onClick = {
                        expanded = !expanded
                        if (expanded && interruptions == null) {
                            onLoadInterruptions()
                        }
                    },
                ) {
                    Text(if (expanded) "Hide Audit" else "Interruptions")
                }
                Spacer(Modifier.weight(1f))
                TextButton(
                    onClick = onUnpair,
                    colors = ButtonDefaults.textButtonColors(contentColor = MaterialTheme.colorScheme.error),
                ) {
                    Text("Unpair")
                }
            }

            if (expanded) {
                HorizontalDivider()
                Text("Interruption Audit Log", style = MaterialTheme.typography.labelLarge)
                if (interruptions.isNullOrEmpty()) {
                    Text(
                        text = "No interruption events recorded.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                } else {
                    interruptions.take(5).forEach { log ->
                        Column(modifier = Modifier.padding(vertical = 4.dp)) {
                            Text(
                                text = "${log.stateEntered} — ${log.reason}",
                                style = MaterialTheme.typography.bodySmall,
                                fontWeight = FontWeight.Medium,
                            )
                            Text(
                                text = "Started: ${log.startedAt}" +
                                    (log.downtimeMs?.let { " • Downtime ${formatDurationMs(it)}" } ?: "") +
                                    (log.lastExitInfo?.let { " • Exit: ${it.reason}" } ?: ""),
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
