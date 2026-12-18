package com.yueguard.android.ui

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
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
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import com.yueguard.android.net.PresenceStates
import java.util.Locale

fun formatDurationSec(totalSec: Long): String {
    val clamped = totalSec.coerceAtLeast(0L)
    val h = clamped / 3600L
    val m = (clamped % 3600L) / 60L
    val s = clamped % 60L
    return if (h > 0L) {
        String.format(Locale.US, "%dh %02dm %02ds", h, m, s)
    } else if (m > 0L) {
        String.format(Locale.US, "%dm %02ds", m, s)
    } else {
        String.format(Locale.US, "%ds", s)
    }
}

fun formatDurationMs(totalMs: Long): String {
    val totalMin = (totalMs.coerceAtLeast(0L) / 60_000L)
    val h = totalMin / 60L
    val m = totalMin % 60L
    return when {
        h > 0L -> String.format(Locale.US, "%dh %dm", h, m)
        totalMin > 0L -> String.format(Locale.US, "%dm", totalMin)
        else -> String.format(Locale.US, "%ds", (totalMs.coerceAtLeast(0L) / 1000L))
    }
}

@Composable
fun YueGuardLogoMark(size: Dp = 44.dp) {
    val primary = MaterialTheme.colorScheme.primary
    val onPrimary = MaterialTheme.colorScheme.onPrimary
    Canvas(modifier = Modifier.size(size)) {
        val w = this.size.width
        val h = this.size.height
        val shield = Path().apply {
            moveTo(w * 0.50f, h * 0.08f)
            lineTo(w * 0.88f, h * 0.24f)
            lineTo(w * 0.88f, h * 0.52f)
            cubicTo(w * 0.88f, h * 0.74f, w * 0.72f, h * 0.90f, w * 0.50f, h * 0.95f)
            cubicTo(w * 0.28f, h * 0.90f, w * 0.12f, h * 0.74f, w * 0.12f, h * 0.52f)
            lineTo(w * 0.12f, h * 0.24f)
            close()
        }
        drawPath(path = shield, color = primary)
        drawCircle(
            color = onPrimary,
            radius = w * 0.18f,
            center = Offset(w * 0.48f, h * 0.50f),
        )
        drawCircle(
            color = primary,
            radius = w * 0.15f,
            center = Offset(w * 0.56f, h * 0.46f),
        )
    }
}

@Composable
fun PresenceStateBadge(state: String, modifier: Modifier = Modifier) {
    val statusColors = LocalYueGuardStatusColors.current
    val cs = MaterialTheme.colorScheme

    val (bg, fg, dot, label) = when (state) {
        PresenceStates.ACTIVE -> Quad(
            statusColors.activeContainer,
            statusColors.onActiveContainer,
            statusColors.active,
            "Active",
        )
        PresenceStates.STANDBY -> Quad(
            statusColors.standbyContainer,
            statusColors.onStandbyContainer,
            statusColors.standby,
            "Standby (0-Net)",
        )
        PresenceStates.DISCONNECT_GRACE -> Quad(
            statusColors.warningContainer,
            statusColors.onWarningContainer,
            statusColors.warning,
            "Reconnecting",
        )
        PresenceStates.INTERRUPTED_KILLED -> Quad(
            cs.errorContainer,
            cs.onErrorContainer,
            cs.error,
            "Interrupted / Killed",
        )
        PresenceStates.OFFLINE_TIMEOUT -> Quad(
            cs.errorContainer,
            cs.onErrorContainer,
            cs.error,
            "Offline Timeout",
        )
        PresenceStates.PERMISSION_REVOKED -> Quad(
            cs.errorContainer,
            cs.onErrorContainer,
            cs.error,
            "Permission Revoked",
        )
        PresenceStates.PAUSED -> Quad(
            cs.secondaryContainer,
            cs.onSecondaryContainer,
            cs.secondary,
            "Paused",
        )
        else -> Quad(
            cs.surfaceVariant,
            cs.onSurfaceVariant,
            cs.outline,
            "Unpaired",
        )
    }

    Surface(
        modifier = modifier,
        color = bg,
        shape = MaterialTheme.shapes.small,
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            Box(
                modifier = Modifier
                    .size(8.dp)
                    .background(dot, CircleShape),
            )
            Text(
                text = label,
                style = MaterialTheme.typography.labelMedium,
                color = fg,
                fontWeight = FontWeight.SemiBold,
            )
        }
    }
}

private data class Quad<A, B, C, D>(val a: A, val b: B, val c: C, val d: D)

@Composable
fun HourlyUsageBarChart(
    hourlyMs: List<Long>,
    modifier: Modifier = Modifier,
) {
    val bars = remember(hourlyMs) {
        List(24) { idx -> hourlyMs.getOrElse(idx) { 0L }.coerceAtLeast(0L) }
    }
    val maxVal = (bars.maxOrNull() ?: 0L).coerceAtLeast(1L)
    val barColor = MaterialTheme.colorScheme.primary
    val trackColor = MaterialTheme.colorScheme.surfaceContainerHighest

    Column(modifier = modifier.fillMaxWidth()) {
        Canvas(
            modifier = Modifier
                .fillMaxWidth()
                .height(110.dp),
        ) {
            val count = 24
            val gap = 4.dp.toPx()
            val barWidth = ((size.width - gap * (count - 1)) / count).coerceAtLeast(2f)
            val corner = CornerRadius(4.dp.toPx(), 4.dp.toPx())
            for (h in 0 until count) {
                val x = h * (barWidth + gap)
                drawRoundRect(
                    color = trackColor,
                    topLeft = Offset(x, 0f),
                    size = Size(barWidth, size.height),
                    cornerRadius = corner,
                )
                val fraction = (bars[h].toFloat() / maxVal.toFloat()).coerceIn(0f, 1f)
                if (fraction > 0f) {
                    val barH = (size.height * fraction).coerceAtLeast(4.dp.toPx())
                    drawRoundRect(
                        color = barColor,
                        topLeft = Offset(x, size.height - barH),
                        size = Size(barWidth, barH),
                        cornerRadius = corner,
                    )
                }
            }
        }
        Spacer(Modifier.height(4.dp))
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
        ) {
            listOf("00h", "06h", "12h", "18h", "23h").forEach { lbl ->
                Text(
                    text = lbl,
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
    }
}

@Composable
fun PinVerificationDialog(
    title: String,
    subtitle: String,
    errorMessage: String?,
    isBusy: Boolean = false,
    onDismiss: () -> Unit,
    onSubmitPin: (String) -> Unit,
) {
    var pin by remember { mutableStateOf("") }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(title) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text(
                    text = subtitle,
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                OutlinedTextField(
                    value = pin,
                    onValueChange = { if (it.length <= 12) pin = it },
                    label = { Text("Guardian Protection PIN") },
                    singleLine = true,
                    visualTransformation = PasswordVisualTransformation(),
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.NumberPassword),
                    modifier = Modifier.fillMaxWidth(),
                )
                if (!errorMessage.isNullOrBlank()) {
                    Text(
                        text = errorMessage,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.error,
                    )
                }
            }
        },
        confirmButton = {
            Button(
                enabled = !isBusy && pin.length >= 4,
                onClick = { onSubmitPin(pin) },
            ) {
                Text(if (isBusy) "Verifying..." else "Verify PIN")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text("Cancel")
            }
        },
    )
}

@Composable
fun OfflineUnlockDialog(
    errorMessage: String?,
    onDismiss: () -> Unit,
    onSubmitCode: (String) -> Unit,
) {
    var code by remember { mutableStateOf("") }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("8-Digit Offline Unlock Code") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text(
                    text = "Enter the 8-digit code generated by your Guardian. Verified 100% offline.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                OutlinedTextField(
                    value = code,
                    onValueChange = { input ->
                        val digits = input.filter { it.isDigit() }.take(8)
                        code = digits
                    },
                    label = { Text("8-Digit Code") },
                    singleLine = true,
                    textStyle = MaterialTheme.typography.titleLarge.copy(fontFamily = FontFamily.Monospace),
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                    modifier = Modifier.fillMaxWidth(),
                )
                if (!errorMessage.isNullOrBlank()) {
                    Text(
                        text = errorMessage,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.error,
                    )
                }
            }
        },
        confirmButton = {
            Button(
                enabled = code.length == 8,
                onClick = { onSubmitCode(code) },
            ) {
                Text("Unlock Offline")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text("Cancel")
            }
        },
    )
}
