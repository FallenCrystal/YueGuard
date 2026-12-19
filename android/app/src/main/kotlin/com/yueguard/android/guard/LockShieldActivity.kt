package com.yueguard.android.guard

import android.content.Context
import android.content.Intent
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Home
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import com.yueguard.android.engine.Decision
import com.yueguard.android.engine.EvalResult
import com.yueguard.android.ui.LocalYueGuardStatusColors
import com.yueguard.android.ui.OfflineUnlockDialog
import com.yueguard.android.ui.ThemeMode
import com.yueguard.android.ui.YueGuardTheme
import com.yueguard.android.ui.formatDurationSec
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

/**
 * 应用限制遮罩界面：当规则触发硬拦截或软提醒时显示。
 */
class LockShieldActivity : ComponentActivity() {

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        renderFromIntent(intent)
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        renderFromIntent(intent)
    }

    private fun renderFromIntent(intent: Intent?) {
        val packageId = intent?.getStringExtra(EXTRA_PACKAGE_ID).orEmpty()
        val displayName = intent?.getStringExtra(EXTRA_DISPLAY_NAME).orEmpty().ifBlank { packageId }
        val decisionName = intent?.getStringExtra(EXTRA_DECISION).orEmpty()
        val decision = runCatching { Decision.valueOf(decisionName) }.getOrDefault(Decision.HARD_BLOCK)
        val ruleId = intent?.getStringExtra(EXTRA_RULE_ID).orEmpty()
        val ruleType = intent?.getStringExtra(EXTRA_RULE_TYPE).orEmpty()
        val reason = intent?.getStringExtra(EXTRA_REASON).orEmpty().ifBlank { "policy_blocked" }
        val nextDeadlineSec = intent?.getLongExtra(EXTRA_NEXT_DEADLINE_SEC, 0L) ?: 0L

        val settings = GuardServiceLocator.localStore?.loadAppSettings()
        val themeMode = runCatching { ThemeMode.valueOf(settings?.themeMode.orEmpty()) }
            .getOrDefault(ThemeMode.SYSTEM)
        val dynamicColor = settings?.dynamicColor ?: false

        setContent {
            YueGuardTheme(
                themeMode = themeMode,
                dynamicColor = dynamicColor,
            ) {
                LockShieldScreen(
                    packageId = packageId,
                    displayName = displayName,
                    decision = decision,
                    ruleId = ruleId,
                    ruleType = ruleType,
                    reason = reason,
                    initialCountdownSec = nextDeadlineSec,
                    onReturnHome = { returnToLauncherHome() },
                    onUnlocked = { finish() },
                )
            }
        }
    }

    private fun returnToLauncherHome() {
        val homeIntent = Intent(Intent.ACTION_MAIN).apply {
            addCategory(Intent.CATEGORY_HOME)
            flags = Intent.FLAG_ACTIVITY_NEW_TASK
        }
        try {
            startActivity(homeIntent)
        } catch (_: Exception) {
        }
        finish()
    }

    companion object {
        const val EXTRA_PACKAGE_ID = "extra_package_id"
        const val EXTRA_DISPLAY_NAME = "extra_display_name"
        const val EXTRA_DECISION = "extra_decision"
        const val EXTRA_RULE_ID = "extra_rule_id"
        const val EXTRA_RULE_TYPE = "extra_rule_type"
        const val EXTRA_REASON = "extra_reason"
        const val EXTRA_NEXT_DEADLINE_SEC = "extra_next_deadline_sec"
        const val EXTRA_COOLDOWN_SEC = "extra_cooldown_sec"

        fun createIntent(
            context: Context,
            packageId: String,
            displayName: String,
            result: EvalResult,
        ): Intent = Intent(context, LockShieldActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or
                Intent.FLAG_ACTIVITY_SINGLE_TOP or
                Intent.FLAG_ACTIVITY_CLEAR_TOP
            putExtra(EXTRA_PACKAGE_ID, packageId)
            putExtra(EXTRA_DISPLAY_NAME, displayName)
            putExtra(EXTRA_DECISION, result.decision.name)
            putExtra(EXTRA_RULE_ID, result.ruleId)
            putExtra(EXTRA_RULE_TYPE, result.ruleType)
            putExtra(EXTRA_REASON, result.reason)
            putExtra(EXTRA_NEXT_DEADLINE_SEC, result.nextDeadlineSec)
            putExtra(EXTRA_COOLDOWN_SEC, result.cooldownSec)
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun LockShieldScreen(
    packageId: String,
    displayName: String,
    decision: Decision,
    ruleId: String,
    ruleType: String,
    reason: String,
    initialCountdownSec: Long,
    onReturnHome: () -> Unit,
    onUnlocked: () -> Unit,
) {
    BackHandler { onReturnHome() }

    val statusColors = LocalYueGuardStatusColors.current
    val scope = rememberCoroutineScope()

    var remainingSec by remember(initialCountdownSec) { mutableLongStateOf(initialCountdownSec) }
    var showRequestDialog by remember { mutableStateOf(false) }
    var showOfflineDialog by remember { mutableStateOf(false) }
    var offlineError by remember { mutableStateOf<String?>(null) }
    var statusBanner by remember { mutableStateOf<String?>(null) }

    LaunchedEffect(initialCountdownSec) {
        remainingSec = initialCountdownSec
        while (remainingSec > 0L) {
            delay(1000L)
            remainingSec = (remainingSec - 1L).coerceAtLeast(0L)
        }
    }

    val isSoftBlock = decision == Decision.SOFT_BLOCK
    val accentContainer = if (isSoftBlock) statusColors.warningContainer else MaterialTheme.colorScheme.errorContainer
    val onAccentContainer = if (isSoftBlock) statusColors.onWarningContainer else MaterialTheme.colorScheme.onErrorContainer

    Surface(
        modifier = Modifier.fillMaxSize(),
        color = MaterialTheme.colorScheme.surfaceContainerLowest,
    ) {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(24.dp),
            verticalArrangement = Arrangement.Center,
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            Card(
                modifier = Modifier.fillMaxWidth(),
                colors = CardDefaults.cardColors(containerColor = accentContainer),
                shape = MaterialTheme.shapes.extraLarge,
            ) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(24.dp),
                    horizontalAlignment = Alignment.CenterHorizontally,
                ) {
                    Icon(
                        imageVector = if (isSoftBlock) Icons.Filled.Warning else Icons.Filled.Lock,
                        contentDescription = null,
                        tint = onAccentContainer,
                        modifier = Modifier.size(48.dp),
                    )
                    Spacer(Modifier.height(12.dp))
                    Text(
                        text = if (isSoftBlock) "使用时长提醒" else "应用已限制使用",
                        style = MaterialTheme.typography.headlineSmall,
                        fontWeight = FontWeight.SemiBold,
                        color = onAccentContainer,
                        textAlign = TextAlign.Center,
                    )
                    Spacer(Modifier.height(8.dp))
                    Text(
                        text = displayName,
                        style = MaterialTheme.typography.titleLarge,
                        color = onAccentContainer,
                        textAlign = TextAlign.Center,
                    )
                    Spacer(Modifier.height(16.dp))
                    Text(
                        text = formatReasonLabel(reason, ruleType),
                        style = MaterialTheme.typography.bodyLarge,
                        fontWeight = FontWeight.Medium,
                        color = onAccentContainer,
                        textAlign = TextAlign.Center,
                    )
                    if (remainingSec > 0L) {
                        Spacer(Modifier.height(8.dp))
                        Text(
                            text = "${formatDurationSec(remainingSec)}后恢复",
                            style = MaterialTheme.typography.titleMedium,
                            color = onAccentContainer,
                        )
                    }
                }
            }

            if (statusBanner != null) {
                Spacer(Modifier.height(16.dp))
                Card(
                    modifier = Modifier.fillMaxWidth(),
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.secondaryContainer),
                ) {
                    Text(
                        text = statusBanner.orEmpty(),
                        modifier = Modifier.padding(14.dp),
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSecondaryContainer,
                    )
                }
            }

            Spacer(Modifier.height(24.dp))

            Button(
                onClick = onReturnHome,
                modifier = Modifier.fillMaxWidth(),
            ) {
                Icon(Icons.Filled.Home, contentDescription = null, modifier = Modifier.size(18.dp))
                Spacer(Modifier.size(8.dp))
                Text("返回桌面")
            }

            Spacer(Modifier.height(12.dp))

            FilledTonalButton(
                onClick = { showRequestDialog = true },
                modifier = Modifier.fillMaxWidth(),
            ) {
                Text("申请延时")
            }

            Spacer(Modifier.height(12.dp))

            OutlinedButton(
                onClick = {
                    offlineError = null
                    showOfflineDialog = true
                },
                modifier = Modifier.fillMaxWidth(),
            ) {
                Text("输入解锁码")
            }

            if (isSoftBlock) {
                Spacer(Modifier.height(12.dp))
                TextButton(
                    onClick = {
                        GuardServiceLocator.coordinator?.recordSoftBlockBypass(packageId, ruleId, reason)
                        onUnlocked()
                    },
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text(
                        text = "继续使用（将通知家长）",
                        color = MaterialTheme.colorScheme.error,
                    )
                }
            }
        }
    }

    if (showRequestDialog) {
        var selectedMin by remember { mutableStateOf(15) }
        var note by remember { mutableStateOf("") }
        AlertDialog(
            onDismissRequest = { showRequestDialog = false },
            title = { Text("申请延时") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        listOf(15, 30, 60).forEach { mins ->
                            FilterChip(
                                selected = selectedMin == mins,
                                onClick = { selectedMin = mins },
                                label = { Text("${mins} 分钟") },
                            )
                        }
                    }
                    OutlinedTextField(
                        value = note,
                        onValueChange = { note = it },
                        label = { Text("说明（选填）") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                }
            },
            confirmButton = {
                Button(
                    onClick = {
                        showRequestDialog = false
                        scope.launch {
                            val coord = GuardServiceLocator.coordinator
                            if (coord == null) {
                                statusBanner = "暂时无法提交申请"
                                return@launch
                            }
                            runCatching {
                                coord.requestExtraTime(packageId, selectedMin * 60L, note.trim())
                            }.onSuccess {
                                statusBanner = "已发送 ${selectedMin} 分钟延时申请"
                            }.onFailure {
                                statusBanner = "发送失败，请检查网络或使用解锁码"
                            }
                        }
                    },
                ) {
                    Text("发送")
                }
            },
            dismissButton = {
                TextButton(onClick = { showRequestDialog = false }) {
                    Text("取消")
                }
            },
        )
    }

    if (showOfflineDialog) {
        OfflineUnlockDialog(
            errorMessage = offlineError,
            onDismiss = { showOfflineDialog = false },
            onSubmitCode = { code ->
                val coord = GuardServiceLocator.coordinator
                if (coord == null) {
                    offlineError = "暂时无法验证解锁码"
                    return@OfflineUnlockDialog
                }
                when (val res = coord.redeemOfflineUnlockCode(code, packageId)) {
                    is OfflineUnlockResult.Success -> {
                        showOfflineDialog = false
                        onUnlocked()
                    }
                    is OfflineUnlockResult.AlreadyUsed -> {
                        offlineError = res.reason
                    }
                    is OfflineUnlockResult.Invalid -> {
                        offlineError = res.reason
                    }
                }
            },
        )
    }
}

private fun formatReasonLabel(reason: String, ruleType: String): String = when (reason) {
    "daily_quota_exhausted" -> "今日可用时长已用完"
    "session_limit_exhausted" -> "已达到单次使用上限"
    "session_cooldown" -> "正在休息间隔中"
    "blocklisted" -> "当前处于黑名单管控中"
    "app_blocked" -> "家长已禁用此应用"
    "schedule_blocked" -> "当前处于禁玩时段"
    else -> when {
        reason.isNotBlank() && reason !in setOf("allowed", "allowlisted", "system_mandatory_whitelist") -> reason
        ruleType == "blocklist" -> "当前处于黑名单管控中"
        else -> "当前不可使用"
    }
}
