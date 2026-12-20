package com.yueguard.android.ui

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.gestures.detectVerticalDragGestures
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
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableStateMapOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.layout.onSizeChanged
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.zIndex
import com.yueguard.android.engine.EffectiveDateRange
import com.yueguard.android.engine.PolicyEvaluator
import com.yueguard.android.engine.RuleDateStatus
import com.yueguard.android.engine.RuleTypes
import com.yueguard.android.engine.TargetType
import com.yueguard.android.net.AlertEnvelope
import com.yueguard.android.net.PolicyRule
import com.yueguard.android.net.PresenceStates
import com.yueguard.android.net.parseInstantUtcMs
import java.time.Instant
import java.time.LocalDate
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.util.Locale
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.longOrNull

private val TIME_HH_MM: DateTimeFormatter = DateTimeFormatter.ofPattern("HH:mm", Locale.CHINA)
private val DATE_MD_HH_MM: DateTimeFormatter = DateTimeFormatter.ofPattern("M月d日 HH:mm", Locale.CHINA)
private val DATE_YMD_HH_MM: DateTimeFormatter = DateTimeFormatter.ofPattern("yyyy年M月d日 HH:mm", Locale.CHINA)

fun formatDurationSec(totalSec: Long): String {
    val clamped = totalSec.coerceAtLeast(0L)
    val h = clamped / 3600L
    val m = (clamped % 3600L) / 60L
    val s = clamped % 60L
    return when {
        h > 0L && m > 0L -> "${h}小时${m}分"
        h > 0L -> "${h}小时"
        m > 0L && s > 0L -> "${m}分${s}秒"
        m > 0L -> "${m}分钟"
        else -> "${s}秒"
    }
}

fun formatDurationMs(totalMs: Long): String {
    val clamped = totalMs.coerceAtLeast(0L)
    val totalMin = clamped / 60_000L
    val h = totalMin / 60L
    val m = totalMin % 60L
    return when {
        h > 0L && m > 0L -> "${h}小时${m}分"
        h > 0L -> "${h}小时"
        totalMin > 0L -> "${totalMin}分钟"
        else -> "${clamped / 1000L}秒"
    }
}

fun formatFriendlyTime(rfc3339: String?, nowMs: Long = System.currentTimeMillis()): String {
    val tsMs = parseInstantUtcMs(rfc3339) ?: return rfc3339?.takeIf { it.isNotBlank() } ?: "—"
    val zone = ZoneId.systemDefault()
    val diffSec = (nowMs - tsMs) / 1000L
    val zoned = Instant.ofEpochMilli(tsMs).atZone(zone)
    val date = zoned.toLocalDate()
    val today = Instant.ofEpochMilli(nowMs).atZone(zone).toLocalDate()

    if (diffSec in 0..59) return "刚刚"
    if (diffSec in 60..3599) return "${diffSec / 60}分钟前"
    return when (date) {
        today -> "今天 ${zoned.format(TIME_HH_MM)}"
        today.minusDays(1) -> "昨天 ${zoned.format(TIME_HH_MM)}"
        else -> if (date.year == today.year) zoned.format(DATE_MD_HH_MM) else zoned.format(DATE_YMD_HH_MM)
    }
}

fun formatExpiryTime(rfc3339: String?, nowMs: Long = System.currentTimeMillis()): String {
    val tsMs = parseInstantUtcMs(rfc3339) ?: return rfc3339?.takeIf { it.isNotBlank() } ?: "—"
    val zone = ZoneId.systemDefault()
    val zoned = Instant.ofEpochMilli(tsMs).atZone(zone)
    val date = zoned.toLocalDate()
    val today = Instant.ofEpochMilli(nowMs).atZone(zone).toLocalDate()
    return when (date) {
        today -> "今天 ${zoned.format(TIME_HH_MM)}"
        today.plusDays(1) -> "明天 ${zoned.format(TIME_HH_MM)}"
        else -> if (date.year == today.year) zoned.format(DATE_MD_HH_MM) else zoned.format(DATE_YMD_HH_MM)
    }
}

fun formatSeverityLabel(severity: String): String = when (severity.lowercase()) {
    "critical" -> "严重"
    "warning" -> "警告"
    "info" -> "通知"
    else -> severity
}

fun formatPeriodLabel(period: String): String = when (period.lowercase()) {
    "daily" -> "日"
    "weekly" -> "周"
    "monthly" -> "月"
    else -> period
}

fun formatCategoryLabel(category: String): String = when (category.lowercase()) {
    "games" -> "游戏"
    "social" -> "社交"
    "video" -> "视频"
    "browser" -> "浏览器"
    "communication" -> "通讯"
    "productivity" -> "效率"
    "education" -> "学习"
    "other" -> "其他"
    else -> category
}

fun formatPlatformLabel(platform: String): String = when (platform.lowercase()) {
    "android" -> "Android"
    "ios" -> "iOS"
    "web" -> "网页端"
    "linux" -> "Linux"
    "windows" -> "Windows"
    "macos" -> "macOS"
    else -> platform
}

fun formatPresenceStateLabel(state: String): String = when (state) {
    PresenceStates.ACTIVE -> "在线"
    PresenceStates.STANDBY -> "待机"
    PresenceStates.DISCONNECT_GRACE -> "重连中"
    PresenceStates.INTERRUPTED_KILLED -> "已中断"
    PresenceStates.OFFLINE_TIMEOUT -> "离线"
    PresenceStates.PERMISSION_REVOKED -> "权限失效"
    PresenceStates.PAUSED -> "已暂停"
    else -> "未配对"
}

fun formatInterruptionReason(reason: String): String = when (reason.lowercase()) {
    "grace_expired", "abrupt_disconnect" -> "连接异常中断"
    "heartbeat_timeout" -> "长时间未响应"
    "permission_revoked" -> "系统权限被关闭"
    "process_killed" -> "应用被系统结束"
    "guardian_pause" -> "已手动暂停"
    else -> reason.ifBlank { "未知原因" }
}

fun formatExitReason(reason: String): String = when (reason.lowercase()) {
    "user_requested" -> "用户手动关闭"
    "user_stopped" -> "被强行停止"
    "low_memory" -> "内存不足回收"
    "crash", "crash_native" -> "应用崩溃"
    "anr" -> "无响应"
    "permission_change" -> "权限变更"
    else -> reason
}

fun formatAlertDisplayTitle(alert: AlertEnvelope): String {
    if (alert.title.isNotBlank() && !isRawCodeLike(alert.title)) return alert.title
    return when (alert.alertType) {
        "device.interrupted_killed" -> "设备守护被中断"
        "device.offline_timeout" -> "设备离线超时"
        "device.permission_revoked" -> "系统权限已关闭"
        "tamper.auth_failed" -> "密码错误次数过多"
        "tamper.clock_skew" -> "设备时间异常"
        "app_usage.quota_warning" -> "使用时长即将达限"
        "app_usage.quota_exceeded" -> "应用已达每日限额"
        "app_usage.session_limit" -> "单次使用已超时"
        "app_usage.unlock_requested" -> "收到延时申请"
        "app_usage.soft_block_bypassed" -> "被控端跳过提醒"
        else -> alert.title.ifBlank { "守护提醒" }
    }
}

private fun isRawCodeLike(text: String): Boolean =
    text.contains('_') && !text.contains(' ') && text.all { it.isLetterOrDigit() || it == '_' || it == '.' }

fun formatRuleTypeLabel(ruleType: String): String = when (ruleType) {
    RuleTypes.ALLOWLIST -> "白名单"
    RuleTypes.BLOCKLIST -> "黑名单"
    RuleTypes.DAILY_QUOTA -> "每日限额"
    RuleTypes.SESSION_LIMIT -> "单次时长"
    else -> ruleType
}

fun formatRuleActionLabel(action: String?): String = when (action?.lowercase()) {
    "hard_block" -> "强制拦截"
    "soft_block" -> "提醒可跳过"
    "warn" -> "仅提醒"
    else -> ""
}

fun formatWeekdaysLabel(days: List<Int>): String {
    val sorted = days.distinct().sorted()
    return when {
        sorted.isEmpty() || sorted.size >= 7 -> "每天"
        sorted == listOf(1, 2, 3, 4, 5) -> "工作日"
        sorted == listOf(6, 7) -> "周末"
        else -> sorted.joinToString("") {
            when (it) {
                1 -> "一"
                2 -> "二"
                3 -> "三"
                4 -> "四"
                5 -> "五"
                6 -> "六"
                else -> "日"
            }
        }.let { "周$it" }
    }
}

fun formatRuleDateRangeBadge(dr: EffectiveDateRange, todayDate: String = LocalDate.now().toString()): String? {
    if (!dr.isTemporary) return null
    val range = when {
        !dr.effectiveFrom.isNullOrEmpty() && !dr.effectiveTo.isNullOrEmpty() ->
            if (dr.effectiveFrom == dr.effectiveTo) dr.effectiveFrom else "${dr.effectiveFrom} ~ ${dr.effectiveTo}"
        !dr.effectiveFrom.isNullOrEmpty() -> "${dr.effectiveFrom} 起"
        else -> "至 ${dr.effectiveTo}"
    }
    val statusSuffix = when (dr.statusOn(todayDate)) {
        RuleDateStatus.UPCOMING -> "（未生效）"
        RuleDateStatus.EXPIRED -> "（已过期）"
        else -> ""
    }
    return "临时 $range$statusSuffix"
}

fun formatRuleTitleAndMeta(
    rule: PolicyRule,
    resolveAppName: (String) -> String,
): Pair<String, String> {
    val payload = rule.payload
    val target = runCatching { PolicyEvaluator.parseRuleTarget(payload) }.getOrNull()
    val targetLabel = when (target?.type) {
        TargetType.GLOBAL -> "全部应用"
        TargetType.PACKAGE -> resolveAppName(target.value)
        TargetType.PACKAGES -> {
            val pkgs = target.packages
            val names = pkgs.take(3).map { resolveAppName(it) }
            if (pkgs.size > 3) "${names.joinToString("、")} 等${pkgs.size}个" else names.joinToString("、")
        }
        TargetType.APP_GROUP -> if (target.value.isNotBlank()) "分组 ${target.value}" else "应用分组"
        null -> "未指定应用"
    }

    val customLabel = (payload["label"] as? JsonPrimitive)?.contentOrNull?.trim().orEmpty()
        .ifEmpty { (payload["reason"] as? JsonPrimitive)?.contentOrNull?.trim().orEmpty() }
    val title = if (customLabel.isNotEmpty()) customLabel else targetLabel
    val targetPrefix = if (customLabel.isNotEmpty()) "$targetLabel · " else ""

    val action = formatRuleActionLabel((payload["action"] as? JsonPrimitive)?.contentOrNull)
    val actionSuffix = if (action.isNotBlank()) " · $action" else ""

    val meta = when (rule.ruleType) {
        RuleTypes.ALLOWLIST -> {
            val tw = runCatching { PolicyEvaluator.parseOptionalTimeWindow(payload) }.getOrNull()
            val timePart = when {
                tw == null -> "全天"
                tw.hasTimeWindow -> "${formatWeekdaysLabel(tw.daysOfWeek)} ${tw.startLocalTime}–${tw.endLocalTime}"
                else -> "${formatWeekdaysLabel(tw.daysOfWeek)} 全天"
            }
            val bypass = (payload["bypass_quotas"] as? JsonPrimitive)?.contentOrNull != "false"
            val quotaPart = if (bypass) "免限额" else "受限额"
            "$targetPrefix$timePart · $quotaPart"
        }
        RuleTypes.BLOCKLIST -> {
            val tw = runCatching { PolicyEvaluator.parseOptionalTimeWindow(payload) }.getOrNull()
            val timePart = when {
                tw == null -> "全天"
                tw.hasTimeWindow -> "${formatWeekdaysLabel(tw.daysOfWeek)} ${tw.startLocalTime}–${tw.endLocalTime}"
                else -> "${formatWeekdaysLabel(tw.daysOfWeek)} 全天"
            }
            "$targetPrefix$timePart$actionSuffix"
        }
        RuleTypes.DAILY_QUOTA -> {
            val rawWd = (payload["weekday_limit_sec"] as? JsonPrimitive)?.longOrNull
            val rawWe = (payload["weekend_limit_sec"] as? JsonPrimitive)?.longOrNull
            val fallback = (payload["daily_limit_sec"] as? JsonPrimitive)?.longOrNull
                ?: (payload["limit_sec"] as? JsonPrimitive)?.longOrNull
            val wd = rawWd ?: rawWe ?: fallback ?: 0L
            val we = rawWe ?: rawWd ?: fallback ?: 0L
            val modeLabel = if ((payload["quota_mode"] as? JsonPrimitive)?.contentOrNull == "per_app") {
                "独立"
            } else {
                "统一"
            }
            val days = runCatching { PolicyEvaluator.parseOptionalDaysOfWeek(payload) }.getOrDefault(emptyList())
            val daySuffix = if (days.isNotEmpty() && days.size < 7) " · ${formatWeekdaysLabel(days)}" else ""
            "$targetPrefix$modeLabel · 工作日 ${formatDurationSec(wd)} / 周末 ${formatDurationSec(we)}$daySuffix$actionSuffix"
        }
        RuleTypes.SESSION_LIMIT -> {
            val max = (payload["max_continuous_sec"] as? JsonPrimitive)?.longOrNull ?: 0L
            val cd = (payload["cooldown_sec"] as? JsonPrimitive)?.longOrNull ?: 0L
            val cdPart = if (cd > 0L) "，休息 ${formatDurationSec(cd)}" else ""
            "${targetPrefix}单次 ${formatDurationSec(max)}$cdPart$actionSuffix"
        }
        else -> if (customLabel.isNotEmpty()) targetLabel else ""
    }
    return title to meta
}

fun formatRuleSummary(
    rule: PolicyRule,
    resolveAppName: (String) -> String,
): String {
    val (title, meta) = formatRuleTitleAndMeta(rule, resolveAppName)
    return if (meta.isNotBlank()) "$title · $meta" else title
}

fun formatUnlockStatusLabel(status: String): String = when (status.lowercase()) {
    "pending" -> "待处理"
    "approved" -> "已同意"
    "denied" -> "已拒绝"
    "expired" -> "已过期"
    else -> status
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

    val (bg, fg, dot) = when (state) {
        PresenceStates.ACTIVE -> Triple(
            statusColors.activeContainer,
            statusColors.onActiveContainer,
            statusColors.active,
        )
        PresenceStates.STANDBY -> Triple(
            statusColors.standbyContainer,
            statusColors.onStandbyContainer,
            statusColors.standby,
        )
        PresenceStates.DISCONNECT_GRACE -> Triple(
            statusColors.warningContainer,
            statusColors.onWarningContainer,
            statusColors.warning,
        )
        PresenceStates.INTERRUPTED_KILLED,
        PresenceStates.OFFLINE_TIMEOUT,
        PresenceStates.PERMISSION_REVOKED,
        -> Triple(
            cs.errorContainer,
            cs.onErrorContainer,
            cs.error,
        )
        PresenceStates.PAUSED -> Triple(
            cs.secondaryContainer,
            cs.onSecondaryContainer,
            cs.secondary,
        )
        else -> Triple(
            cs.surfaceVariant,
            cs.onSurfaceVariant,
            cs.outline,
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
                text = formatPresenceStateLabel(state),
                style = MaterialTheme.typography.labelMedium,
                color = fg,
                fontWeight = FontWeight.SemiBold,
            )
        }
    }
}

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
            listOf("00时", "06时", "12时", "18时", "23时").forEach { lbl ->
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
                    label = { Text("保护密码") },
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
                Text(if (isBusy) "验证中…" else "确认")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text("取消")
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
        title = { Text("输入临时解锁码") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text(
                    text = "请输入家长端生成的 8 位数字解锁码。",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                OutlinedTextField(
                    value = code,
                    onValueChange = { input ->
                        code = input.filter { it.isDigit() }.take(8)
                    },
                    label = { Text("8 位解锁码") },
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
                Text("解锁")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text("取消")
            }
        },
    )
}

@Composable
fun DragGripHandle(modifier: Modifier = Modifier) {
    val dotColor = MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.7f)
    Box(
        modifier = modifier
            .size(width = 22.dp, height = 32.dp),
        contentAlignment = Alignment.Center,
    ) {
        Canvas(modifier = Modifier.size(width = 10.dp, height = 16.dp)) {
            val radius = 1.5.dp.toPx()
            val cols = listOf(size.width * 0.25f, size.width * 0.75f)
            val rows = listOf(size.height * 0.18f, size.height * 0.50f, size.height * 0.82f)
            rows.forEach { y ->
                cols.forEach { x ->
                    drawCircle(
                        color = dotColor,
                        radius = radius,
                        center = Offset(x, y),
                    )
                }
            }
        }
    }
}

@Composable
fun <T> DraggableReorderableColumn(
    items: List<T>,
    keyOf: (T) -> String,
    dragEnabled: Boolean,
    itemSpacing: Dp = 8.dp,
    onReorderCommit: (List<T>) -> Unit,
    itemContent: @Composable (item: T, isDragging: Boolean, dragHandleModifier: Modifier) -> Unit,
) {
    val haptics = LocalHapticFeedback.current
    val spacingPx = with(LocalDensity.current) { itemSpacing.toPx() }

    var draftItems by remember { mutableStateOf(items) }
    var draggingKey by remember { mutableStateOf<String?>(null) }
    var dragOffsetY by remember { mutableFloatStateOf(0f) }
    var dragStartKeys by remember { mutableStateOf<List<String>>(emptyList()) }
    val itemHeights = remember { mutableStateMapOf<String, Float>() }

    LaunchedEffect(items, draggingKey) {
        if (draggingKey == null) {
            draftItems = items
        }
    }

    val currentOnCommit by rememberUpdatedState(onReorderCommit)
    val currentKeyOf by rememberUpdatedState(keyOf)
    val currentDragEnabled by rememberUpdatedState(dragEnabled)

    Column(
        modifier = Modifier.fillMaxWidth(),
        verticalArrangement = Arrangement.spacedBy(itemSpacing),
    ) {
        draftItems.forEach { item ->
            val itemKey = keyOf(item)
            key(itemKey) {
                val isDragging = draggingKey == itemKey
                val handleModifier = if (dragEnabled) {
                    Modifier.pointerInput(itemKey) {
                        detectVerticalDragGestures(
                            onDragStart = {
                                if (!currentDragEnabled) return@detectVerticalDragGestures
                                draggingKey = itemKey
                                dragOffsetY = 0f
                                dragStartKeys = draftItems.map { currentKeyOf(it) }
                                haptics.performHapticFeedback(HapticFeedbackType.LongPress)
                            },
                            onVerticalDrag = { change, dragAmount ->
                                if (draggingKey != itemKey) return@detectVerticalDragGestures
                                change.consume()
                                dragOffsetY += dragAmount

                                val list = draftItems
                                val idx = list.indexOfFirst { currentKeyOf(it) == itemKey }
                                if (idx < 0) return@detectVerticalDragGestures
                                val currentH = itemHeights[itemKey] ?: 0f

                                if (dragOffsetY > 0f && idx < list.lastIndex) {
                                    val nextKey = currentKeyOf(list[idx + 1])
                                    val step = (itemHeights[nextKey] ?: currentH) + spacingPx
                                    if (step > 0f && dragOffsetY > step * 0.5f) {
                                        val mutable = list.toMutableList()
                                        val moved = mutable.removeAt(idx)
                                        mutable.add(idx + 1, moved)
                                        draftItems = mutable
                                        dragOffsetY -= step
                                        haptics.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                                    }
                                } else if (dragOffsetY < 0f && idx > 0) {
                                    val prevKey = currentKeyOf(list[idx - 1])
                                    val step = (itemHeights[prevKey] ?: currentH) + spacingPx
                                    if (step > 0f && dragOffsetY < -step * 0.5f) {
                                        val mutable = list.toMutableList()
                                        val moved = mutable.removeAt(idx)
                                        mutable.add(idx - 1, moved)
                                        draftItems = mutable
                                        dragOffsetY += step
                                        haptics.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                                    }
                                }
                            },
                            onDragEnd = {
                                val finalItems = draftItems
                                val finalKeys = finalItems.map { currentKeyOf(it) }
                                val changed = dragStartKeys.isNotEmpty() && finalKeys != dragStartKeys
                                draggingKey = null
                                dragOffsetY = 0f
                                dragStartKeys = emptyList()
                                if (changed) {
                                    currentOnCommit(finalItems)
                                }
                            },
                            onDragCancel = {
                                draggingKey = null
                                dragOffsetY = 0f
                                dragStartKeys = emptyList()
                                draftItems = items
                            },
                        )
                    }
                } else {
                    Modifier
                }

                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .zIndex(if (isDragging) 1f else 0f)
                        .graphicsLayer {
                            translationY = if (isDragging) dragOffsetY else 0f
                            scaleX = if (isDragging) 1.02f else 1f
                            scaleY = if (isDragging) 1.02f else 1f
                            shadowElevation = if (isDragging) 12f else 0f
                        }
                        .onSizeChanged { size ->
                            itemHeights[itemKey] = size.height.toFloat()
                        },
                ) {
                    itemContent(item, isDragging, handleModifier)
                }
            }
        }
    }
}
