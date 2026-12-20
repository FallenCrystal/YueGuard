package com.yueguard.android.guard

import android.Manifest
import android.app.Activity
import android.app.ActivityManager
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import androidx.core.content.ContextCompat
import com.yueguard.android.MainActivity
import com.yueguard.android.R
import com.yueguard.android.engine.AppSettingsFile
import com.yueguard.android.engine.CredentialsFile
import com.yueguard.android.engine.GuardianSessionFile
import com.yueguard.android.engine.LocalStore
import java.io.File

/**
 * Pure policy helpers determining whether guarded-mode keep-alive notification and
 * recents exclusion should be active. Kept Android-framework-free for JVM unit tests.
 */
object GuardedVisibilityPolicy {
    private const val MODE_GUARDIAN = "GUARDIAN"

    fun isGuardedPaired(
        settings: AppSettingsFile,
        credentials: CredentialsFile,
        guardianSession: GuardianSessionFile,
    ): Boolean {
        if (!credentials.paired) return false
        return !(settings.appMode == MODE_GUARDIAN && guardianSession.isAuthenticated)
    }

    fun shouldRunKeepAlive(enabled: Boolean, guardedPaired: Boolean): Boolean =
        enabled && guardedPaired

    fun shouldExcludeFromRecents(
        isGuardedMode: Boolean,
        paired: Boolean,
        hideFromRecentsEnabled: Boolean,
    ): Boolean = isGuardedMode && paired && hideFromRecentsEnabled

    fun resolveNotificationContent(snapshot: GuardUiSnapshot?): KeepAliveNotificationContent {
        if (snapshot == null || !snapshot.paired) {
            return KeepAliveNotificationContent(
                title = "月宝守护运行中",
                text = "正在等待守护状态同步",
            )
        }
        val perms = snapshot.permissions
        if (!perms.accessibility || !perms.usageStats || !perms.overlay) {
            val missing = buildList {
                if (!perms.accessibility) add("无障碍服务")
                if (!perms.usageStats) add("使用情况访问")
                if (!perms.overlay) add("悬浮窗")
            }.joinToString("、")
            return KeepAliveNotificationContent(
                title = "月宝守护监测未就绪",
                text = "缺少：$missing，请打开应用重新开启",
            )
        }
        if (snapshot.presenceState == com.yueguard.android.net.PresenceStates.PAUSED) {
            return KeepAliveNotificationContent(
                title = "月宝守护已暂停",
                text = "家长已临时暂停管控",
            )
        }
        if (snapshot.gateState == com.yueguard.android.engine.GateState.STANDBY_SILENT) {
            return KeepAliveNotificationContent(
                title = "月宝守护待机中",
                text = "屏幕休眠期间已暂停联网",
            )
        }
        return if (snapshot.wsConnected) {
            KeepAliveNotificationContent(
                title = "月宝守护运行中",
                text = "在线守护中 · 拦截与统计已就绪",
            )
        } else {
            KeepAliveNotificationContent(
                title = "月宝守护离线运行中",
                text = "本地拦截与统计已就绪 · 暂未连接服务器",
            )
        }
    }
}

data class KeepAliveNotificationContent(
    val title: String,
    val text: String,
)

/**
 * Applies `ActivityManager.AppTask.setExcludeFromRecents(...)` safely across API 26+.
 */
object RecentsVisibilityHelper {
    fun apply(activity: Activity, exclude: Boolean) {
        runCatching {
            val am = activity.getSystemService(Context.ACTIVITY_SERVICE) as? ActivityManager ?: return
            am.appTasks.forEach { task ->
                runCatching { task.setExcludeFromRecents(exclude) }
            }
        }
    }
}

/**
 * Lightweight zero-network foreground service displaying a persistent status notification
 * when enabled by the user in paired Guarded Mode.
 */
class GuardKeepAliveService : Service() {

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val store = GuardServiceLocator.localStore ?: LocalStore(File(filesDir, "yueguard_state"))
        val settings = store.loadAppSettings()
        val creds = store.loadCredentials()
        val gSession = store.loadGuardianSession()
        val active = GuardedVisibilityPolicy.shouldRunKeepAlive(
            enabled = settings.persistentNotification,
            guardedPaired = GuardedVisibilityPolicy.isGuardedPaired(settings, creds, gSession),
        )
        if (!active) {
            isRunning = false
            stopForegroundAndSelf()
            return START_NOT_STICKY
        }

        ensureNotificationChannel()
        val content = GuardedVisibilityPolicy.resolveNotificationContent(
            GuardServiceLocator.coordinator?.uiState?.value
        )
        val notification = buildNotification(this, content)
        val fgsType = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
        } else {
            0
        }
        val started = runCatching {
            ServiceCompat.startForeground(this, NOTIFICATION_ID, notification, fgsType)
        }.isSuccess
        if (!started) {
            isRunning = false
            stopSelf()
            return START_NOT_STICKY
        }
        isRunning = true
        return START_STICKY
    }

    override fun onDestroy() {
        isRunning = false
        runCatching {
            ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)
        }
        super.onDestroy()
    }

    private fun stopForegroundAndSelf() {
        runCatching {
            ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)
        }
        stopSelf()
    }

    private fun ensureNotificationChannel() {
        ensureNotificationChannel(this)
    }

    companion object {
        const val CHANNEL_ID = "yueguard_keep_alive"
        const val NOTIFICATION_ID = 1001

        @Volatile
        private var isRunning: Boolean = false

        fun hasNotificationPermission(context: Context): Boolean {
            if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) return true
            return ContextCompat.checkSelfPermission(
                context,
                Manifest.permission.POST_NOTIFICATIONS,
            ) == PackageManager.PERMISSION_GRANTED
        }

        private fun ensureNotificationChannel(context: Context) {
            val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager ?: return
            val channel = NotificationChannel(
                CHANNEL_ID,
                context.getString(R.string.keep_alive_channel_name),
                NotificationManager.IMPORTANCE_LOW,
            ).apply {
                description = context.getString(R.string.keep_alive_channel_description)
                setShowBadge(false)
                enableLights(false)
                enableVibration(false)
            }
            nm.createNotificationChannel(channel)
        }

        private fun buildNotification(
            context: Context,
            content: KeepAliveNotificationContent,
        ): Notification {
            val openAppIntent = Intent(context, MainActivity::class.java).apply {
                flags = Intent.FLAG_ACTIVITY_NEW_TASK or
                    Intent.FLAG_ACTIVITY_SINGLE_TOP or
                    Intent.FLAG_ACTIVITY_CLEAR_TOP
            }
            val contentPendingIntent = PendingIntent.getActivity(
                context,
                0,
                openAppIntent,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
            )

            return NotificationCompat.Builder(context, CHANNEL_ID)
                .setSmallIcon(R.drawable.ic_notification_shield)
                .setContentTitle(content.title)
                .setContentText(content.text)
                .setOngoing(true)
                .setAutoCancel(false)
                .setShowWhen(false)
                .setOnlyAlertOnce(true)
                .setCategory(NotificationCompat.CATEGORY_SERVICE)
                .setPriority(NotificationCompat.PRIORITY_LOW)
                .setForegroundServiceBehavior(NotificationCompat.FOREGROUND_SERVICE_IMMEDIATE)
                .setContentIntent(contentPendingIntent)
                .build()
        }

        fun updateNotificationIfRunning(context: Context, snapshot: GuardUiSnapshot) {
            if (!isRunning) return
            val appCtx = context.applicationContext
            if (!hasNotificationPermission(appCtx)) return
            runCatching {
                ensureNotificationChannel(appCtx)
                val nm = appCtx.getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager ?: return
                val content = GuardedVisibilityPolicy.resolveNotificationContent(snapshot)
                nm.notify(NOTIFICATION_ID, buildNotification(appCtx, content))
            }
        }

        fun sync(context: Context, enabled: Boolean, guardedPaired: Boolean) {
            val appCtx = context.applicationContext
            val intent = Intent(appCtx, GuardKeepAliveService::class.java)
            if (GuardedVisibilityPolicy.shouldRunKeepAlive(enabled, guardedPaired)) {
                runCatching {
                    ContextCompat.startForegroundService(appCtx, intent)
                }
            } else {
                isRunning = false
                runCatching {
                    appCtx.stopService(intent)
                }
            }
        }

        fun syncFromStore(context: Context, localStore: LocalStore) {
            val settings = localStore.loadAppSettings()
            val creds = localStore.loadCredentials()
            val gSession = localStore.loadGuardianSession()
            sync(
                context = context,
                enabled = settings.persistentNotification,
                guardedPaired = GuardedVisibilityPolicy.isGuardedPaired(settings, creds, gSession),
            )
        }
    }
}
