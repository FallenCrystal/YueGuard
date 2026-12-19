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
}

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
            stopForegroundAndSelf()
            return START_NOT_STICKY
        }

        ensureNotificationChannel()
        val notification = buildNotification()
        val fgsType = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
        } else {
            0
        }
        val started = runCatching {
            ServiceCompat.startForeground(this, NOTIFICATION_ID, notification, fgsType)
        }.isSuccess
        if (!started) {
            stopSelf()
            return START_NOT_STICKY
        }
        return START_STICKY
    }

    override fun onDestroy() {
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
        val nm = getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager ?: return
        val channel = NotificationChannel(
            CHANNEL_ID,
            getString(R.string.keep_alive_channel_name),
            NotificationManager.IMPORTANCE_LOW,
        ).apply {
            description = getString(R.string.keep_alive_channel_description)
            setShowBadge(false)
            enableLights(false)
            enableVibration(false)
        }
        nm.createNotificationChannel(channel)
    }

    private fun buildNotification(): Notification {
        val openAppIntent = Intent(this, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or
                Intent.FLAG_ACTIVITY_SINGLE_TOP or
                Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        val contentPendingIntent = PendingIntent.getActivity(
            this,
            0,
            openAppIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )

        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_notification_shield)
            .setContentTitle(getString(R.string.keep_alive_notification_title))
            .setContentText(getString(R.string.keep_alive_notification_text))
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

    companion object {
        const val CHANNEL_ID = "yueguard_keep_alive"
        const val NOTIFICATION_ID = 1001

        fun hasNotificationPermission(context: Context): Boolean {
            if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) return true
            return ContextCompat.checkSelfPermission(
                context,
                Manifest.permission.POST_NOTIFICATIONS,
            ) == PackageManager.PERMISSION_GRANTED
        }

        fun sync(context: Context, enabled: Boolean, guardedPaired: Boolean) {
            val appCtx = context.applicationContext
            val intent = Intent(appCtx, GuardKeepAliveService::class.java)
            if (GuardedVisibilityPolicy.shouldRunKeepAlive(enabled, guardedPaired)) {
                runCatching {
                    ContextCompat.startForegroundService(appCtx, intent)
                }
            } else {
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
