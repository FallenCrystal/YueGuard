package com.yueguard.android

import android.app.Application
import android.content.Context
import android.os.PowerManager
import com.yueguard.android.engine.LocalStore
import com.yueguard.android.engine.NetworkGate
import com.yueguard.android.guard.AndroidExitInfoInspector
import com.yueguard.android.guard.AndroidUsageSource
import com.yueguard.android.guard.GuardCoordinator
import com.yueguard.android.guard.GuardKeepAliveService
import com.yueguard.android.guard.GuardServiceLocator
import com.yueguard.android.guard.GuardedVisibilityPolicy
import com.yueguard.android.guard.LockShieldActivity
import com.yueguard.android.guard.StandbyController
import com.yueguard.android.guard.StandbyReceiver
import com.yueguard.android.guard.UsageStatsCollector
import com.yueguard.android.net.YueGuardClient
import java.io.File
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.distinctUntilChangedBy
import kotlinx.coroutines.launch

/**
 * Application entrypoint bootstrapping YueGuard's `LocalStore`, hard 3-state `NetworkGate`,
 * `GuardCoordinator`, `StandbyController`, and dynamically-registered `StandbyReceiver`.
 */
class YueGuardApp : Application() {

    private val appScope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    private var standbyReceiver: StandbyReceiver? = null

    override fun onCreate() {
        super.onCreate()

        val stateDir = File(filesDir, "yueguard_state")
        val localStore = LocalStore(stateDir)
        val networkGate = NetworkGate()
        val client = YueGuardClient(
            baseUrlProvider = { localStore.loadAppSettings().serverUrl },
            deviceGate = networkGate,
        )
        val usageCollector = UsageStatsCollector(AndroidUsageSource(this))
        val exitInspector = AndroidExitInfoInspector(this)

        val coordinator = GuardCoordinator(
            localStore = localStore,
            networkGate = networkGate,
            client = client,
            serverUrlProvider = { localStore.loadAppSettings().serverUrl },
            scope = appScope,
            exitInfoSource = exitInspector,
            permissionChecker = { GuardCoordinator.checkAndroidPermissions(this) },
            usageStatsCollector = usageCollector,
            onBlockFallback = { packageId, displayName, result ->
                runCatching {
                    startActivity(LockShieldActivity.createIntent(this, packageId, displayName, result))
                }
            },
        )

        val standbyController = StandbyController(
            scope = appScope,
            debounceMsProvider = { coordinator.protocolConfig.standbyDebounceMs },
            onEnterStandby = { reason -> coordinator.enterStandby(reason) },
            onWakeFromStandby = { coordinator.wakeFromStandby() },
        )

        GuardServiceLocator.localStore = localStore
        GuardServiceLocator.networkGate = networkGate
        GuardServiceLocator.client = client
        GuardServiceLocator.coordinator = coordinator
        GuardServiceLocator.standbyController = standbyController

        standbyReceiver = StandbyReceiver.registerDynamic(this)

        // Sync optional keep-alive foreground notification (strictly zero network I/O).
        GuardKeepAliveService.syncFromStore(this, localStore)
        appScope.launch {
            coordinator.uiState
                .distinctUntilChangedBy { GuardedVisibilityPolicy.resolveNotificationContent(it) }
                .collect { snapshot ->
                    GuardKeepAliveService.updateNotificationIfRunning(this@YueGuardApp, snapshot)
                }
        }

        // Check PowerManager BEFORE calling startIfPaired(): if booted with screen OFF or in Doze,
        // synchronize StandbyController and enter STANDBY_SILENT immediately (strictly 0 network packets!).
        val pm = getSystemService(Context.POWER_SERVICE) as? PowerManager
        if (pm != null && (!pm.isInteractive || pm.isDeviceIdleMode)) {
            standbyController.markStandbySilent(
                reason = if (pm.isDeviceIdleMode) "device_idle_boot" else "screen_off_boot"
            )
            coordinator.forceSilentStandbyWithoutNetwork()
        } else {
            coordinator.startIfPaired()
        }
    }

    override fun onTerminate() {
        try {
            standbyReceiver?.let { unregisterReceiver(it) }
        } catch (_: Exception) {
        }
        GuardServiceLocator.disposeAppViewModel()
        GuardServiceLocator.standbyController?.shutdown()
        GuardServiceLocator.coordinator?.shutdown()
        super.onTerminate()
    }
}
