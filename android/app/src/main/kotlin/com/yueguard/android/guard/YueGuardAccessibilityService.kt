package com.yueguard.android.guard

import android.accessibilityservice.AccessibilityService
import android.content.Context
import android.content.Intent
import android.os.PowerManager
import android.util.Log
import android.view.accessibility.AccessibilityEvent
import android.view.inputmethod.InputMethodManager
import com.yueguard.android.engine.Decision
import com.yueguard.android.engine.EvalResult
import com.yueguard.android.engine.GateState
import java.lang.ref.WeakReference

/**
 * Pure-Kotlin filter for `AccessibilityEvent` ensuring zero-polling event-driven
 * foreground detection limited strictly to `TYPE_WINDOW_STATE_CHANGED`.
 */
object ForegroundWindowFilter {
    const val SELF_PACKAGE = "com.yueguard.android"
    const val SYSTEM_UI_PACKAGE = "com.android.systemui"
    const val TYPE_WINDOW_STATE_CHANGED = AccessibilityEvent.TYPE_WINDOW_STATE_CHANGED

    fun shouldProcess(
        eventType: Int,
        packageName: String?,
        imePackages: Set<String>,
        lastPackage: String?,
    ): String? {
        if (eventType != TYPE_WINDOW_STATE_CHANGED) return null
        val pkg = packageName?.trim().orEmpty()
        if (pkg.isEmpty()) return null
        if (pkg == SELF_PACKAGE || pkg == SYSTEM_UI_PACKAGE) return null
        if (pkg in imePackages) return null
        if (pkg == lastPackage) return null
        return pkg
    }
}

/**
 * Low-power event-driven Android `AccessibilityService` subscribing strictly to
 * `typeWindowStateChanged` (`canRetrieveWindowContent="false"`, zero polling).
 */
class YueGuardAccessibilityService : AccessibilityService() {

    private var imePackages: Set<String> = emptySet()

    @Volatile
    private var lastObservedPackage: String? = null

    override fun onServiceConnected() {
        super.onServiceConnected()
        activeInstance = WeakReference(this)
        imePackages = loadEnabledImePackages()
        maybeWakeFromStaleStandby()
        GuardServiceLocator.coordinator?.onAccessibilityConnected(true)
        GuardServiceLocator.localStore?.let { store ->
            GuardKeepAliveService.syncFromStore(this, store)
        }
    }

    override fun onAccessibilityEvent(event: AccessibilityEvent?) {
        if (event == null) return
        maybeWakeFromStaleStandby()
        val pkg = ForegroundWindowFilter.shouldProcess(
            eventType = event.eventType,
            packageName = event.packageName?.toString(),
            imePackages = imePackages,
            lastPackage = lastObservedPackage,
        ) ?: return

        lastObservedPackage = pkg
        // Single canonical trigger path: GuardCoordinator evaluates rules and invokes
        // YueGuardAccessibilityService.triggerBlockForCurrentApp(...) when blocked.
        GuardServiceLocator.coordinator?.onForegroundAppChanged(pkg)
    }

    override fun onInterrupt() {
        // Android invokes onInterrupt() when interrupting feedback (e.g. TTS), NOT when the
        // accessibility service is disabled or unbound. Actual disconnect is handled by onUnbind/onDestroy.
    }

    override fun onUnbind(intent: Intent?): Boolean {
        clearActiveInstanceIfSelf()
        return super.onUnbind(intent)
    }

    override fun onDestroy() {
        clearActiveInstanceIfSelf()
        super.onDestroy()
    }

    override fun onTaskRemoved(rootIntent: Intent?) {
        // Swiping away MainActivity from recents does NOT stop AccessibilityService or the guard
        // process on Android/ColorOS. Checkpoint the active session without tearing down WS/timers.
        GuardServiceLocator.coordinator?.checkpointActiveSession("task_removed")
        super.onTaskRemoved(rootIntent)
    }

    fun enforceBlockOverlay(packageId: String, displayName: String, result: EvalResult): Boolean {
        // Reset dedup cache so returning to the blocked app always triggers a fresh evaluation.
        lastObservedPackage = null
        val intent = LockShieldActivity.createIntent(
            context = this,
            packageId = packageId,
            displayName = displayName,
            result = result,
        )
        return try {
            startActivity(intent)
            true
        } catch (e: Exception) {
            Log.w(TAG, "Failed to launch LockShieldActivity for $packageId", e)
            // Only fall back to GLOBAL_ACTION_HOME when startActivity actually failed (avoids race
            // when LockShieldActivity launches normally).
            if (result.decision == Decision.HARD_BLOCK) {
                runCatching { performGlobalAction(GLOBAL_ACTION_HOME) }
            }
            false
        }
    }

    private fun clearActiveInstanceIfSelf() {
        val current = activeInstance?.get()
        if (current === this || current == null) {
            activeInstance = null
            lastObservedPackage = null
            GuardServiceLocator.coordinator?.onAccessibilityConnected(false)
        }
    }

    /**
     * Self-heals missed ACTION_SCREEN_ON broadcasts (common after ColorOS freeze/restart):
     * if the device is actively interactive and not in Doze while NetworkGate is stuck in
     * STANDBY_SILENT, wake StandbyController without introducing any polling.
     */
    private fun maybeWakeFromStaleStandby() {
        val coordinator = GuardServiceLocator.coordinator ?: return
        val controller = GuardServiceLocator.standbyController ?: return
        if (coordinator.uiState.value.gateState != GateState.STANDBY_SILENT &&
            !controller.isStandbyOrEntering
        ) {
            return
        }
        val pm = getSystemService(Context.POWER_SERVICE) as? PowerManager ?: return
        if (pm.isInteractive && !pm.isDeviceIdleMode) {
            controller.onScreenOn()
        }
    }

    private fun loadEnabledImePackages(): Set<String> {
        val imm = getSystemService(Context.INPUT_METHOD_SERVICE) as? InputMethodManager ?: return emptySet()
        return try {
            imm.enabledInputMethodList.mapNotNull { it.packageName }.toSet()
        } catch (_: Exception) {
            emptySet()
        }
    }

    companion object {
        private const val TAG = "YueGuardA11y"

        @Volatile
        private var activeInstance: WeakReference<YueGuardAccessibilityService>? = null

        fun isServiceActive(): Boolean = activeInstance?.get() != null

        fun resetLastObservedPackage() {
            activeInstance?.get()?.lastObservedPackage = null
        }

        fun triggerBlockForCurrentApp(packageId: String, displayName: String, result: EvalResult): Boolean {
            val svc = activeInstance?.get() ?: return false
            return svc.enforceBlockOverlay(packageId, displayName, result)
        }
    }
}
