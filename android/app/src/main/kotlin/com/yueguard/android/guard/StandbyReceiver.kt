package com.yueguard.android.guard

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.os.PowerManager
import androidx.core.content.ContextCompat
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

/**
 * Pure-Kotlin coroutine StandbyController driving debounced screen-off standby,
 * immediate debounce cancellation on screen-on flicker, instant Doze entry,
 * and strictly serialized desired-state convergence so rapid multi-threaded
 * `onDozeEntered`/`onScreenOn`/`onScreenOff` flickers can NEVER execute out of order.
 */
class StandbyController(
    private val scope: CoroutineScope,
    private val debounceMsProvider: () -> Long,
    private val onEnterStandby: suspend (reason: String) -> Unit,
    private val onWakeFromStandby: suspend () -> Unit,
) {
    private val lock = Any()
    private var pendingDebounceJob: Job? = null
    private var debounceGeneration: Long = 0L
    private var desiredStandby: Boolean = false
    private var desiredReason: String = "screen_off"
    private var appliedStandby: Boolean = false
    private var transitionJob: Job? = null
    private var isShutdown: Boolean = false

    val isStandbyOrEntering: Boolean
        get() = synchronized(lock) { desiredStandby }

    /**
     * Synchronizes controller state with an already-silent `NetworkGate` (e.g. cold boot
     * while screen is OFF or Doze active) without launching any transition or network I/O.
     */
    fun markStandbySilent(reason: String = "screen_off_boot") {
        synchronized(lock) {
            if (isShutdown) return
            debounceGeneration++
            pendingDebounceJob?.cancel()
            pendingDebounceJob = null
            desiredStandby = true
            desiredReason = reason
            appliedStandby = true
        }
    }

    fun onScreenOff() {
        val debounceMs = debounceMsProvider().coerceAtLeast(0L)
        synchronized(lock) {
            if (isShutdown || desiredStandby) return
            debounceGeneration++
            pendingDebounceJob?.cancel()
            pendingDebounceJob = null
            if (debounceMs == 0L) {
                desiredStandby = true
                desiredReason = "screen_off"
                ensureTransitionWorkerLocked()
                return
            }
            val token = debounceGeneration
            pendingDebounceJob = scope.launch {
                delay(debounceMs)
                synchronized(lock) {
                    if (isShutdown || debounceGeneration != token) return@synchronized
                    pendingDebounceJob = null
                    if (!desiredStandby) {
                        desiredStandby = true
                        desiredReason = "screen_off"
                        ensureTransitionWorkerLocked()
                    }
                }
            }
        }
    }

    fun onDozeEntered() {
        synchronized(lock) {
            if (isShutdown) return
            debounceGeneration++
            pendingDebounceJob?.cancel()
            pendingDebounceJob = null
            desiredStandby = true
            desiredReason = "device_idle"
            ensureTransitionWorkerLocked()
        }
    }

    fun onScreenOn() {
        synchronized(lock) {
            if (isShutdown) return
            debounceGeneration++
            pendingDebounceJob?.cancel()
            pendingDebounceJob = null
            desiredStandby = false
            ensureTransitionWorkerLocked()
        }
    }

    private fun ensureTransitionWorkerLocked() {
        if (isShutdown) return
        if (transitionJob?.isActive == true) return
        if (appliedStandby == desiredStandby) return

        transitionJob = scope.launch {
            val myJob = coroutineContext[Job]
            try {
                while (true) {
                    val nextAction: Pair<Boolean, String>? = synchronized(lock) {
                        if (isShutdown || appliedStandby == desiredStandby) {
                            if (transitionJob === myJob) transitionJob = null
                            null
                        } else {
                            desiredStandby to desiredReason
                        }
                    }
                    if (nextAction == null) break

                    val (targetStandby, reason) = nextAction
                    try {
                        if (targetStandby) {
                            onEnterStandby(reason)
                        } else {
                            onWakeFromStandby()
                        }
                    } catch (ce: CancellationException) {
                        throw ce
                    } catch (_: Throwable) {
                        // Still record attempt and re-check desired vs applied so later signals converge cleanly.
                    }

                    synchronized(lock) {
                        appliedStandby = targetStandby
                        if (isShutdown || appliedStandby == desiredStandby) {
                            if (transitionJob === myJob) transitionJob = null
                            return@launch
                        }
                    }
                }
            } finally {
                synchronized(lock) {
                    if (transitionJob === myJob) {
                        transitionJob = null
                    }
                }
            }
        }
    }

    fun shutdown() {
        synchronized(lock) {
            isShutdown = true
            debounceGeneration++
            pendingDebounceJob?.cancel()
            pendingDebounceJob = null
            transitionJob?.cancel()
            transitionJob = null
        }
    }
}

/**
 * Android BroadcastReceiver wired to `StandbyController` and `NetworkGate`.
 *
 * Dynamically registered for `ACTION_SCREEN_OFF`, `ACTION_SCREEN_ON`, and
 * `PowerManager.ACTION_DEVICE_IDLE_MODE_CHANGED` (which Android ignores if only declared statically),
 * while also declared in `AndroidManifest.xml` for `BOOT_COMPLETED` / `MY_PACKAGE_REPLACED`.
 */
class StandbyReceiver : BroadcastReceiver() {

    override fun onReceive(context: Context, intent: Intent?) {
        val action = intent?.action ?: return
        val controller = GuardServiceLocator.standbyController
        val coordinator = GuardServiceLocator.coordinator

        when (action) {
            Intent.ACTION_SCREEN_OFF -> {
                controller?.onScreenOff()
            }
            Intent.ACTION_SCREEN_ON -> {
                controller?.onScreenOn()
            }
            Intent.ACTION_USER_PRESENT -> {
                val pm = context.getSystemService(Context.POWER_SERVICE) as? PowerManager
                if (pm == null || pm.isInteractive) {
                    controller?.onScreenOn()
                }
            }
            PowerManager.ACTION_DEVICE_IDLE_MODE_CHANGED -> {
                val pm = context.getSystemService(Context.POWER_SERVICE) as? PowerManager
                if (pm?.isDeviceIdleMode == true) {
                    controller?.onDozeEntered()
                } else if (pm?.isInteractive == true) {
                    controller?.onScreenOn()
                }
            }
            Intent.ACTION_BOOT_COMPLETED, Intent.ACTION_MY_PACKAGE_REPLACED -> {
                GuardServiceLocator.localStore?.let { store ->
                    GuardKeepAliveService.syncFromStore(context, store)
                }
                val pm = context.getSystemService(Context.POWER_SERVICE) as? PowerManager
                if (pm != null && (!pm.isInteractive || pm.isDeviceIdleMode)) {
                    // Device booted with screen off or Doze: synchronize controller AND keep NetworkGate
                    // strictly in STANDBY_SILENT (0 bytes!) so a later ACTION_SCREEN_ON cleanly wakes.
                    controller?.markStandbySilent(
                        reason = if (pm.isDeviceIdleMode) "device_idle_boot" else "screen_off_boot"
                    )
                    coordinator?.forceSilentStandbyWithoutNetwork()
                } else {
                    coordinator?.startIfPaired()
                }
            }
        }
    }

    companion object {
        fun createDynamicIntentFilter(): IntentFilter = IntentFilter().apply {
            addAction(Intent.ACTION_SCREEN_OFF)
            addAction(Intent.ACTION_SCREEN_ON)
            addAction(Intent.ACTION_USER_PRESENT)
            addAction(PowerManager.ACTION_DEVICE_IDLE_MODE_CHANGED)
        }

        fun registerDynamic(context: Context): StandbyReceiver {
            val receiver = StandbyReceiver()
            ContextCompat.registerReceiver(
                context.applicationContext,
                receiver,
                createDynamicIntentFilter(),
                ContextCompat.RECEIVER_NOT_EXPORTED,
            )
            return receiver
        }
    }
}
