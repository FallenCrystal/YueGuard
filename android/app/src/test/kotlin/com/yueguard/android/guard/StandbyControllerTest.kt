package com.yueguard.android.guard

import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

@OptIn(ExperimentalCoroutinesApi::class)
class StandbyControllerTest {

    @Test
    fun screenOffEntersStandbyStrictlyAfterDebounceWindow() = runTest {
        val enteredReasons = mutableListOf<String>()
        var wakeCount = 0

        val ctrl = StandbyController(
            scope = this,
            debounceMsProvider = { 2000L },
            onEnterStandby = { enteredReasons.add(it) },
            onWakeFromStandby = { wakeCount++ },
        )

        ctrl.onScreenOff()
        advanceTimeBy(1999L)
        runCurrent()
        assertTrue("Must not enter standby before debounce expires", enteredReasons.isEmpty())

        advanceTimeBy(2L)
        runCurrent()
        assertEquals(listOf("screen_off"), enteredReasons)
        assertTrue(ctrl.isStandbyOrEntering)
        assertEquals(0, wakeCount)
    }

    @Test
    fun screenFlickerBeforeDebounceCancelsStandbyAndTriggerZeroCallbacks() = runTest {
        var enterCount = 0
        var wakeCount = 0

        val ctrl = StandbyController(
            scope = this,
            debounceMsProvider = { 2000L },
            onEnterStandby = { enterCount++ },
            onWakeFromStandby = { wakeCount++ },
        )

        ctrl.onScreenOff()
        advanceTimeBy(1000L)
        ctrl.onScreenOn()
        advanceTimeBy(5000L)
        runCurrent()

        assertEquals(0, enterCount)
        assertEquals(0, wakeCount)
        assertFalse(ctrl.isStandbyOrEntering)
    }

    @Test
    fun screenOffPastDebounceThenScreenOnEntersOnceAndWakesOnce() = runTest {
        val events = mutableListOf<String>()
        val ctrl = StandbyController(
            scope = this,
            debounceMsProvider = { 1500L },
            onEnterStandby = { events.add("enter:$it") },
            onWakeFromStandby = { events.add("wake") },
        )

        ctrl.onScreenOff()
        advanceTimeBy(1500L)
        runCurrent()
        // Repeated screenOff while already in standby is idempotent
        ctrl.onScreenOff()
        advanceTimeBy(2000L)
        runCurrent()

        ctrl.onScreenOn()
        runCurrent()
        // Repeated screenOn while active is idempotent
        ctrl.onScreenOn()
        runCurrent()

        assertEquals(listOf("enter:screen_off", "wake"), events)
        assertFalse(ctrl.isStandbyOrEntering)
    }

    @Test
    fun dozeEnteredTriggersImmediateStandbyWithoutWaitingForDebounce() = runTest {
        val reasons = mutableListOf<String>()
        val ctrl = StandbyController(
            scope = this,
            debounceMsProvider = { 5000L },
            onEnterStandby = { reasons.add(it) },
            onWakeFromStandby = {},
        )

        ctrl.onDozeEntered()
        runCurrent()
        assertEquals(listOf("device_idle"), reasons)
        assertTrue(ctrl.isStandbyOrEntering)
    }

    @Test
    fun bootWhileScreenOffMarkStandbySilentThenScreenOnCleanlyWakes() = runTest {
        var enterCount = 0
        var wakeCount = 0
        val ctrl = StandbyController(
            scope = this,
            debounceMsProvider = { 2000L },
            onEnterStandby = { enterCount++ },
            onWakeFromStandby = { wakeCount++ },
        )

        // Simulate cold boot with screen OFF: markStandbySilent syncs state with 0 callbacks
        ctrl.markStandbySilent("screen_off_boot")
        runCurrent()
        assertTrue(ctrl.isStandbyOrEntering)
        assertEquals(0, enterCount)
        assertEquals(0, wakeCount)

        // Later user turns screen ON -> MUST invoke onWakeFromStandby cleanly!
        ctrl.onScreenOn()
        runCurrent()
        assertFalse(ctrl.isStandbyOrEntering)
        assertEquals(0, enterCount)
        assertEquals(1, wakeCount)
    }

    @Test
    fun rapidMultiThreadedDozeScreenOnScreenOffFlickersAlwaysConvergeInOrder60Rounds() {
        kotlinx.coroutines.runBlocking {
            val workerScope = kotlinx.coroutines.CoroutineScope(
                kotlinx.coroutines.SupervisorJob() + kotlinx.coroutines.Dispatchers.Default
            )
            val gate = com.yueguard.android.engine.NetworkGate()
            val standbyMutex = kotlinx.coroutines.sync.Mutex()
            val ctrl = StandbyController(
                scope = workerScope,
                debounceMsProvider = { 0L },
                onEnterStandby = {
                    standbyMutex.withLock {
                        gate.beginPreStandbyFlush()
                        kotlinx.coroutines.delay(2L)
                        gate.enterStandbySilent()
                    }
                },
                onWakeFromStandby = {
                    standbyMutex.withLock {
                        kotlinx.coroutines.delay(1L)
                        gate.wakeToActive()
                    }
                },
            )

            var stuckSilentWhileScreenOn = 0
            var activeLeakWhileDoze = 0

            try {
                for (round in 1..60) {
                    if (round % 2 == 0) {
                        // Rapid Doze -> ScreenOn -> ScreenOff -> ScreenOn ending ON
                        ctrl.onDozeEntered()
                        ctrl.onScreenOn()
                        ctrl.onScreenOff()
                        ctrl.onScreenOn()
                        val settled = waitUntilCondition(1500L) {
                            !ctrl.isStandbyOrEntering && gate.state == com.yueguard.android.engine.GateState.ACTIVE_ONLINE
                        }
                        if (!settled || gate.state != com.yueguard.android.engine.GateState.ACTIVE_ONLINE) {
                            stuckSilentWhileScreenOn++
                        }
                    } else {
                        // Rapid Doze -> ScreenOn -> Doze ending in DOZE
                        ctrl.onDozeEntered()
                        ctrl.onScreenOn()
                        ctrl.onDozeEntered()
                        val settled = waitUntilCondition(1500L) {
                            ctrl.isStandbyOrEntering && gate.state == com.yueguard.android.engine.GateState.STANDBY_SILENT
                        }
                        if (!settled || gate.state != com.yueguard.android.engine.GateState.STANDBY_SILENT) {
                            activeLeakWhileDoze++
                        }
                    }
                }
            } finally {
                ctrl.shutdown()
                gate.close()
                kotlinx.coroutines.CoroutineScope(workerScope.coroutineContext).let {
                    workerScope.coroutineContext[kotlinx.coroutines.Job]?.cancel()
                }
            }

            assertEquals("Stuck silent while screen ON detected!", 0, stuckSilentWhileScreenOn)
            assertEquals("Active gate leak while in Doze detected!", 0, activeLeakWhileDoze)
        }
    }

    @Test
    fun standbyControllerRapidDozeTransitionsLeakZeroHttpRequestsToMockWebServer() {
        kotlinx.coroutines.runBlocking {
            val server = okhttp3.mockwebserver.MockWebServer()
            server.start()
            val workerScope = kotlinx.coroutines.CoroutineScope(
                kotlinx.coroutines.SupervisorJob() + kotlinx.coroutines.Dispatchers.Default
            )
            val gate = com.yueguard.android.engine.NetworkGate()
            val standbyMutex = kotlinx.coroutines.sync.Mutex()
            val ctrl = StandbyController(
                scope = workerScope,
                debounceMsProvider = { 0L },
                onEnterStandby = {
                    standbyMutex.withLock {
                        gate.beginPreStandbyFlush()
                        kotlinx.coroutines.delay(2L)
                        gate.enterStandbySilent()
                    }
                },
                onWakeFromStandby = {
                    standbyMutex.withLock {
                        kotlinx.coroutines.delay(1L)
                        gate.wakeToActive()
                    }
                },
            )

            var httpLeaksDuringDoze = 0
            try {
                for (round in 1..30) {
                    server.enqueue(okhttp3.mockwebserver.MockResponse().setResponseCode(200).setBody("{}"))
                    ctrl.onDozeEntered()
                    ctrl.onScreenOn()
                    ctrl.onDozeEntered()
                    val settled = waitUntilCondition(1500L) {
                        ctrl.isStandbyOrEntering && gate.state == com.yueguard.android.engine.GateState.STANDBY_SILENT
                    }
                    assertTrue("Round $round did not settle in STANDBY_SILENT", settled)
                    val before = server.requestCount
                    val req = okhttp3.Request.Builder().url(server.url("/api/v1/devices/dev_1/telemetry")).build()
                    try {
                        gate.executeHttp(req, allowPreStandby = false).close()
                        httpLeaksDuringDoze++
                    } catch (_: com.yueguard.android.engine.StandbyNetworkBlockedException) {
                        // Expected: 0 packets leaked in Doze!
                    }
                    if (server.requestCount != before) {
                        httpLeaksDuringDoze++
                    }
                    ctrl.onScreenOn()
                    assertTrue(
                        "Round $round did not wake to ACTIVE_ONLINE",
                        waitUntilCondition(1500L) {
                            !ctrl.isStandbyOrEntering && gate.state == com.yueguard.android.engine.GateState.ACTIVE_ONLINE
                        },
                    )
                }
            } finally {
                ctrl.shutdown()
                gate.close()
                workerScope.coroutineContext[kotlinx.coroutines.Job]?.cancel()
                server.shutdown()
            }
            assertEquals("Zero HTTP leaks permitted during Doze!", 0, httpLeaksDuringDoze)
        }
    }

    private suspend fun waitUntilCondition(timeoutMs: Long, predicate: () -> Boolean): Boolean {
        val deadline = System.currentTimeMillis() + timeoutMs
        while (System.currentTimeMillis() < deadline) {
            if (predicate()) return true
            kotlinx.coroutines.delay(5L)
        }
        return predicate()
    }
}
