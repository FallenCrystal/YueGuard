package com.yueguard.android.guard

import com.yueguard.android.engine.ActiveSessionRecord
import com.yueguard.android.engine.CredentialsFile
import com.yueguard.android.engine.Decision
import com.yueguard.android.engine.EvalResult
import com.yueguard.android.engine.GateState
import com.yueguard.android.engine.LocalStore
import com.yueguard.android.engine.NetworkGate
import com.yueguard.android.engine.OfflineUnlockVerifier
import com.yueguard.android.engine.RuleTypes
import com.yueguard.android.engine.RuntimeMarkerFile
import com.yueguard.android.engine.StandbyNetworkBlockedException
import com.yueguard.android.engine.UsageStateFile
import com.yueguard.android.net.MODULE_ID_APP_USAGE
import com.yueguard.android.net.PolicyBundle
import com.yueguard.android.net.PolicyRule
import com.yueguard.android.net.PresenceStates
import com.yueguard.android.net.YueGuardClient
import java.io.File
import java.nio.file.Files
import java.time.Instant
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Test

@OptIn(ExperimentalCoroutinesApi::class)
class GuardCoordinatorTest {

    private lateinit var tempDir: File
    private lateinit var server: MockWebServer
    private lateinit var gate: NetworkGate

    private val testSecret = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    private val fastPinHash =
        "\$argon2id\$v=19\$m=4096,t=2,p=1\$AAECAwQFBgcICQoLDA0ODw\$37RD0jAmlPz9Ut/7M7PiroRepA9cV61wcahxPO6njI8"

    private class VirtualGuardClock(
        private val scope: TestScope,
        private val baseUtcMs: Long = Instant.parse("2026-06-15T12:00:00Z").toEpochMilli(),
        private val baseMonoMs: Long = 10_000L,
        private val tzMin: Int = 0,
    ) : GuardClock {
        override fun nowUtcMs(): Long = baseUtcMs + scope.testScheduler.currentTime
        override fun monotonicElapsedMs(): Long = baseMonoMs + scope.testScheduler.currentTime
        override fun timezoneOffsetMin(): Int = tzMin
    }

    private class MutableGuardClock(
        @Volatile var wallOffsetMs: Long = 0L,
        @Volatile var tzMin: Int = 0,
    ) : GuardClock {
        override fun nowUtcMs(): Long = System.currentTimeMillis() + wallOffsetMs
        override fun monotonicElapsedMs(): Long = System.nanoTime() / 1_000_000L
        override fun timezoneOffsetMin(): Int = tzMin
    }

    @Before
    fun setUp() {
        tempDir = Files.createTempDirectory("yg_coord_test").toFile()
        server = MockWebServer()
        server.start()
        gate = NetworkGate()
    }

    @After
    fun tearDown() {
        gate.close()
        server.shutdown()
        tempDir.deleteRecursively()
    }

    private fun seedPairedStore(bundle: PolicyBundle): LocalStore {
        val store = LocalStore(tempDir)
        store.saveCredentials(
            CredentialsFile(
                paired = true,
                deviceId = "dev_test_001",
                groupId = "grp_1",
                deviceName = "Pixel Test",
                deviceToken = "ygd_tok_123",
                offlineUnlockSecret = testSecret,
            )
        )
        store.savePolicyBundle(bundle)
        return store
    }

    @Test
    fun singleShotExactDeadlineTimerFiresBlockWithoutPolling() = runTest {
        server.enqueue(MockResponse().setResponseCode(200).setBody("""{"batch_id":"b1","accepted":2,"deduplicated":0}"""))
        val bundle = PolicyBundle(
            deviceId = "dev_test_001",
            policyVersion = 2,
            rules = listOf(
                PolicyRule(
                    id = "r_quota_10s",
                    ruleType = RuleTypes.DAILY_QUOTA,
                    moduleId = MODULE_ID_APP_USAGE,
                    payload = buildJsonObject {
                        put("package_id", "com.game.a")
                        put("weekday_limit_sec", 10)
                        put("action", "hard_block")
                    },
                )
            ),
        )
        val store = seedPairedStore(bundle)
        val blockedCalls = mutableListOf<Pair<String, EvalResult>>()
        val client = YueGuardClient({ server.url("/").toString() }, gate)
        val clock = VirtualGuardClock(this)

        val coord = GuardCoordinator(
            localStore = store,
            networkGate = gate,
            client = client,
            serverUrlProvider = { server.url("/").toString() },
            scope = this,
            clock = clock,
            onBlockEnforced = { pkg, _, res -> blockedCalls.add(pkg to res) },
        )

        val initial = coord.onForegroundAppChanged("com.game.a", "Game A", "games")
        assertNotNull(initial)
        assertEquals(Decision.ALLOW, initial!!.decision)
        assertEquals(10L, initial.nextDeadlineSec)
        assertTrue(blockedCalls.isEmpty())

        // Advance 9 seconds -> still not blocked
        advanceTimeBy(9_000L)
        runCurrent()
        assertTrue(blockedCalls.isEmpty())

        // Advance past exact single-shot deadline (+1025ms) -> HARD_BLOCK fires automatically!
        advanceTimeBy(1_050L)
        runCurrent()
        assertEquals(1, blockedCalls.size)
        assertEquals("com.game.a", blockedCalls.first().first)
        assertEquals(Decision.HARD_BLOCK, blockedCalls.first().second.decision)
        assertEquals("daily_quota_exhausted", blockedCalls.first().second.reason)

        coord.shutdown()
    }

    @Test
    fun enterStandbyCancelsQuotaTimerFinalizesSessionAndBlocksAllNetworkIo() = runTest {
        val bundle = PolicyBundle(
            deviceId = "dev_test_001",
            policyVersion = 1,
            rules = listOf(
                PolicyRule(
                    id = "r_quota_10s",
                    ruleType = RuleTypes.DAILY_QUOTA,
                    moduleId = MODULE_ID_APP_USAGE,
                    payload = buildJsonObject {
                        put("package_id", "com.game.a")
                        put("weekday_limit_sec", 10)
                        put("action", "hard_block")
                    },
                )
            ),
        )
        val store = seedPairedStore(bundle)
        var blockCount = 0
        val client = YueGuardClient({ server.url("/").toString() }, gate)
        val clock = VirtualGuardClock(this)

        val coord = GuardCoordinator(
            localStore = store,
            networkGate = gate,
            client = client,
            serverUrlProvider = { server.url("/").toString() },
            scope = this,
            clock = clock,
            onBlockEnforced = { _, _, _ -> blockCount++ },
        )

        coord.onForegroundAppChanged("com.game.a", "Game A", "games")
        advanceTimeBy(4_000L)

        val standbyRes = coord.enterStandby("screen_off")
        assertEquals(GateState.STANDBY_SILENT, standbyRes.gateState)
        assertEquals(PresenceStates.STANDBY, coord.uiState.value.presenceState)

        // Advancing virtual time past original 10s quota does NOT fire cancelled quota timer!
        advanceTimeBy(20_000L)
        runCurrent()
        assertEquals(0, blockCount)

        // Outbox has finalized session with termination_reason=screen_off_standby
        val events = store.loadOutbox().events
        assertTrue(events.any { it.eventType == "usage_session_recorded" })

        // Attempting flushOutbox in STANDBY_SILENT synchronously throws with 0 server packets!
        try {
            coord.flushOutbox()
            fail("Expected StandbyNetworkBlockedException")
        } catch (_: StandbyNetworkBlockedException) {
        }
        assertEquals(0, server.requestCount)
        assertTrue(gate.standbyBlockedAttempts >= 1L)

        coord.shutdown()
    }

    @Test
    fun offlineUnlockUnblocksHardBlockedApp100PercentOfflineAndRejectsReplay() = runTest {
        val bundle = PolicyBundle(
            deviceId = "dev_test_001",
            policyVersion = 3,
            rules = listOf(
                PolicyRule(
                    id = "r_block",
                    ruleType = RuleTypes.BLOCKLIST,
                    moduleId = MODULE_ID_APP_USAGE,
                    payload = buildJsonObject {
                        put("package_id", "com.game.a")
                        put("action", "hard_block")
                    },
                )
            ),
        )
        val store = seedPairedStore(bundle)
        val client = YueGuardClient({ server.url("/").toString() }, gate)
        val clock = VirtualGuardClock(this)

        // Force STANDBY_SILENT to prove 0 network calls happen during offline unlock!
        gate.enterStandbySilent()

        val coord = GuardCoordinator(
            localStore = store,
            networkGate = gate,
            client = client,
            serverUrlProvider = { server.url("/").toString() },
            scope = this,
            clock = clock,
        )

        assertEquals(Decision.HARD_BLOCK, coord.onForegroundAppChanged("com.game.a")?.decision)

        val generated = OfflineUnlockVerifier.generateCode(testSecret, "dev_test_001", 15, clock.nowUtcMs())
        val firstRedeem = coord.redeemOfflineUnlockCode(generated.code, "com.game.a")
        assertTrue(firstRedeem is OfflineUnlockResult.Success)
        assertEquals(15, (firstRedeem as OfflineUnlockResult.Success).durationBucketMin)

        // App is now ALLOWED via Tier 2 override_hard_block local grant!
        val afterUnlock = coord.onForegroundAppChanged("com.game.a")
        assertEquals(Decision.ALLOW, afterUnlock?.decision)
        assertEquals(2, afterUnlock?.tier)

        // Replaying same (slot, code) is rejected!
        val replay = coord.redeemOfflineUnlockCode(generated.code, "com.game.a")
        assertTrue(replay is OfflineUnlockResult.AlreadyUsed)

        // Outbox recorded offline_unlock_redeemed with 0 network traffic sent!
        assertTrue(store.loadOutbox().events.any { it.eventType == "offline_unlock_redeemed" })
        assertEquals(0, server.requestCount)
        assertEquals(0L, gate.standbyBlockedAttempts)

        coord.shutdown()
    }

    @Test
    fun softBlockBypassAndOfflineThreeStrikePinLockoutEnqueueExactEvents() = runTest {
        val bundle = PolicyBundle(
            deviceId = "dev_test_001",
            policyVersion = 4,
            guardianPinHash = fastPinHash,
            rules = listOf(
                PolicyRule(
                    id = "r_soft",
                    ruleType = RuleTypes.BLOCKLIST,
                    moduleId = MODULE_ID_APP_USAGE,
                    payload = buildJsonObject {
                        put("package_id", "com.video.b")
                        put("action", "soft_block")
                    },
                )
            ),
        )
        val store = seedPairedStore(bundle)
        val client = YueGuardClient({ server.url("/").toString() }, gate)
        val clock = VirtualGuardClock(this)

        // Enter STANDBY_SILENT so PIN verify uses offline Argon2id with ZERO network calls
        gate.enterStandbySilent()

        val coord = GuardCoordinator(
            localStore = store,
            networkGate = gate,
            client = client,
            serverUrlProvider = { server.url("/").toString() },
            scope = this,
            clock = clock,
        )

        assertEquals(Decision.SOFT_BLOCK, coord.onForegroundAppChanged("com.video.b")?.decision)
        coord.recordSoftBlockBypass("com.video.b", "r_soft", "app_blocked")
        assertEquals(Decision.ALLOW, coord.onForegroundAppChanged("com.video.b")?.decision)
        assertTrue(store.loadOutbox().events.any { it.eventType == "soft_block_bypassed" })

        // 3 consecutive wrong PINs -> 30s lockout + tamper.auth_failed under module_id="app_usage" + 0 network calls!
        val p1 = coord.verifyGuardianPin("000000")
        assertTrue(p1 is PinVerifyUiResult.Invalid && p1.attemptsRemaining == 2)
        val p2 = coord.verifyGuardianPin("000000")
        assertTrue(p2 is PinVerifyUiResult.Invalid && p2.attemptsRemaining == 1)
        val p3 = coord.verifyGuardianPin("000000")
        assertTrue(p3 is PinVerifyUiResult.Locked && p3.retryAfterSec == 30L && p3.triggeredTamper)

        val tamperEvents = store.loadOutbox().events.filter { it.eventType == "tamper.auth_failed" }
        assertEquals(1, tamperEvents.size)
        assertEquals(MODULE_ID_APP_USAGE, tamperEvents.first().moduleId)
        assertEquals(0, server.requestCount)
        assertEquals(0L, gate.standbyBlockedAttempts)

        coord.shutdown()
    }

    @Test
    fun startupReconcilesUncleanKillMarkerAndLingeringActiveSession() = runTest {
        val baseUtc = Instant.parse("2026-06-15T12:00:00Z").toEpochMilli()
        val store = seedPairedStore(PolicyBundle(deviceId = "dev_test_001", policyVersion = 1))
        store.saveRuntimeMarker(
            RuntimeMarkerFile(
                cleanExit = false,
                pid = 1234,
                startedAt = "2026-06-15T11:00:00Z",
                lastSeenAt = "2026-06-15T11:55:00Z",
                wasStandby = false,
            )
        )
        store.saveUsageState(
            UsageStateFile(
                localDate = "2026-06-15",
                activeSession = ActiveSessionRecord(
                    sessionId = "ses_prev",
                    packageId = "com.game.a",
                    displayName = "Game A",
                    category = "games",
                    startedAtUtcMs = baseUtc - 120_000L,
                    startedMonoMs = 1_000L,
                    accumulatedMs = 0L,
                    timezoneOffsetMin = 0,
                ),
            )
        )

        val client = YueGuardClient({ server.url("/").toString() }, gate)
        val clock = VirtualGuardClock(this, baseUtcMs = baseUtc)
        val coord = GuardCoordinator(
            localStore = store,
            networkGate = gate,
            client = client,
            serverUrlProvider = { server.url("/").toString() },
            scope = this,
            clock = clock,
        )

        val reloadedUsage = store.loadUsageState()
        assertEquals("sigkill", reloadedUsage.pendingLastExitInfo?.reason)
        assertEquals(null, reloadedUsage.activeSession)

        val reconciledEvents = store.loadOutbox().events.filter { it.eventType == "usage_session_recorded" }
        assertEquals(1, reconciledEvents.size)
        assertEquals("\"process_restarted_reconciled\"", reconciledEvents.first().payload["termination_reason"].toString())

        coord.shutdown()
    }

    @Test
    fun urgentFlushFailurePreservesDurableOutboxWithoutCrashing() = runTest {
        server.enqueue(MockResponse().setResponseCode(503).setBody("""{"error":{"code":"UNAVAILABLE","message":"down"}}"""))
        val bundle = PolicyBundle(
            deviceId = "dev_test_001",
            policyVersion = 1,
            rules = listOf(
                PolicyRule(
                    id = "r_block",
                    ruleType = RuleTypes.BLOCKLIST,
                    moduleId = MODULE_ID_APP_USAGE,
                    payload = buildJsonObject {
                        put("package_id", "com.game.a")
                        put("action", "hard_block")
                    },
                )
            ),
        )
        val store = seedPairedStore(bundle)
        val client = YueGuardClient({ server.url("/").toString() }, gate)
        val clock = VirtualGuardClock(this)

        val coord = GuardCoordinator(
            localStore = store,
            networkGate = gate,
            client = client,
            serverUrlProvider = { server.url("/").toString() },
            scope = this,
            clock = clock,
        )

        assertEquals(Decision.HARD_BLOCK, coord.onForegroundAppChanged("com.game.a")?.decision)
        // Advance slightly so background flush completes cleanly against 503 without throwing!
        advanceTimeBy(100L)
        runCurrent()

        // Event remains durably preserved in outbox.json!
        assertTrue(store.loadOutbox().events.any { it.eventType == "hard_block_triggered" })
        coord.shutdown()
    }

    @Test
    fun onClientTerminatingDeliversFrameBeforeCloseAcross10ConsecutiveTrials() {
        kotlinx.coroutines.runBlocking {
            val workerScope = kotlinx.coroutines.CoroutineScope(
                kotlinx.coroutines.SupervisorJob() + kotlinx.coroutines.Dispatchers.Default
            )
            try {
                for (trial in 1..10) {
                    val termLatch = java.util.concurrent.CountDownLatch(1)
                    val observedReason = java.util.concurrent.atomic.AtomicReference("")
                    val closedBeforeTerm = java.util.concurrent.atomic.AtomicBoolean(false)

                    server.enqueue(
                        MockResponse().withWebSocketUpgrade(object : okhttp3.WebSocketListener() {
                            override fun onMessage(webSocket: okhttp3.WebSocket, text: String) {
                                val obj = com.yueguard.android.net.YueGuardJson.parseToJsonElement(text)
                                    as kotlinx.serialization.json.JsonObject
                                val type = (obj["type"] as? kotlinx.serialization.json.JsonPrimitive)?.content.orEmpty()
                                if (type == "hello") {
                                    webSocket.send(
                                        """{"type":"hello_ack","server_time":"2026-06-15T12:00:00Z","clock_skew_ms":0,"enabled_capabilities":["core.presence.v1"],"config":{},"policy_up_to_date":true,"policy_bundle":null}"""
                                    )
                                } else if (type == "client_terminating") {
                                    observedReason.set(
                                        (obj["reason"] as? kotlinx.serialization.json.JsonPrimitive)?.content.orEmpty()
                                    )
                                    termLatch.countDown()
                                    webSocket.close(1000, "ack")
                                }
                            }

                            override fun onClosing(webSocket: okhttp3.WebSocket, code: Int, reason: String) {
                                if (termLatch.count > 0) {
                                    closedBeforeTerm.set(true)
                                }
                                webSocket.close(code, reason)
                            }
                        })
                    )

                    val trialDir = Files.createTempDirectory("yg_term_trial_$trial").toFile()
                    val trialGate = NetworkGate()
                    try {
                        val store = LocalStore(trialDir).apply {
                            saveCredentials(
                                CredentialsFile(
                                    paired = true,
                                    deviceId = "dev_term_$trial",
                                    groupId = "grp_1",
                                    deviceName = "Pixel Term",
                                    deviceToken = "ygd_tok_$trial",
                                    offlineUnlockSecret = testSecret,
                                )
                            )
                            savePolicyBundle(PolicyBundle(deviceId = "dev_term_$trial", policyVersion = 1))
                        }
                        val client = YueGuardClient({ server.url("/").toString() }, trialGate)
                        val coord = GuardCoordinator(
                            localStore = store,
                            networkGate = trialGate,
                            client = client,
                            serverUrlProvider = { server.url("/").toString() },
                            scope = workerScope,
                            clock = object : GuardClock {
                                override fun nowUtcMs(): Long = Instant.parse("2026-06-15T12:00:00Z").toEpochMilli()
                                override fun monotonicElapsedMs(): Long = 5000L
                                override fun timezoneOffsetMin(): Int = 0
                            },
                        )

                        assertTrue("Trial $trial failed to connect WS", coord.connectDeviceWs())
                        coord.onClientTerminating("task_removed")

                        assertTrue(
                            "Trial $trial: client_terminating frame was dropped before socket close!",
                            termLatch.await(3, java.util.concurrent.TimeUnit.SECONDS),
                        )
                        assertEquals("task_removed", observedReason.get())
                        assertEquals(false, closedBeforeTerm.get())
                        coord.shutdown()
                    } finally {
                        trialGate.close()
                        trialDir.deleteRecursively()
                    }
                }
            } finally {
                workerScope.coroutineContext[kotlinx.coroutines.Job]?.cancel()
            }
        }
    }

    @Test
    fun foregroundEventDuringStandbySilentNeverArmsQuotaTimerOrTriggersEnforcement() = runTest {
        val bundle = PolicyBundle(
            deviceId = "dev_test_001",
            policyVersion = 2,
            rules = listOf(
                PolicyRule(
                    id = "r_quota_1s",
                    ruleType = RuleTypes.DAILY_QUOTA,
                    moduleId = MODULE_ID_APP_USAGE,
                    payload = buildJsonObject {
                        put("package_id", "com.game.a")
                        put("weekday_limit_sec", 1)
                        put("action", "hard_block")
                    },
                )
            ),
        )
        val store = seedPairedStore(bundle)
        var blockFiredCount = 0
        val client = YueGuardClient({ server.url("/").toString() }, gate)
        val clock = VirtualGuardClock(this)

        val coord = GuardCoordinator(
            localStore = store,
            networkGate = gate,
            client = client,
            serverUrlProvider = { server.url("/").toString() },
            scope = this,
            clock = clock,
            onBlockEnforced = { _, _, _ -> blockFiredCount++ },
        )

        coord.forceSilentStandbyWithoutNetwork()
        assertEquals(GateState.STANDBY_SILENT, gate.state)

        // Foreground app arrives during STANDBY_SILENT with 1s remaining deadline -> MUST NOT arm quotaJob!
        val res = coord.onForegroundAppChanged("com.game.a", "Game A", "games")
        assertEquals(Decision.ALLOW, res?.decision)
        assertEquals(1L, res?.nextDeadlineSec)

        advanceTimeBy(10_000L)
        runCurrent()
        assertEquals("quotaJob MUST NOT fire during STANDBY_SILENT!", 0, blockFiredCount)
        assertEquals(0, server.requestCount)
        coord.shutdown()
    }

    @Test
    fun controlCommandPauseFollowedImmediatelyByClose4005AlwaysArmsAutoResume20x() {
        kotlinx.coroutines.runBlocking {
            val workerScope = kotlinx.coroutines.CoroutineScope(
                kotlinx.coroutines.SupervisorJob() + kotlinx.coroutines.Dispatchers.Default
            )
            try {
                for (trial in 1..20) {
                    val reconnectedLatch = java.util.concurrent.CountDownLatch(1)
                    val helloCount = java.util.concurrent.atomic.AtomicInteger(0)

                    // Enqueue 2 WS upgrades per trial: initial connection (sends pause + immediate 4005)
                    // and auto-resumed reconnection!
                    val handler = object : okhttp3.WebSocketListener() {
                        override fun onMessage(webSocket: okhttp3.WebSocket, text: String) {
                            val obj = com.yueguard.android.net.YueGuardJson.parseToJsonElement(text)
                                as kotlinx.serialization.json.JsonObject
                            val type = (obj["type"] as? kotlinx.serialization.json.JsonPrimitive)?.content.orEmpty()
                            if (type == "hello") {
                                val count = helloCount.incrementAndGet()
                                webSocket.send(
                                    """{"type":"hello_ack","server_time":"2026-06-15T12:00:00Z","clock_skew_ms":0,"enabled_capabilities":["core.presence.v1"],"config":{},"policy_up_to_date":true,"policy_bundle":null}"""
                                )
                                if (count == 1) {
                                    // Immediately send pause control_command followed back-to-back by WS Close 4005!
                                    val resumeAt = com.yueguard.android.net.formatInstantUtc(
                                        System.currentTimeMillis() + 120L
                                    )
                                    webSocket.send(
                                        """{"type":"control_command","command_id":"cmd_$trial","module_id":"core","command_type":"pause","payload":{"duration_sec":1,"resume_at":"$resumeAt"}}"""
                                    )
                                    webSocket.close(
                                        com.yueguard.android.net.WsCloseCodes.MONITORING_PAUSED,
                                        "MONITORING_PAUSED",
                                    )
                                } else {
                                    reconnectedLatch.countDown()
                                }
                            }
                        }
                    }
                    server.enqueue(MockResponse().withWebSocketUpgrade(handler))
                    server.enqueue(MockResponse().withWebSocketUpgrade(handler))

                    val trialDir = Files.createTempDirectory("yg_pause_trial_$trial").toFile()
                    val trialGate = NetworkGate()
                    try {
                        val store = LocalStore(trialDir).apply {
                            saveCredentials(
                                CredentialsFile(
                                    paired = true,
                                    deviceId = "dev_pause_$trial",
                                    groupId = "grp_1",
                                    deviceName = "Pixel Pause",
                                    deviceToken = "ygd_tok_$trial",
                                    offlineUnlockSecret = testSecret,
                                )
                            )
                            savePolicyBundle(PolicyBundle(deviceId = "dev_pause_$trial", policyVersion = 1))
                        }
                        val client = YueGuardClient({ server.url("/").toString() }, trialGate)
                        val coord = GuardCoordinator(
                            localStore = store,
                            networkGate = trialGate,
                            client = client,
                            serverUrlProvider = { server.url("/").toString() },
                            scope = workerScope,
                            clock = object : GuardClock {
                                override fun nowUtcMs(): Long = System.currentTimeMillis()
                                override fun monotonicElapsedMs(): Long = System.nanoTime() / 1_000_000L
                                override fun timezoneOffsetMin(): Int = 0
                            },
                        )

                        assertTrue("Trial $trial initial WS connect failed", coord.connectDeviceWs())
                        assertTrue(
                            "Trial $trial: pause auto-resume timer was dropped by 4005 close race!",
                            reconnectedLatch.await(3, java.util.concurrent.TimeUnit.SECONDS),
                        )
                        coord.shutdown()
                    } finally {
                        trialGate.close()
                        trialDir.deleteRecursively()
                    }
                }
            } finally {
                workerScope.coroutineContext[kotlinx.coroutines.Job]?.cancel()
            }
        }
    }

    @Test
    fun recordSoftBlockBypassResumesActiveForegroundSessionTrackingAndRecordsUsage() = runTest {
        val bundle = PolicyBundle(
            deviceId = "dev_test_001",
            policyVersion = 5,
            rules = listOf(
                PolicyRule(
                    id = "r_soft",
                    ruleType = RuleTypes.BLOCKLIST,
                    moduleId = MODULE_ID_APP_USAGE,
                    payload = buildJsonObject {
                        put("package_id", "com.video.b")
                        put("action", "soft_block")
                    },
                )
            ),
        )
        val store = seedPairedStore(bundle)
        val client = YueGuardClient({ server.url("/").toString() }, gate)
        val clock = VirtualGuardClock(this)
        server.enqueue(MockResponse().setResponseCode(200).setBody("""{"batch_id":"b1","accepted":1,"deduplicated":0}"""))

        val coord = GuardCoordinator(
            localStore = store,
            networkGate = gate,
            client = client,
            serverUrlProvider = { server.url("/").toString() },
            scope = this,
            clock = clock,
        )

        // Hit SOFT_BLOCK -> activeSession cleared
        assertEquals(Decision.SOFT_BLOCK, coord.onForegroundAppChanged("com.video.b", "Video B", "video")?.decision)
        assertEquals(null, coord.uiState.value.activeApp)

        // User taps "Continue Anyway" -> MUST immediately restart activeSession tracking for com.video.b!
        coord.recordSoftBlockBypass("com.video.b", "r_soft", "app_blocked")
        assertEquals("com.video.b", coord.uiState.value.activeApp)

        // User spends 45s in the bypassed app, then switches to another app
        advanceTimeBy(45_000L)
        coord.onForegroundAppChanged("com.other.app", "Other App", "productivity")

        val usedMs = coord.uiState.value.dailyAppUsedMs["com.video.b"] ?: 0L
        assertEquals("Post-bypass usage of com.video.b must be recorded!", 45_000L, usedMs)
        val recordedSessions = store.loadOutbox().events.filter {
            it.eventType == "usage_session_recorded" && it.payload["package_id"].toString() == "\"com.video.b\""
        }
        assertEquals(1, recordedSessions.size)
        assertEquals("45000", recordedSessions.first().payload["duration_ms"].toString())
        coord.shutdown()
    }

    @Test
    fun wildcardOfflineUnlockArmsCoalescedFlushTimerWhenActiveOnline() = runTest {
        server.enqueue(MockResponse().setResponseCode(200).setBody("""{"batch_id":"b_off","accepted":1,"deduplicated":0}"""))
        val store = seedPairedStore(PolicyBundle(deviceId = "dev_test_001", policyVersion = 1))
        val client = YueGuardClient({ server.url("/").toString() }, gate)
        val clock = VirtualGuardClock(this)

        val coord = GuardCoordinator(
            localStore = store,
            networkGate = gate,
            client = client,
            serverUrlProvider = { server.url("/").toString() },
            scope = this,
            clock = clock,
        )

        val generated = OfflineUnlockVerifier.generateCode(testSecret, "dev_test_001", 15, clock.nowUtcMs())
        val res = coord.redeemOfflineUnlockCode(generated.code, "*")
        assertTrue(res is OfflineUnlockResult.Success)
        assertEquals(1, coord.outboxSize())

        // Advance past default batch_flush_interval_sec (300s) -> coalesced flush timer flushes outbox!
        advanceTimeBy(301_000L)
        runCurrent()
        val req = server.takeRequest(3, java.util.concurrent.TimeUnit.SECONDS)
        assertNotNull("Expected coalesced telemetry flush HTTP request", req)
        assertEquals("/api/v1/devices/dev_test_001/telemetry", req?.path)
        val deadline = System.currentTimeMillis() + 2_000L
        while (System.currentTimeMillis() < deadline && coord.outboxSize() > 0) {
            runCurrent()
            if (coord.outboxSize() == 0) break
            Thread.sleep(10L)
        }
        assertEquals(0, coord.outboxSize())
        coord.shutdown()
    }

    @Test
    fun blackholedWakeImmediatelyPreemptedByDozeReachesStandbySilentWellUnder1000ms() {
        kotlinx.coroutines.runBlocking {
            val workerScope = kotlinx.coroutines.CoroutineScope(
                kotlinx.coroutines.SupervisorJob() + kotlinx.coroutines.Dispatchers.Default
            )
            // Mode 1: blackhole at HTTP/WS upgrade (SocketPolicy.NO_RESPONSE -> stalls openDeferred)
            // Mode 2: WS upgrades and receives hello, NEVER replies hello_ack -> stalls helloAckDeferred
            val blackholeServer = MockWebServer()
            blackholeServer.start()
            try {
                for (mode in listOf("upgrade_blackhole", "hello_ack_blackhole")) {
                    val trialDir = Files.createTempDirectory("yg_n3_$mode").toFile()
                    val trialGate = NetworkGate()
                    val helloReceivedOnBlackhole = java.util.concurrent.CountDownLatch(1)

                    // Initial healthy WS handshake so server configures standbyFlushTimeoutMs = 300ms
                    blackholeServer.enqueue(
                        MockResponse().withWebSocketUpgrade(object : okhttp3.WebSocketListener() {
                            override fun onMessage(webSocket: okhttp3.WebSocket, text: String) {
                                val obj = com.yueguard.android.net.YueGuardJson.parseToJsonElement(text)
                                    as kotlinx.serialization.json.JsonObject
                                val type = (obj["type"] as? kotlinx.serialization.json.JsonPrimitive)?.content.orEmpty()
                                when (type) {
                                    "hello" -> webSocket.send(
                                        """{"type":"hello_ack","server_time":"2026-06-15T12:00:00Z","clock_skew_ms":0,"enabled_capabilities":["core.presence.v1"],"config":{"standby_debounce_ms":0,"standby_flush_timeout_ms":300},"policy_up_to_date":true,"policy_bundle":null}"""
                                    )
                                    "state_transition" -> {
                                        val seq = (obj["state_seq"] as kotlinx.serialization.json.JsonPrimitive).content.toLong()
                                        webSocket.send("""{"type":"standby_ack","state_seq":$seq,"standby_since":"2026-06-15T12:00:01Z"}""")
                                    }
                                }
                            }

                            override fun onClosing(webSocket: okhttp3.WebSocket, code: Int, reason: String) {
                                webSocket.close(code, reason)
                            }
                        })
                    )

                    // Next WS dial (on wake) hits the blackhole!
                    if (mode == "upgrade_blackhole") {
                        blackholeServer.enqueue(
                            MockResponse().setSocketPolicy(okhttp3.mockwebserver.SocketPolicy.NO_RESPONSE)
                        )
                    } else {
                        blackholeServer.enqueue(
                            MockResponse().withWebSocketUpgrade(object : okhttp3.WebSocketListener() {
                                override fun onMessage(webSocket: okhttp3.WebSocket, text: String) {
                                    helloReceivedOnBlackhole.countDown()
                                    // Intentionally NEVER send hello_ack!
                                }
                            })
                        )
                    }

                    try {
                        val store = LocalStore(trialDir).apply {
                            saveCredentials(
                                CredentialsFile(
                                    paired = true,
                                    deviceId = "dev_n3_$mode",
                                    groupId = "grp_1",
                                    deviceName = "Pixel N3",
                                    deviceToken = "ygd_tok_n3",
                                    offlineUnlockSecret = testSecret,
                                )
                            )
                            savePolicyBundle(PolicyBundle(deviceId = "dev_n3_$mode", policyVersion = 1))
                        }
                        val url = blackholeServer.url("/").toString().trimEnd('/')
                        val client = YueGuardClient({ url }, trialGate)
                        val coord = GuardCoordinator(
                            localStore = store,
                            networkGate = trialGate,
                            client = client,
                            serverUrlProvider = { url },
                            scope = workerScope,
                            clock = object : GuardClock {
                                override fun nowUtcMs(): Long = System.currentTimeMillis()
                                override fun monotonicElapsedMs(): Long = System.nanoTime() / 1_000_000L
                                override fun timezoneOffsetMin(): Int = 0
                            },
                        )
                        val ctrl = StandbyController(
                            scope = workerScope,
                            debounceMsProvider = { 0L },
                            onEnterStandby = { r -> coord.enterStandby(r) },
                            onWakeFromStandby = { coord.wakeFromStandby() },
                        )

                        try {
                            // 1. Connect cleanly so standbyFlushTimeoutMs = 300ms is applied, then enter standby
                            assertTrue("Initial healthy connect failed ($mode)", coord.connectDeviceWs())
                            assertEquals(300L, coord.protocolConfig.standbyFlushTimeoutMs)
                            ctrl.onDozeEntered()
                            val firstStandbyDeadline = System.currentTimeMillis() + 1500L
                            while (System.currentTimeMillis() < firstStandbyDeadline && trialGate.state != GateState.STANDBY_SILENT) {
                                kotlinx.coroutines.delay(10L)
                            }
                            assertEquals(GateState.STANDBY_SILENT, trialGate.state)

                            // 2. Wake onto blackholed server!
                            ctrl.onScreenOn()
                            if (mode == "hello_ack_blackhole") {
                                assertTrue(
                                    "Expected blackhole server to receive hello frame",
                                    helloReceivedOnBlackhole.await(2, java.util.concurrent.TimeUnit.SECONDS),
                                )
                            } else {
                                val wakeDeadline = System.currentTimeMillis() + 1000L
                                while (System.currentTimeMillis() < wakeDeadline && trialGate.state != GateState.ACTIVE_ONLINE) {
                                    kotlinx.coroutines.delay(5L)
                                }
                                kotlinx.coroutines.delay(60L)
                            }

                            // 3. Immediately trigger Doze while wake is stalled on the blackhole!
                            val t0 = System.nanoTime()
                            ctrl.onDozeEntered()
                            val settleDeadline = System.currentTimeMillis() + 2500L
                            while (System.currentTimeMillis() < settleDeadline &&
                                (trialGate.state != GateState.STANDBY_SILENT || coord.uiState.value.presenceState != PresenceStates.STANDBY)
                            ) {
                                kotlinx.coroutines.delay(5L)
                            }
                            val elapsedMs = (System.nanoTime() - t0) / 1_000_000L

                            assertEquals(
                                "Mode=$mode did not reach STANDBY_SILENT!",
                                GateState.STANDBY_SILENT,
                                trialGate.state,
                            )
                            assertEquals(PresenceStates.STANDBY, coord.uiState.value.presenceState)
                            assertTrue(
                                "Mode=$mode Doze preemption took ${elapsedMs}ms (must be <1000ms, NOT 5041ms!)",
                                elapsedMs < 1000L,
                            )
                        } finally {
                            ctrl.shutdown()
                            coord.shutdown()
                        }
                    } finally {
                        trialGate.close()
                        trialDir.deleteRecursively()
                    }
                }
            } finally {
                workerScope.coroutineContext[kotlinx.coroutines.Job]?.cancel()
                blackholeServer.shutdown()
            }
        }
    }

    @Test
    fun outOfOrderPolicyUpdatesAndStaleRefreshOrHelloAckNeverRollBackNewerHardBlock() {
        kotlinx.coroutines.runBlocking {
            val workerScope = kotlinx.coroutines.CoroutineScope(
                kotlinx.coroutines.SupervisorJob() + kotlinx.coroutines.Dispatchers.Default
            )
            val testServer = MockWebServer()
            val trialDir = Files.createTempDirectory("yg_c1_it3_d1").toFile()
            val trialGate = NetworkGate()

            val bundleV4 = PolicyBundle(
                deviceId = "dev_d1",
                policyVersion = 4,
                policyHash = "sha256:v4",
                rules = listOf(
                    PolicyRule(
                        id = "r_group_v4",
                        ruleType = RuleTypes.BLOCKLIST,
                        moduleId = MODULE_ID_APP_USAGE,
                        payload = buildJsonObject {
                            put("app_group_id", "ag_1")
                            put("action", "soft_block")
                        },
                    )
                ),
            )
            val bundleV5 = PolicyBundle(
                deviceId = "dev_d1",
                policyVersion = 5,
                policyHash = "sha256:v5",
                rules = listOf(
                    PolicyRule(
                        id = "r_group_v5",
                        ruleType = RuleTypes.BLOCKLIST,
                        moduleId = MODULE_ID_APP_USAGE,
                        payload = buildJsonObject {
                            put("app_group_id", "ag_1")
                            put("action", "soft_block")
                        },
                    )
                ),
            )
            val bundleV6 = PolicyBundle(
                deviceId = "dev_d1",
                policyVersion = 6,
                policyHash = "sha256:v6",
                rules = listOf(
                    PolicyRule(
                        id = "r_group_v6",
                        ruleType = RuleTypes.BLOCKLIST,
                        moduleId = MODULE_ID_APP_USAGE,
                        payload = buildJsonObject {
                            put("app_group_id", "ag_1")
                            put("action", "soft_block")
                        },
                    ),
                    PolicyRule(
                        id = "r_hard_v6",
                        ruleType = RuleTypes.BLOCKLIST,
                        moduleId = MODULE_ID_APP_USAGE,
                        payload = buildJsonObject {
                            put("package_id", "com.target.blocked")
                            put("action", "hard_block")
                        },
                    ),
                ),
            )
            val bundleV7 = PolicyBundle(
                deviceId = "dev_d1",
                policyVersion = 7,
                policyHash = "sha256:v7",
                rules = bundleV6.rules,
            )
            val bundleV8 = PolicyBundle(
                deviceId = "dev_d1",
                policyVersion = 8,
                policyHash = "sha256:v8",
                rules = bundleV6.rules + PolicyRule(
                    id = "r_hard_v8",
                    ruleType = RuleTypes.BLOCKLIST,
                    moduleId = MODULE_ID_APP_USAGE,
                    payload = buildJsonObject {
                        put("package_id", "com.target.v8")
                        put("action", "hard_block")
                    },
                ),
            )

            val policyAcks = java.util.concurrent.CopyOnWriteArrayList<Long>()
            val appsRequestCount = java.util.concurrent.atomic.AtomicInteger(0)
            val v5AppsStarted = java.util.concurrent.CountDownLatch(1)
            val v6AckedLatch = java.util.concurrent.CountDownLatch(1)
            val v8AckedLatch = java.util.concurrent.CountDownLatch(1)
            val reconnectedHelloAckLatch = java.util.concurrent.CountDownLatch(1)
            val serverWsRef = java.util.concurrent.atomic.AtomicReference<okhttp3.WebSocket?>(null)
            val helloCount = java.util.concurrent.atomic.AtomicInteger(0)

            // Controls for Part C concurrent refreshPolicyConditional(v7) vs WS policy_update(v8) barrier
            val policyEndpointBundleRef = java.util.concurrent.atomic.AtomicReference(bundleV5)
            val blockNextAppsForV7 = java.util.concurrent.atomic.AtomicBoolean(false)
            val v7AppsEntered = java.util.concurrent.CountDownLatch(1)
            val releaseV7Apps = java.util.concurrent.CountDownLatch(1)

            val wsListener = object : okhttp3.WebSocketListener() {
                override fun onOpen(webSocket: okhttp3.WebSocket, response: okhttp3.Response) {
                    serverWsRef.set(webSocket)
                }

                override fun onMessage(webSocket: okhttp3.WebSocket, text: String) {
                    val obj = com.yueguard.android.net.YueGuardJson.parseToJsonElement(text)
                        as kotlinx.serialization.json.JsonObject
                    val type = (obj["type"] as? kotlinx.serialization.json.JsonPrimitive)?.content.orEmpty()
                    when (type) {
                        "hello" -> {
                            val n = helloCount.incrementAndGet()
                            val ackMsg = if (n == 1) {
                                com.yueguard.android.net.HelloAckMessage(
                                    serverTime = "2026-06-15T12:00:00Z",
                                    enabledCapabilities = listOf("core.presence.v1", "app_usage.v1"),
                                    config = com.yueguard.android.net.ProtocolConfig(graceWindowSec = 1),
                                    policyUpToDate = true,
                                    policyBundle = null,
                                )
                            } else {
                                // Reconnect delivers a strictly STALE v5 bundle (without HARD_BLOCK rules)!
                                com.yueguard.android.net.HelloAckMessage(
                                    serverTime = "2026-06-15T12:00:05Z",
                                    enabledCapabilities = listOf("core.presence.v1", "app_usage.v1"),
                                    config = com.yueguard.android.net.ProtocolConfig(graceWindowSec = 1),
                                    policyUpToDate = false,
                                    policyBundle = bundleV5,
                                )
                            }
                            webSocket.send(
                                com.yueguard.android.net.YueGuardJson.encodeToString(
                                    com.yueguard.android.net.HelloAckMessage.serializer(),
                                    ackMsg,
                                )
                            )
                            if (n >= 2) {
                                reconnectedHelloAckLatch.countDown()
                            }
                        }
                        "policy_ack" -> {
                            val ver = (obj["policy_version"] as kotlinx.serialization.json.JsonPrimitive).content.toLong()
                            policyAcks.add(ver)
                            if (ver == 6L) v6AckedLatch.countDown()
                            if (ver == 8L) v8AckedLatch.countDown()
                        }
                        "telemetry_batch" -> {
                            val batchId = (obj["batch_id"] as kotlinx.serialization.json.JsonPrimitive).content
                            webSocket.send("""{"type":"telemetry_ack","batch_id":"$batchId","accepted":1,"deduplicated":0}""")
                        }
                    }
                }

                override fun onClosing(webSocket: okhttp3.WebSocket, code: Int, reason: String) {
                    webSocket.close(code, reason)
                }
            }

            testServer.dispatcher = object : okhttp3.mockwebserver.Dispatcher() {
                override fun dispatch(request: okhttp3.mockwebserver.RecordedRequest): MockResponse {
                    val path = request.path.orEmpty()
                    return when {
                        path.startsWith("/api/v1/ws/device") ->
                            MockResponse().withWebSocketUpgrade(wsListener)
                        path.endsWith("/apps") -> {
                            val callNum = appsRequestCount.incrementAndGet()
                            if (callNum == 1) {
                                // First GET /apps (for v5): intentionally slow so v6 arrives mid-flight!
                                v5AppsStarted.countDown()
                                Thread.sleep(250L)
                                MockResponse().setResponseCode(200).setBody(
                                    """{"apps":[],"app_groups":[{"id":"ag_1","name":"Games","packages":["com.group.stale_v5"]}]}"""
                                )
                            } else if (blockNextAppsForV7.compareAndSet(true, false)) {
                                // Deterministic barrier for refreshPolicyConditional(v7) racing WS policy_update(v8)!
                                v7AppsEntered.countDown()
                                releaseV7Apps.await(3, java.util.concurrent.TimeUnit.SECONDS)
                                MockResponse().setResponseCode(200).setBody(
                                    """{"apps":[],"app_groups":[{"id":"ag_1","name":"Games","packages":["com.group.stale_v7"]}]}"""
                                )
                            } else {
                                // Fast GET /apps for newer v6 / v8!
                                MockResponse().setResponseCode(200).setBody(
                                    """{"apps":[],"app_groups":[{"id":"ag_1","name":"Games","packages":["com.group.fresh"]}]}"""
                                )
                            }
                        }
                        path.endsWith("/policy") -> {
                            val b = policyEndpointBundleRef.get()
                            val json = com.yueguard.android.net.YueGuardJson.encodeToString(
                                PolicyBundle.serializer(),
                                b,
                            )
                            MockResponse()
                                .setResponseCode(200)
                                .addHeader("ETag", "\"${b.policyHash}\"")
                                .setBody(json)
                        }
                        path.endsWith("/telemetry") ->
                            MockResponse().setResponseCode(200).setBody("""{"batch_id":"b_http","accepted":1,"deduplicated":0}""")
                        else ->
                            MockResponse().setResponseCode(200).setBody("{}")
                    }
                }
            }
            testServer.start()

            try {
                val store = LocalStore(trialDir).apply {
                    saveCredentials(
                        CredentialsFile(
                            paired = true,
                            deviceId = "dev_d1",
                            groupId = "grp_1",
                            deviceName = "Pixel D1",
                            deviceToken = "ygd_tok_d1",
                            offlineUnlockSecret = testSecret,
                        )
                    )
                    savePolicyBundle(bundleV4)
                    saveUsageState(UsageStateFile(appGroups = mapOf("ag_1" to listOf("com.group.init"))))
                }
                val baseUrl = testServer.url("/").toString().trimEnd('/')
                val client = YueGuardClient({ baseUrl }, trialGate)
                val coord = GuardCoordinator(
                    localStore = store,
                    networkGate = trialGate,
                    client = client,
                    serverUrlProvider = { baseUrl },
                    scope = workerScope,
                    clock = object : GuardClock {
                        override fun nowUtcMs(): Long = Instant.parse("2026-06-15T12:00:00Z").toEpochMilli()
                        override fun monotonicElapsedMs(): Long = 10_000L
                        override fun timezoneOffsetMin(): Int = 0
                    },
                )

                try {
                    assertTrue("Initial WS connect failed", coord.connectDeviceWs())
                    val ws = requireNotNull(serverWsRef.get())

                    // --- Part A: v5 (slow GET /apps) raced against v6 (HARD_BLOCK, fast GET /apps) ---
                    ws.send(
                        com.yueguard.android.net.YueGuardJson.encodeToString(
                            com.yueguard.android.net.PolicyUpdateMessage.serializer(),
                            com.yueguard.android.net.PolicyUpdateMessage(policyBundle = bundleV5),
                        )
                    )
                    assertTrue("Expected v5 GET /apps to start", v5AppsStarted.await(2, java.util.concurrent.TimeUnit.SECONDS))
                    // While v5 GET /apps is in flight, push v6 (adds HARD_BLOCK for com.target.blocked)!
                    ws.send(
                        com.yueguard.android.net.YueGuardJson.encodeToString(
                            com.yueguard.android.net.PolicyUpdateMessage.serializer(),
                            com.yueguard.android.net.PolicyUpdateMessage(policyBundle = bundleV6),
                        )
                    )

                    assertTrue("Expected policy_ack(6)", v6AckedLatch.await(3, java.util.concurrent.TimeUnit.SECONDS))
                    // Wait past slow v5 delay to prove zero delayed rollback!
                    kotlinx.coroutines.delay(350L)

                    assertEquals(6L, coord.uiState.value.policyVersion)
                    assertEquals(6L, store.loadPolicyBundle().policyVersion)
                    assertEquals(Decision.HARD_BLOCK, coord.onForegroundAppChanged("com.target.blocked")?.decision)
                    assertEquals(listOf("com.group.fresh"), coord.uiState.value.appGroups["ag_1"])
                    val idxV6 = policyAcks.indexOf(6L)
                    assertTrue("policy_ack(6) must be recorded", idxV6 >= 0)
                    assertTrue(
                        "No stale policy_ack < 6 may be sent after v6 commits (acks=$policyAcks)",
                        policyAcks.drop(idxV6 + 1).none { it < 6L },
                    )

                    // --- Part B: Out-of-order stale WS policy_update(v5) arriving after v6 ---
                    val appsBeforeStaleWs = appsRequestCount.get()
                    val acksBeforeStaleWs = policyAcks.size
                    ws.send(
                        com.yueguard.android.net.YueGuardJson.encodeToString(
                            com.yueguard.android.net.PolicyUpdateMessage.serializer(),
                            com.yueguard.android.net.PolicyUpdateMessage(policyBundle = bundleV5),
                        )
                    )
                    kotlinx.coroutines.delay(200L)
                    assertEquals(6L, coord.uiState.value.policyVersion)
                    assertEquals(6L, store.loadPolicyBundle().policyVersion)
                    assertEquals(Decision.HARD_BLOCK, coord.onForegroundAppChanged("com.target.blocked")?.decision)
                    assertEquals("Stale WS v5 must not trigger wasted GET /apps", appsBeforeStaleWs, appsRequestCount.get())
                    assertEquals("Stale WS v5 must not send stale policy_ack", acksBeforeStaleWs, policyAcks.size)

                    // --- Part C1: Stale refreshPolicyConditional returning v5 must not roll back v6 ---
                    val appsBeforeStaleRefresh = appsRequestCount.get()
                    policyEndpointBundleRef.set(bundleV5)
                    coord.refreshPolicyConditional()
                    assertEquals(6L, coord.uiState.value.policyVersion)
                    assertEquals(6L, store.loadPolicyBundle().policyVersion)
                    assertEquals(Decision.HARD_BLOCK, coord.onForegroundAppChanged("com.target.blocked")?.decision)
                    assertEquals("Stale refresh v5 must not trigger wasted GET /apps", appsBeforeStaleRefresh, appsRequestCount.get())

                    // --- Part C2: In-flight refreshPolicyConditional(v7) raced by WS policy_update(v8) ---
                    policyEndpointBundleRef.set(bundleV7)
                    blockNextAppsForV7.set(true)
                    val refreshJob = launch(kotlinx.coroutines.Dispatchers.IO) {
                        coord.refreshPolicyConditional()
                    }
                    assertTrue("Expected v7 refresh GET /apps barrier", v7AppsEntered.await(2, java.util.concurrent.TimeUnit.SECONDS))
                    // While refreshPolicyConditional(v7) is suspended in GET /apps, WS commits v8!
                    ws.send(
                        com.yueguard.android.net.YueGuardJson.encodeToString(
                            com.yueguard.android.net.PolicyUpdateMessage.serializer(),
                            com.yueguard.android.net.PolicyUpdateMessage(policyBundle = bundleV8),
                        )
                    )
                    assertTrue("Expected policy_ack(8)", v8AckedLatch.await(3, java.util.concurrent.TimeUnit.SECONDS))
                    // Release stale v7 GET /apps -> MUST NOT overwrite v8 policyBundle or v8 appGroups!
                    releaseV7Apps.countDown()
                    refreshJob.join()
                    assertEquals(8L, coord.uiState.value.policyVersion)
                    assertEquals(8L, store.loadPolicyBundle().policyVersion)
                    assertEquals(listOf("com.group.fresh"), coord.uiState.value.appGroups["ag_1"])
                    assertEquals(Decision.HARD_BLOCK, coord.onForegroundAppChanged("com.target.v8")?.decision)

                    // --- Part D: Stale handleHelloAck returning policy_up_to_date=false with v5 ---
                    val acksBeforeReconnect = policyAcks.size
                    ws.close(1011, "transient_drop")
                    assertTrue(
                        "Expected automatic reconnect hello_ack",
                        reconnectedHelloAckLatch.await(3, java.util.concurrent.TimeUnit.SECONDS),
                    )
                    kotlinx.coroutines.delay(250L)
                    assertEquals(8L, coord.uiState.value.policyVersion)
                    assertEquals(8L, store.loadPolicyBundle().policyVersion)
                    assertEquals(Decision.HARD_BLOCK, coord.onForegroundAppChanged("com.target.blocked")?.decision)
                    assertEquals(Decision.HARD_BLOCK, coord.onForegroundAppChanged("com.target.v8")?.decision)
                    assertEquals(
                        "Stale hello_ack(v5) must not send stale policy_ack (acks=$policyAcks)",
                        acksBeforeReconnect,
                        policyAcks.size,
                    )

                    // --- Part E: Unpair cleanly resets policyVersion to 0 so re-pair accepts v1+ ---
                    coord.handlePermanentUnpair("test_unpair_reset")
                    assertEquals(0L, coord.uiState.value.policyVersion)
                    assertEquals(0L, store.loadPolicyBundle().policyVersion)
                } finally {
                    coord.shutdown()
                }
            } finally {
                workerScope.coroutineContext[kotlinx.coroutines.Job]?.cancel()
                trialGate.close()
                testServer.shutdown()
                trialDir.deleteRecursively()
            }
        }
    }

    @Test
    fun transientOutageReconnectDrainsPendingOutboxImmediatelyWithoutWaitingFor300sBatchInterval() {
        kotlinx.coroutines.runBlocking {
            val workerScope = kotlinx.coroutines.CoroutineScope(
                kotlinx.coroutines.SupervisorJob() + kotlinx.coroutines.Dispatchers.Default
            )
            val testServer = MockWebServer()
            val trialDir = Files.createTempDirectory("yg_c1_it3_d2").toFile()
            val trialGate = NetworkGate()

            val outageActive = java.util.concurrent.atomic.AtomicBoolean(false)
            val helloCount = java.util.concurrent.atomic.AtomicInteger(0)
            val firstServerWs = java.util.concurrent.atomic.AtomicReference<okhttp3.WebSocket?>(null)
            val offlineFlushFailedLatch = java.util.concurrent.CountDownLatch(1)
            val reconnectedLatch = java.util.concurrent.CountDownLatch(1)
            val hardBlockDeliveredLatch = java.util.concurrent.CountDownLatch(1)
            val deliveredEventTypes = java.util.concurrent.CopyOnWriteArrayList<String>()

            val wsListener = object : okhttp3.WebSocketListener() {
                override fun onOpen(webSocket: okhttp3.WebSocket, response: okhttp3.Response) {
                    firstServerWs.compareAndSet(null, webSocket)
                }

                override fun onMessage(webSocket: okhttp3.WebSocket, text: String) {
                    val obj = com.yueguard.android.net.YueGuardJson.parseToJsonElement(text)
                        as kotlinx.serialization.json.JsonObject
                    val type = (obj["type"] as? kotlinx.serialization.json.JsonPrimitive)?.content.orEmpty()
                    when (type) {
                        "hello" -> {
                            val n = helloCount.incrementAndGet()
                            val ackMsg = com.yueguard.android.net.HelloAckMessage(
                                serverTime = "2026-06-15T12:00:00Z",
                                enabledCapabilities = listOf("core.presence.v1", "app_usage.v1"),
                                config = com.yueguard.android.net.ProtocolConfig(
                                    graceWindowSec = 2,
                                    batchFlushIntervalSec = 300,
                                ),
                                policyUpToDate = true,
                                policyBundle = null,
                            )
                            webSocket.send(
                                com.yueguard.android.net.YueGuardJson.encodeToString(
                                    com.yueguard.android.net.HelloAckMessage.serializer(),
                                    ackMsg,
                                )
                            )
                            if (n >= 2) {
                                reconnectedLatch.countDown()
                            }
                        }
                        "telemetry_batch" -> {
                            val batch = com.yueguard.android.net.YueGuardJson.decodeFromString(
                                com.yueguard.android.net.TelemetryBatchWsMessage.serializer(),
                                text,
                            )
                            batch.events.forEach { ev ->
                                deliveredEventTypes.add(ev.eventType)
                                if (ev.eventType == "hard_block_triggered") {
                                    hardBlockDeliveredLatch.countDown()
                                }
                            }
                            webSocket.send(
                                com.yueguard.android.net.YueGuardJson.encodeToString(
                                    com.yueguard.android.net.TelemetryAckMessage.serializer(),
                                    com.yueguard.android.net.TelemetryAckMessage(
                                        batchId = batch.batchId,
                                        accepted = batch.events.size,
                                        deduplicated = 0,
                                    ),
                                )
                            )
                        }
                    }
                }

                override fun onClosing(webSocket: okhttp3.WebSocket, code: Int, reason: String) {
                    webSocket.close(code, reason)
                }
            }

            testServer.dispatcher = object : okhttp3.mockwebserver.Dispatcher() {
                override fun dispatch(request: okhttp3.mockwebserver.RecordedRequest): MockResponse {
                    val path = request.path.orEmpty()
                    if (outageActive.get()) {
                        if (path.endsWith("/telemetry")) {
                            offlineFlushFailedLatch.countDown()
                        }
                        return MockResponse()
                            .setResponseCode(503)
                            .setBody("""{"error":{"code":"UNAVAILABLE","message":"simulated transient outage"}}""")
                    }
                    return when {
                        path.startsWith("/api/v1/ws/device") ->
                            MockResponse().withWebSocketUpgrade(wsListener)
                        path.endsWith("/telemetry") -> {
                            val body = request.body.readUtf8()
                            val batch = com.yueguard.android.net.YueGuardJson.decodeFromString(
                                com.yueguard.android.net.TelemetryBatchRequest.serializer(),
                                body,
                            )
                            batch.events.forEach { ev ->
                                deliveredEventTypes.add(ev.eventType)
                                if (ev.eventType == "hard_block_triggered") {
                                    hardBlockDeliveredLatch.countDown()
                                }
                            }
                            MockResponse().setResponseCode(200).setBody(
                                """{"batch_id":"${batch.batchId}","accepted":${batch.events.size},"deduplicated":0}"""
                            )
                        }
                        else -> MockResponse().setResponseCode(200).setBody("{}")
                    }
                }
            }
            testServer.start()

            try {
                val bundle = PolicyBundle(
                    deviceId = "dev_d2",
                    policyVersion = 2,
                    policyHash = "sha256:d2",
                    rules = listOf(
                        PolicyRule(
                            id = "r_hard_d2",
                            ruleType = RuleTypes.BLOCKLIST,
                            moduleId = MODULE_ID_APP_USAGE,
                            payload = buildJsonObject {
                                put("package_id", "com.reconn.blocked")
                                put("action", "hard_block")
                            },
                        )
                    ),
                )
                val store = LocalStore(trialDir).apply {
                    saveCredentials(
                        CredentialsFile(
                            paired = true,
                            deviceId = "dev_d2",
                            groupId = "grp_1",
                            deviceName = "Pixel D2",
                            deviceToken = "ygd_tok_d2",
                            offlineUnlockSecret = testSecret,
                        )
                    )
                    savePolicyBundle(bundle)
                }
                val baseUrl = testServer.url("/").toString().trimEnd('/')
                val client = YueGuardClient({ baseUrl }, trialGate)
                val coord = GuardCoordinator(
                    localStore = store,
                    networkGate = trialGate,
                    client = client,
                    serverUrlProvider = { baseUrl },
                    scope = workerScope,
                    clock = object : GuardClock {
                        override fun nowUtcMs(): Long = System.currentTimeMillis()
                        override fun monotonicElapsedMs(): Long = System.nanoTime() / 1_000_000L
                        override fun timezoneOffsetMin(): Int = 0
                    },
                )

                try {
                    // 1. Connect WS with batch_flush_interval_sec = 300 while ACTIVE_ONLINE
                    assertTrue("Initial WS connect failed", coord.connectDeviceWs())
                    assertEquals(300, coord.protocolConfig.batchFlushIntervalSec)
                    assertTrue(coord.uiState.value.wsConnected)

                    // 2. Induce transient outage and drop WS connection
                    outageActive.set(true)
                    requireNotNull(firstServerWs.get()).close(1011, "transient_outage")
                    val disconnectDeadline = System.currentTimeMillis() + 2_000L
                    while (System.currentTimeMillis() < disconnectDeadline && coord.uiState.value.wsConnected) {
                        kotlinx.coroutines.delay(5L)
                    }
                    assertEquals("WS should be disconnected during outage", false, coord.uiState.value.wsConnected)

                    // 3. Trigger HARD_BLOCK while offline -> urgent flush fails (503), event stays durable in outbox
                    val decision = coord.onForegroundAppChanged("com.reconn.blocked", "Blocked App", "games")
                    assertEquals(Decision.HARD_BLOCK, decision?.decision)
                    assertTrue(
                        "Expected offline urgent flush attempt to fail against 503",
                        offlineFlushFailedLatch.await(2_000L, java.util.concurrent.TimeUnit.MILLISECONDS),
                    )
                    assertEquals("Offline hard_block_triggered must remain durable in outbox", 1, coord.outboxSize())
                    assertEquals(1L, hardBlockDeliveredLatch.count)

                    // 4. Restore network -> automatic WS reconnect (hello_ack) MUST drain outbox promptly (< 2000ms)!
                    val tRestore = System.nanoTime()
                    outageActive.set(false)
                    assertTrue(
                        "Expected automatic WS reconnect after outage cleared",
                        reconnectedLatch.await(2_000L, java.util.concurrent.TimeUnit.MILLISECONDS),
                    )
                    assertTrue(
                        "Outbox hard_block_triggered MUST flush promptly on hello_ack (NOT wait 300s)!",
                        hardBlockDeliveredLatch.await(2_000L, java.util.concurrent.TimeUnit.MILLISECONDS),
                    )
                    val drainElapsedMs = (System.nanoTime() - tRestore) / 1_000_000L
                    val outboxDeadline = System.currentTimeMillis() + 1_000L
                    while (System.currentTimeMillis() < outboxDeadline && coord.outboxSize() > 0) {
                        kotlinx.coroutines.delay(10L)
                    }

                    assertEquals(0, coord.outboxSize())
                    assertTrue(store.loadOutbox().events.isEmpty())
                    assertTrue("Expected hard_block_triggered on server", "hard_block_triggered" in deliveredEventTypes)
                    assertTrue("Reconnect + outbox drain took ${drainElapsedMs}ms (must be < 2000ms)", drainElapsedMs < 2_000L)
                } finally {
                    coord.shutdown()
                }
            } finally {
                workerScope.coroutineContext[kotlinx.coroutines.Job]?.cancel()
                trialGate.close()
                testServer.shutdown()
                trialDir.deleteRecursively()
            }
        }
    }

    @Test
    fun reconnectBackoffSurvivesMultipleFailedAttemptsDuringMultiSecondOutageAndDrainsOutboxOnRecovery() {
        kotlinx.coroutines.runBlocking {
            val workerScope = kotlinx.coroutines.CoroutineScope(
                kotlinx.coroutines.SupervisorJob() + kotlinx.coroutines.Dispatchers.Default
            )
            val testServer = MockWebServer()
            val trialDir = Files.createTempDirectory("yg_c1_it4_d2").toFile()
            val trialGate = NetworkGate()

            val outageActive = java.util.concurrent.atomic.AtomicBoolean(false)
            val helloCount = java.util.concurrent.atomic.AtomicInteger(0)
            val wsOutageFailureCount = java.util.concurrent.atomic.AtomicInteger(0)
            val firstServerWs = java.util.concurrent.atomic.AtomicReference<okhttp3.WebSocket?>(null)
            val offlineFlushFailedLatch = java.util.concurrent.CountDownLatch(1)
            val firstReconnectAttemptFailedLatch = java.util.concurrent.CountDownLatch(1)
            val reconnectedLatch = java.util.concurrent.CountDownLatch(1)
            val hardBlockDeliveredLatch = java.util.concurrent.CountDownLatch(1)
            val deliveredEventTypes = java.util.concurrent.CopyOnWriteArrayList<String>()

            val wsListener = object : okhttp3.WebSocketListener() {
                override fun onOpen(webSocket: okhttp3.WebSocket, response: okhttp3.Response) {
                    firstServerWs.compareAndSet(null, webSocket)
                }

                override fun onMessage(webSocket: okhttp3.WebSocket, text: String) {
                    val obj = com.yueguard.android.net.YueGuardJson.parseToJsonElement(text)
                        as kotlinx.serialization.json.JsonObject
                    val type = (obj["type"] as? kotlinx.serialization.json.JsonPrimitive)?.content.orEmpty()
                    when (type) {
                        "hello" -> {
                            val n = helloCount.incrementAndGet()
                            val ackMsg = com.yueguard.android.net.HelloAckMessage(
                                serverTime = "2026-06-15T12:00:00Z",
                                enabledCapabilities = listOf("core.presence.v1", "app_usage.v1"),
                                config = com.yueguard.android.net.ProtocolConfig(
                                    graceWindowSec = 1,
                                    batchFlushIntervalSec = 300,
                                ),
                                policyUpToDate = true,
                                policyBundle = null,
                            )
                            webSocket.send(
                                com.yueguard.android.net.YueGuardJson.encodeToString(
                                    com.yueguard.android.net.HelloAckMessage.serializer(),
                                    ackMsg,
                                )
                            )
                            if (n >= 2) {
                                reconnectedLatch.countDown()
                            }
                        }
                        "telemetry_batch" -> {
                            val batch = com.yueguard.android.net.YueGuardJson.decodeFromString(
                                com.yueguard.android.net.TelemetryBatchWsMessage.serializer(),
                                text,
                            )
                            batch.events.forEach { ev ->
                                deliveredEventTypes.add(ev.eventType)
                                if (ev.eventType == "hard_block_triggered") {
                                    hardBlockDeliveredLatch.countDown()
                                }
                            }
                            webSocket.send(
                                com.yueguard.android.net.YueGuardJson.encodeToString(
                                    com.yueguard.android.net.TelemetryAckMessage.serializer(),
                                    com.yueguard.android.net.TelemetryAckMessage(
                                        batchId = batch.batchId,
                                        accepted = batch.events.size,
                                        deduplicated = 0,
                                    ),
                                )
                            )
                        }
                    }
                }

                override fun onClosing(webSocket: okhttp3.WebSocket, code: Int, reason: String) {
                    webSocket.close(code, reason)
                }
            }

            testServer.dispatcher = object : okhttp3.mockwebserver.Dispatcher() {
                override fun dispatch(request: okhttp3.mockwebserver.RecordedRequest): MockResponse {
                    val path = request.path.orEmpty()
                    if (outageActive.get()) {
                        if (path.startsWith("/api/v1/ws/device")) {
                            wsOutageFailureCount.incrementAndGet()
                            firstReconnectAttemptFailedLatch.countDown()
                        } else if (path.endsWith("/telemetry")) {
                            offlineFlushFailedLatch.countDown()
                        }
                        return MockResponse()
                            .setResponseCode(503)
                            .setBody("""{"error":{"code":"UNAVAILABLE","message":"multi-second outage"}}""")
                    }
                    return when {
                        path.startsWith("/api/v1/ws/device") ->
                            MockResponse().withWebSocketUpgrade(wsListener)
                        path.endsWith("/telemetry") -> {
                            val body = request.body.readUtf8()
                            val batch = com.yueguard.android.net.YueGuardJson.decodeFromString(
                                com.yueguard.android.net.TelemetryBatchRequest.serializer(),
                                body,
                            )
                            batch.events.forEach { ev ->
                                deliveredEventTypes.add(ev.eventType)
                                if (ev.eventType == "hard_block_triggered") {
                                    hardBlockDeliveredLatch.countDown()
                                }
                            }
                            MockResponse().setResponseCode(200).setBody(
                                """{"batch_id":"${batch.batchId}","accepted":${batch.events.size},"deduplicated":0}"""
                            )
                        }
                        else -> MockResponse().setResponseCode(200).setBody("{}")
                    }
                }
            }
            testServer.start()

            try {
                val bundle = PolicyBundle(
                    deviceId = "dev_it4_d2",
                    policyVersion = 2,
                    policyHash = "sha256:it4_d2",
                    rules = listOf(
                        PolicyRule(
                            id = "r_hard_it4_d2",
                            ruleType = RuleTypes.BLOCKLIST,
                            moduleId = MODULE_ID_APP_USAGE,
                            payload = buildJsonObject {
                                put("package_id", "com.outage.blocked")
                                put("action", "hard_block")
                            },
                        )
                    ),
                )
                val store = LocalStore(trialDir).apply {
                    saveCredentials(
                        CredentialsFile(
                            paired = true,
                            deviceId = "dev_it4_d2",
                            groupId = "grp_1",
                            deviceName = "Pixel Backoff",
                            deviceToken = "ygd_tok_backoff",
                            offlineUnlockSecret = testSecret,
                        )
                    )
                    savePolicyBundle(bundle)
                }
                val baseUrl = testServer.url("/").toString().trimEnd('/')
                val client = YueGuardClient({ baseUrl }, trialGate)
                val coord = GuardCoordinator(
                    localStore = store,
                    networkGate = trialGate,
                    client = client,
                    serverUrlProvider = { baseUrl },
                    scope = workerScope,
                    clock = object : GuardClock {
                        override fun nowUtcMs(): Long = System.currentTimeMillis()
                        override fun monotonicElapsedMs(): Long = System.nanoTime() / 1_000_000L
                        override fun timezoneOffsetMin(): Int = 0
                    },
                )

                try {
                    // 1. Connect WS with graceWindowSec=1 (attempt=0 fires in 125-250ms) and batchFlushIntervalSec=300
                    assertTrue("Initial WS connect failed", coord.connectDeviceWs())
                    assertEquals(1, coord.protocolConfig.graceWindowSec)
                    assertEquals(300, coord.protocolConfig.batchFlushIntervalSec)
                    assertTrue(coord.uiState.value.wsConnected)

                    // 2. Drop connectivity and keep outage active long enough (>= 700ms) for attempt=0 to fire & fail!
                    val outageStartMs = System.currentTimeMillis()
                    outageActive.set(true)
                    requireNotNull(firstServerWs.get()).close(1011, "multi_second_outage")
                    val disconnectDeadline = System.currentTimeMillis() + 2_000L
                    while (System.currentTimeMillis() < disconnectDeadline && coord.uiState.value.wsConnected) {
                        kotlinx.coroutines.delay(5L)
                    }
                    assertEquals(false, coord.uiState.value.wsConnected)

                    // 3. Enqueue urgent HARD_BLOCK while offline -> outboxSize == 1
                    val decision = coord.onForegroundAppChanged("com.outage.blocked", "Outage App", "games")
                    assertEquals(Decision.HARD_BLOCK, decision?.decision)
                    assertTrue(
                        "Expected offline urgent HTTP flush attempt to fail against 503",
                        offlineFlushFailedLatch.await(2_000L, java.util.concurrent.TimeUnit.MILLISECONDS),
                    )
                    assertEquals(1, coord.outboxSize())

                    // 4. Deterministically confirm attempt=0 fired and FAILED while offline, holding outage >= 700ms!
                    assertTrue(
                        "Expected attempt=0 reconnect dial to hit server and fail (503) during outage",
                        firstReconnectAttemptFailedLatch.await(2_500L, java.util.concurrent.TimeUnit.MILLISECONDS),
                    )
                    val remainingOutageMs = 700L - (System.currentTimeMillis() - outageStartMs)
                    if (remainingOutageMs > 0L) {
                        kotlinx.coroutines.delay(remainingOutageMs)
                    }
                    assertTrue(
                        "At least 1 reconnect attempt must fail while offline",
                        wsOutageFailureCount.get() >= 1,
                    )
                    assertEquals("WS must still be offline before restoration", false, coord.uiState.value.wsConnected)
                    assertEquals("Outbox event must still be queued before restoration", 1, coord.outboxSize())

                    // 5. Restore connectivity -> exponential backoff (attempt >= 1) MUST auto-reconnect & drain outbox!
                    outageActive.set(false)
                    assertTrue(
                        "Subsequent exponential backoff (attempt >= 1) MUST automatically reconnect WS!",
                        reconnectedLatch.await(5_000L, java.util.concurrent.TimeUnit.MILLISECONDS),
                    )
                    assertTrue(
                        "Outbox hard_block_triggered MUST drain automatically upon backoff reconnect!",
                        hardBlockDeliveredLatch.await(3_000L, java.util.concurrent.TimeUnit.MILLISECONDS),
                    )
                    val outboxDeadline = System.currentTimeMillis() + 1_500L
                    while (System.currentTimeMillis() < outboxDeadline && coord.outboxSize() > 0) {
                        kotlinx.coroutines.delay(10L)
                    }
                    assertTrue(coord.uiState.value.wsConnected)
                    assertEquals(0, coord.outboxSize())
                    assertTrue(store.loadOutbox().events.isEmpty())
                    assertTrue("hard_block_triggered" in deliveredEventTypes)
                } finally {
                    coord.shutdown()
                }
            } finally {
                workerScope.coroutineContext[kotlinx.coroutines.Job]?.cancel()
                trialGate.close()
                testServer.shutdown()
                trialDir.deleteRecursively()
            }
        }
    }

    @Test
    fun rePairingToNewDeviceDetachesOldWsResetsPerDeviceStateAndBlocksOldDevicePolicyOverwrite() {
        kotlinx.coroutines.runBlocking {
            val workerScope = kotlinx.coroutines.CoroutineScope(
                kotlinx.coroutines.SupervisorJob() + kotlinx.coroutines.Dispatchers.Default
            )
            val testServer = MockWebServer()
            val trialDir = Files.createTempDirectory("yg_r2_it4_b1").toFile()
            val trialGate = NetworkGate()

            val bundleDevAV5 = PolicyBundle(
                deviceId = "dev_A",
                policyVersion = 5,
                policyHash = "sha256:devA_v5",
                rules = listOf(
                    PolicyRule(
                        id = "r_hard_devA_v5",
                        ruleType = RuleTypes.BLOCKLIST,
                        moduleId = MODULE_ID_APP_USAGE,
                        payload = buildJsonObject {
                            put("package_id", "com.deva.blocked")
                            put("action", "hard_block")
                        },
                    )
                ),
            )
            val bundleDevAV6 = PolicyBundle(
                deviceId = "dev_A",
                policyVersion = 6,
                policyHash = "sha256:devA_v6",
                rules = listOf(
                    PolicyRule(
                        id = "r_grp_devA_v6",
                        ruleType = RuleTypes.BLOCKLIST,
                        moduleId = MODULE_ID_APP_USAGE,
                        payload = buildJsonObject {
                            put("app_group_id", "ag_A")
                            put("action", "soft_block")
                        },
                    ),
                    PolicyRule(
                        id = "r_hard_devA_v6",
                        ruleType = RuleTypes.BLOCKLIST,
                        moduleId = MODULE_ID_APP_USAGE,
                        payload = buildJsonObject {
                            put("package_id", "com.deva.v6")
                            put("action", "hard_block")
                        },
                    ),
                ),
            )
            val bundleDevAV7 = PolicyBundle(
                deviceId = "dev_A",
                policyVersion = 7,
                policyHash = "sha256:devA_v7",
                rules = listOf(
                    PolicyRule(
                        id = "r_hard_devA_v7",
                        ruleType = RuleTypes.BLOCKLIST,
                        moduleId = MODULE_ID_APP_USAGE,
                        payload = buildJsonObject {
                            put("package_id", "com.deva.v7")
                            put("action", "hard_block")
                        },
                    )
                ),
            )
            val bundleDevBV1 = PolicyBundle(
                deviceId = "dev_B",
                policyVersion = 1,
                policyHash = "sha256:devB_v1",
                rules = listOf(
                    PolicyRule(
                        id = "r_hard_devB_v1",
                        ruleType = RuleTypes.BLOCKLIST,
                        moduleId = MODULE_ID_APP_USAGE,
                        payload = buildJsonObject {
                            put("package_id", "com.devb.blocked")
                            put("action", "hard_block")
                        },
                    )
                ),
            )

            val wsARef = java.util.concurrent.atomic.AtomicReference<okhttp3.WebSocket?>(null)
            val wsAClosedLatch = java.util.concurrent.CountDownLatch(1)
            val devAHelloLatch = java.util.concurrent.CountDownLatch(1)
            val devBHelloLatch = java.util.concurrent.CountDownLatch(1)
            val devBWsAuthHeader = java.util.concurrent.atomic.AtomicReference("")
            val devAAppsBarrierEntered = java.util.concurrent.CountDownLatch(1)
            val releaseDevAAppsBarrier = java.util.concurrent.CountDownLatch(1)
            val devAPolicyAcks = java.util.concurrent.CopyOnWriteArrayList<Long>()
            val deliveredDevAEventsOnB = java.util.concurrent.CopyOnWriteArrayList<String>()

            fun makeDeviceWsListener(authHeader: String): okhttp3.WebSocketListener = object : okhttp3.WebSocketListener() {
                private val isDevA = authHeader == "Bearer ygd_tok_devA"
                private val isDevB = authHeader == "Bearer ygd_tok_devB"

                override fun onOpen(webSocket: okhttp3.WebSocket, response: okhttp3.Response) {
                    if (isDevA) {
                        wsARef.compareAndSet(null, webSocket)
                    } else if (isDevB) {
                        devBWsAuthHeader.set(authHeader)
                    }
                }

                override fun onMessage(webSocket: okhttp3.WebSocket, text: String) {
                    val obj = com.yueguard.android.net.YueGuardJson.parseToJsonElement(text)
                        as kotlinx.serialization.json.JsonObject
                    val type = (obj["type"] as? kotlinx.serialization.json.JsonPrimitive)?.content.orEmpty()
                    when (type) {
                        "hello" -> {
                            val ackMsg = com.yueguard.android.net.HelloAckMessage(
                                serverTime = "2026-06-15T12:00:00Z",
                                enabledCapabilities = listOf("core.presence.v1", "app_usage.v1"),
                                config = com.yueguard.android.net.ProtocolConfig(batchFlushIntervalSec = 300),
                                policyUpToDate = true,
                                policyBundle = null,
                            )
                            webSocket.send(
                                com.yueguard.android.net.YueGuardJson.encodeToString(
                                    com.yueguard.android.net.HelloAckMessage.serializer(),
                                    ackMsg,
                                )
                            )
                            if (isDevA) devAHelloLatch.countDown()
                            if (isDevB) devBHelloLatch.countDown()
                        }
                        "policy_ack" -> {
                            val ver = (obj["policy_version"] as kotlinx.serialization.json.JsonPrimitive).content.toLong()
                            if (isDevA) devAPolicyAcks.add(ver)
                        }
                        "telemetry_batch" -> {
                            val batch = com.yueguard.android.net.YueGuardJson.decodeFromString(
                                com.yueguard.android.net.TelemetryBatchWsMessage.serializer(),
                                text,
                            )
                            if (isDevB) {
                                batch.events.filter { it.deviceId == "dev_A" }.forEach {
                                    deliveredDevAEventsOnB.add(it.eventId)
                                }
                            }
                            webSocket.send(
                                com.yueguard.android.net.YueGuardJson.encodeToString(
                                    com.yueguard.android.net.TelemetryAckMessage.serializer(),
                                    com.yueguard.android.net.TelemetryAckMessage(
                                        batchId = batch.batchId,
                                        accepted = batch.events.size,
                                        deduplicated = 0,
                                    ),
                                )
                            )
                        }
                    }
                }

                override fun onClosing(webSocket: okhttp3.WebSocket, code: Int, reason: String) {
                    webSocket.close(code, reason)
                }

                override fun onClosed(webSocket: okhttp3.WebSocket, code: Int, reason: String) {
                    if (isDevA) wsAClosedLatch.countDown()
                }

                override fun onFailure(webSocket: okhttp3.WebSocket, t: Throwable, response: okhttp3.Response?) {
                    if (isDevA) wsAClosedLatch.countDown()
                }
            }

            testServer.dispatcher = object : okhttp3.mockwebserver.Dispatcher() {
                override fun dispatch(request: okhttp3.mockwebserver.RecordedRequest): MockResponse {
                    val path = request.path.orEmpty()
                    val auth = request.getHeader("Authorization").orEmpty()
                    return when {
                        path.startsWith("/api/v1/ws/device") ->
                            MockResponse().withWebSocketUpgrade(makeDeviceWsListener(auth))
                        path == "/api/v1/devices/pair" -> {
                            val pairResp = com.yueguard.android.net.PairDeviceResponse(
                                device = com.yueguard.android.net.DeviceSummary(
                                    id = "dev_B",
                                    groupId = "grp_2",
                                    name = "Pixel Dev B",
                                    deviceName = "Pixel Dev B",
                                    platform = "android",
                                    presenceState = PresenceStates.ACTIVE,
                                    policyVersion = 1,
                                ),
                                deviceToken = "ygd_tok_devB",
                                offlineUnlockSecret = testSecret,
                                policyBundle = bundleDevBV1,
                            )
                            MockResponse().setResponseCode(201).setBody(
                                com.yueguard.android.net.YueGuardJson.encodeToString(
                                    com.yueguard.android.net.PairDeviceResponse.serializer(),
                                    pairResp,
                                )
                            )
                        }
                        path == "/api/v1/modules/app_usage/devices/dev_A/apps" -> {
                            devAAppsBarrierEntered.countDown()
                            releaseDevAAppsBarrier.await(3, java.util.concurrent.TimeUnit.SECONDS)
                            MockResponse().setResponseCode(200).setBody(
                                """{"apps":[],"app_groups":[{"id":"ag_A","name":"DevA Group","packages":["com.deva.group"]}]}"""
                            )
                        }
                        path.endsWith("/telemetry") ->
                            MockResponse().setResponseCode(200).setBody("""{"batch_id":"b_http","accepted":1,"deduplicated":0}""")
                        else ->
                            MockResponse().setResponseCode(200).setBody("{}")
                    }
                }
            }
            testServer.start()

            try {
                val store = LocalStore(trialDir).apply {
                    saveCredentials(
                        CredentialsFile(
                            paired = true,
                            deviceId = "dev_A",
                            groupId = "grp_1",
                            deviceName = "Pixel Dev A",
                            deviceToken = "ygd_tok_devA",
                            offlineUnlockSecret = testSecret,
                        )
                    )
                    savePolicyBundle(bundleDevAV5)
                    saveUsageState(UsageStateFile(appGroups = mapOf("ag_A" to listOf("com.deva.init"))))
                }
                val baseUrl = testServer.url("/").toString().trimEnd('/')
                val client = YueGuardClient({ baseUrl }, trialGate)
                val coord = GuardCoordinator(
                    localStore = store,
                    networkGate = trialGate,
                    client = client,
                    serverUrlProvider = { baseUrl },
                    scope = workerScope,
                    clock = object : GuardClock {
                        override fun nowUtcMs(): Long = Instant.parse("2026-06-15T12:00:00Z").toEpochMilli()
                        override fun monotonicElapsedMs(): Long = 10_000L
                        override fun timezoneOffsetMin(): Int = 0
                    },
                )

                try {
                    // 1. Connect dev_A WS (s_A) with policy v5 and queue a non-empty outbox event belonging to dev_A
                    assertTrue("dev_A WS connect failed", coord.connectDeviceWs())
                    assertTrue(devAHelloLatch.await(2, java.util.concurrent.TimeUnit.SECONDS))
                    val wsA = requireNotNull(wsARef.get())

                    // Queue an offline unlock event for dev_A (stays in outbox since batchFlushIntervalSec=300)
                    val offCode = OfflineUnlockVerifier.generateCode(
                        testSecret,
                        "dev_A",
                        15,
                        Instant.parse("2026-06-15T12:00:00Z").toEpochMilli(),
                    )
                    assertTrue(coord.redeemOfflineUnlockCode(offCode.code, "*") is OfflineUnlockResult.Success)
                    assertEquals("Expected non-empty dev_A outbox before re-pair", 1, coord.outboxSize())

                    // 2. Push policy_update(v6) on s_A -> suspends drainPendingPolicyUpdates(v6) on GET dev_A/apps barrier!
                    wsA.send(
                        com.yueguard.android.net.YueGuardJson.encodeToString(
                            com.yueguard.android.net.PolicyUpdateMessage.serializer(),
                            com.yueguard.android.net.PolicyUpdateMessage(policyBundle = bundleDevAV6),
                        )
                    )
                    assertTrue(
                        "Expected dev_A drainPendingPolicyUpdates(v6) to enter GET /apps barrier",
                        devAAppsBarrierEntered.await(2, java.util.concurrent.TimeUnit.SECONDS),
                    )

                    // 3. Re-pair directly to dev_B (policy v1) while s_A is open and v6 is in-flight!
                    val newCreds = coord.pairWithCode("YUE-DEVB-01", "Pixel Dev B")
                    assertEquals("dev_B", newCreds.deviceId)
                    assertEquals("dev_A stale outbox MUST be cleared immediately on re-pair!", 0, coord.outboxSize())
                    assertTrue(store.loadOutbox().events.isEmpty())

                    // 4. Release s_A's in-flight v6 barrier AND attempt to push v7 on s_A!
                    releaseDevAAppsBarrier.countDown()
                    runCatching {
                        wsA.send(
                            com.yueguard.android.net.YueGuardJson.encodeToString(
                                com.yueguard.android.net.PolicyUpdateMessage.serializer(),
                                com.yueguard.android.net.PolicyUpdateMessage(policyBundle = bundleDevAV7),
                            )
                        )
                    }

                    // 5. Assert s_A is closed/cancelled AND dev_B's new WS connects authenticated as dev_B!
                    assertTrue(
                        "Old dev_A WS session s_A MUST be closed/cancelled upon re-pair!",
                        wsAClosedLatch.await(3, java.util.concurrent.TimeUnit.SECONDS),
                    )
                    assertTrue(
                        "New dev_B WS session MUST connect and complete hello_ack!",
                        devBHelloLatch.await(3, java.util.concurrent.TimeUnit.SECONDS),
                    )
                    assertEquals("Bearer ygd_tok_devB", devBWsAuthHeader.get())

                    // Wait past barrier release so any un-fenced dev_A v6/v7 overwrite would have landed
                    kotlinx.coroutines.delay(250L)

                    assertEquals("dev_B", coord.uiState.value.deviceId)
                    assertTrue("dev_B WS must be connected", coord.uiState.value.wsConnected)
                    assertEquals("dev_A v6/v7 MUST NOT overwrite dev_B v1 in memory!", 1L, coord.uiState.value.policyVersion)
                    val diskBundle = store.loadPolicyBundle()
                    assertEquals("dev_B", diskBundle.deviceId)
                    assertEquals("dev_A v6/v7 MUST NOT overwrite dev_B v1 on disk!", 1L, diskBundle.policyVersion)
                    assertTrue("dev_A v6/v7 must never emit policy_ack", devAPolicyAcks.none { it >= 6L })
                    assertTrue("dev_A appGroups must be cleared on re-pair", coord.uiState.value.appGroups.isEmpty())
                    assertTrue("dev_A outbox events must never be delivered to dev_B", deliveredDevAEventsOnB.isEmpty())

                    // Enforce dev_B's v1 policy (and confirm dev_A's v6/v7 rules are NOT active)
                    assertEquals(Decision.ALLOW, coord.onForegroundAppChanged("com.deva.v6")?.decision)
                    assertEquals(Decision.ALLOW, coord.onForegroundAppChanged("com.deva.v7")?.decision)
                    assertEquals(Decision.HARD_BLOCK, coord.onForegroundAppChanged("com.devb.blocked")?.decision)
                    assertTrue(store.loadOutbox().events.none { it.deviceId == "dev_A" })
                } finally {
                    releaseDevAAppsBarrier.countDown()
                    coord.shutdown()
                }
            } finally {
                workerScope.coroutineContext[kotlinx.coroutines.Job]?.cancel()
                trialGate.close()
                testServer.shutdown()
                trialDir.deleteRecursively()
            }
        }
    }

    @Test
    fun enterStandbyDuringHelloAckAppGroupsFetchStillSendsStandbyTransitionAndCloses4001WithoutLeakingWs() {
        kotlinx.coroutines.runBlocking {
            val workerScope = kotlinx.coroutines.CoroutineScope(
                kotlinx.coroutines.SupervisorJob() + kotlinx.coroutines.Dispatchers.Default
            )
            val testServer = MockWebServer()
            val trialDir = Files.createTempDirectory("yg_r2_it5_b1").toFile()
            val trialGate = NetworkGate()

            val bundleV1 = PolicyBundle(
                deviceId = "dev_r2_it5_b1",
                policyVersion = 1,
                policyHash = "sha256:r2_it5_b1_v1",
                rules = emptyList(),
            )
            val bundleV2 = PolicyBundle(
                deviceId = "dev_r2_it5_b1",
                policyVersion = 2,
                policyHash = "sha256:r2_it5_b1_v2",
                rules = listOf(
                    PolicyRule(
                        id = "r_grp_r2_it5_b1",
                        ruleType = RuleTypes.BLOCKLIST,
                        moduleId = MODULE_ID_APP_USAGE,
                        payload = buildJsonObject {
                            put("app_group_id", "ag_games")
                            put("action", "hard_block")
                        },
                    )
                ),
            )

            val wsConnectCount = java.util.concurrent.atomic.AtomicInteger(0)
            val appsFetchCount = java.util.concurrent.atomic.AtomicInteger(0)
            val appsBarrierEntered = java.util.concurrent.CountDownLatch(1)
            val releaseFirstAppsBarrier = java.util.concurrent.CountDownLatch(1)
            val standbyTransitionReceived = java.util.concurrent.atomic.AtomicBoolean(false)
            val ws1Closing4001Latch = java.util.concurrent.CountDownLatch(1)
            val ws1Closed4001Latch = java.util.concurrent.CountDownLatch(1)
            val policyAckV2Latch = java.util.concurrent.CountDownLatch(1)

            fun makeWsListener(wsIndex: Int): okhttp3.WebSocketListener = object : okhttp3.WebSocketListener() {
                override fun onMessage(webSocket: okhttp3.WebSocket, text: String) {
                    val obj = com.yueguard.android.net.YueGuardJson.parseToJsonElement(text)
                        as kotlinx.serialization.json.JsonObject
                    val type = (obj["type"] as? kotlinx.serialization.json.JsonPrimitive)?.content.orEmpty()
                    when (type) {
                        "hello" -> {
                            val ackMsg = com.yueguard.android.net.HelloAckMessage(
                                serverTime = Instant.ofEpochMilli(System.currentTimeMillis()).toString(),
                                enabledCapabilities = listOf("core.presence.v1", "app_usage.v1"),
                                config = com.yueguard.android.net.ProtocolConfig(
                                    standbyFlushTimeoutMs = 2_000,
                                    batchFlushIntervalSec = 300,
                                ),
                                policyUpToDate = false,
                                policyBundle = bundleV2,
                            )
                            webSocket.send(
                                com.yueguard.android.net.YueGuardJson.encodeToString(
                                    com.yueguard.android.net.HelloAckMessage.serializer(),
                                    ackMsg,
                                )
                            )
                        }
                        "state_transition" -> {
                            val toState = (obj["to_state"] as? kotlinx.serialization.json.JsonPrimitive)?.content.orEmpty()
                            val stateSeq = (obj["state_seq"] as? kotlinx.serialization.json.JsonPrimitive)?.content?.toLongOrNull() ?: 1L
                            if (toState == PresenceStates.STANDBY) {
                                standbyTransitionReceived.set(true)
                                webSocket.send(
                                    com.yueguard.android.net.YueGuardJson.encodeToString(
                                        com.yueguard.android.net.StandbyAckMessage.serializer(),
                                        com.yueguard.android.net.StandbyAckMessage(
                                            stateSeq = stateSeq,
                                            standbySince = Instant.ofEpochMilli(System.currentTimeMillis()).toString(),
                                        ),
                                    )
                                )
                            }
                        }
                        "policy_ack" -> {
                            val ver = (obj["policy_version"] as? kotlinx.serialization.json.JsonPrimitive)?.content?.toLongOrNull()
                            if (ver == 2L) {
                                policyAckV2Latch.countDown()
                            }
                        }
                    }
                }

                override fun onClosing(webSocket: okhttp3.WebSocket, code: Int, reason: String) {
                    if (wsIndex == 1 && code == com.yueguard.android.net.WsCloseCodes.STANDBY_QUIESCE) {
                        ws1Closing4001Latch.countDown()
                    }
                    webSocket.close(code, reason)
                }

                override fun onClosed(webSocket: okhttp3.WebSocket, code: Int, reason: String) {
                    if (wsIndex == 1 && code == com.yueguard.android.net.WsCloseCodes.STANDBY_QUIESCE) {
                        ws1Closed4001Latch.countDown()
                    }
                }
            }

            testServer.dispatcher = object : okhttp3.mockwebserver.Dispatcher() {
                override fun dispatch(request: okhttp3.mockwebserver.RecordedRequest): MockResponse {
                    val path = request.path.orEmpty()
                    return when {
                        path.startsWith("/api/v1/ws/device") -> {
                            val idx = wsConnectCount.incrementAndGet()
                            MockResponse().withWebSocketUpgrade(makeWsListener(idx))
                        }
                        path == "/api/v1/modules/app_usage/devices/dev_r2_it5_b1/apps" -> {
                            val n = appsFetchCount.incrementAndGet()
                            if (n == 1) {
                                appsBarrierEntered.countDown()
                                releaseFirstAppsBarrier.await(5, java.util.concurrent.TimeUnit.SECONDS)
                            }
                            MockResponse().setResponseCode(200).setBody(
                                """{"apps":[],"app_groups":[{"id":"ag_games","name":"Games","packages":["com.group.game"]}]}"""
                            )
                        }
                        else -> MockResponse().setResponseCode(200).setBody("{}")
                    }
                }
            }
            testServer.start(java.net.InetAddress.getByName("127.0.0.1"), 0)

            try {
                val store = LocalStore(trialDir).apply {
                    saveCredentials(
                        CredentialsFile(
                            paired = true,
                            deviceId = "dev_r2_it5_b1",
                            groupId = "grp_1",
                            deviceName = "Pixel Standby Race",
                            deviceToken = "ygd_tok_r2_it5_b1",
                            offlineUnlockSecret = testSecret,
                        )
                    )
                    savePolicyBundle(bundleV1)
                }
                val baseUrl = "http://127.0.0.1:${testServer.port}"
                val client = YueGuardClient({ baseUrl }, trialGate)
                val coord = GuardCoordinator(
                    localStore = store,
                    networkGate = trialGate,
                    client = client,
                    serverUrlProvider = { baseUrl },
                    scope = workerScope,
                    clock = MutableGuardClock(wallOffsetMs = 0L),
                )

                try {
                    // Start from STANDBY_SILENT and drive the real wakeFromStandby() -> launchWakeSync() path
                    coord.forceSilentStandbyWithoutNetwork()
                    assertEquals(GateState.STANDBY_SILENT, trialGate.state)

                    coord.wakeFromStandby()
                    assertTrue(
                        "Expected wakeSyncJob/handleHelloAck to enter GET /apps barrier",
                        appsBarrierEntered.await(3, java.util.concurrent.TimeUnit.SECONDS),
                    )

                    // Preempt wakeSyncJob mid-handleHelloAck(GET /apps) with enterStandby("device_idle")!
                    val res = coord.enterStandby("device_idle")

                    // Zero leaked open WS: server MUST have received BOTH state_transition(STANDBY)
                    // AND WS Close 4001 BEFORE enterStandby() returned!
                    assertEquals(GateState.STANDBY_SILENT, res.gateState)
                    assertTrue("Expected standby_ack received despite cancelled GET /apps", res.standbyAckReceived)
                    assertTrue("Expected server to receive state_transition(STANDBY)", standbyTransitionReceived.get())
                    assertEquals(
                        "WS Close 4001 MUST fire BEFORE enterStandby() returns (zero leaked open WS)!",
                        0L,
                        ws1Closing4001Latch.count,
                    )
                    assertTrue(
                        "WS1 Close 4001 handshake must complete cleanly",
                        ws1Closed4001Latch.await(1, java.util.concurrent.TimeUnit.SECONDS),
                    )
                    assertEquals(false, coord.uiState.value.wsConnected)
                    assertEquals(PresenceStates.STANDBY, coord.uiState.value.presenceState)

                    // Release first blocked server handler, wake again, and verify clean reconnect + AppGroup policy sync
                    releaseFirstAppsBarrier.countDown()
                    coord.wakeFromStandby()

                    assertTrue(
                        "Expected subsequent wakeFromStandby() to reconnect and send policy_ack(v2)",
                        policyAckV2Latch.await(3, java.util.concurrent.TimeUnit.SECONDS),
                    )
                    val syncDeadline = System.currentTimeMillis() + 2_000L
                    while (System.currentTimeMillis() < syncDeadline &&
                        (coord.uiState.value.policyVersion != 2L || !coord.uiState.value.wsConnected)
                    ) {
                        kotlinx.coroutines.delay(10L)
                    }
                    assertEquals(GateState.ACTIVE_ONLINE, coord.uiState.value.gateState)
                    assertTrue(coord.uiState.value.wsConnected)
                    assertEquals(2L, coord.uiState.value.policyVersion)
                    assertEquals(listOf("com.group.game"), coord.uiState.value.appGroups["ag_games"])
                    assertEquals(
                        Decision.HARD_BLOCK,
                        coord.onForegroundAppChanged("com.group.game", "Blocked Group Game", "games")?.decision,
                    )
                } finally {
                    releaseFirstAppsBarrier.countDown()
                    coord.shutdown()
                }
            } finally {
                workerScope.coroutineContext[kotlinx.coroutines.Job]?.cancel()
                trialGate.close()
                testServer.shutdown()
                trialDir.deleteRecursively()
            }
        }
    }

    @Test
    fun pauseAutoResumeHonorsServerTimeOffsetWithoutEarly4005OrPermanentPauseWedge() {
        kotlinx.coroutines.runBlocking {
            val workerScope = kotlinx.coroutines.CoroutineScope(
                kotlinx.coroutines.SupervisorJob() + kotlinx.coroutines.Dispatchers.Default
            )
            val testServer = MockWebServer()
            val trialDir = Files.createTempDirectory("yg_c1_it5_d1_skew").toFile()
            val trialGate = NetworkGate()

            val firstServerWs = java.util.concurrent.atomic.AtomicReference<okhttp3.WebSocket?>(null)
            val pauseUntilServerMs = java.util.concurrent.atomic.AtomicLong(0L)
            val earlyDialCount = java.util.concurrent.atomic.AtomicInteger(0)
            val acceptedHelloCount = java.util.concurrent.atomic.AtomicInteger(0)
            val reconnectedLatch = java.util.concurrent.CountDownLatch(1)

            val wsListener = object : okhttp3.WebSocketListener() {
                override fun onOpen(webSocket: okhttp3.WebSocket, response: okhttp3.Response) {
                    firstServerWs.compareAndSet(null, webSocket)
                }

                override fun onMessage(webSocket: okhttp3.WebSocket, text: String) {
                    val obj = com.yueguard.android.net.YueGuardJson.parseToJsonElement(text)
                        as kotlinx.serialization.json.JsonObject
                    val type = (obj["type"] as? kotlinx.serialization.json.JsonPrimitive)?.content.orEmpty()
                    if (type == "hello") {
                        val serverNowMs = System.currentTimeMillis()
                        val pausedUntil = pauseUntilServerMs.get()
                        if (pausedUntil > 0L && serverNowMs < pausedUntil) {
                            earlyDialCount.incrementAndGet()
                            webSocket.close(com.yueguard.android.net.WsCloseCodes.MONITORING_PAUSED, "monitoring_paused")
                            return
                        }
                        val n = acceptedHelloCount.incrementAndGet()
                        val ackMsg = com.yueguard.android.net.HelloAckMessage(
                            serverTime = Instant.ofEpochMilli(serverNowMs).toString(),
                            enabledCapabilities = listOf("core.presence.v1", "app_usage.v1"),
                            config = com.yueguard.android.net.ProtocolConfig(batchFlushIntervalSec = 300),
                            policyUpToDate = true,
                            policyBundle = null,
                        )
                        webSocket.send(
                            com.yueguard.android.net.YueGuardJson.encodeToString(
                                com.yueguard.android.net.HelloAckMessage.serializer(),
                                ackMsg,
                            )
                        )
                        if (n >= 2) {
                            reconnectedLatch.countDown()
                        }
                    }
                }

                override fun onClosing(webSocket: okhttp3.WebSocket, code: Int, reason: String) {
                    webSocket.close(code, reason)
                }
            }

            testServer.dispatcher = object : okhttp3.mockwebserver.Dispatcher() {
                override fun dispatch(request: okhttp3.mockwebserver.RecordedRequest): MockResponse {
                    val path = request.path.orEmpty()
                    return when {
                        path.startsWith("/api/v1/ws/device") ->
                            MockResponse().withWebSocketUpgrade(wsListener)
                        path.endsWith("/telemetry") ->
                            MockResponse().setResponseCode(200).setBody("""{"batch_id":"b_ok","accepted":1,"deduplicated":0}""")
                        else -> MockResponse().setResponseCode(200).setBody("{}")
                    }
                }
            }
            testServer.start(java.net.InetAddress.getByName("127.0.0.1"), 0)

            try {
                val bundle = PolicyBundle(
                    deviceId = "dev_c1_it5_skew",
                    policyVersion = 2,
                    policyHash = "sha256:c1_it5_skew",
                    rules = listOf(
                        PolicyRule(
                            id = "r_hard_skew",
                            ruleType = RuleTypes.BLOCKLIST,
                            moduleId = MODULE_ID_APP_USAGE,
                            payload = buildJsonObject {
                                put("package_id", "com.skew.blocked")
                                put("action", "hard_block")
                            },
                        )
                    ),
                )
                val store = LocalStore(trialDir).apply {
                    saveCredentials(
                        CredentialsFile(
                            paired = true,
                            deviceId = "dev_c1_it5_skew",
                            groupId = "grp_1",
                            deviceName = "Pixel Skew",
                            deviceToken = "ygd_tok_skew",
                            offlineUnlockSecret = testSecret,
                        )
                    )
                    savePolicyBundle(bundle)
                }
                val baseUrl = "http://127.0.0.1:${testServer.port}"
                val client = YueGuardClient({ baseUrl }, trialGate)
                // Phone wall clock is +500ms ahead of server UTC -> hello_ack records serverTimeOffsetMs ≈ -500ms
                val clock = MutableGuardClock(wallOffsetMs = +500L)
                val coord = GuardCoordinator(
                    localStore = store,
                    networkGate = trialGate,
                    client = client,
                    serverUrlProvider = { baseUrl },
                    scope = workerScope,
                    clock = clock,
                )

                try {
                    assertTrue("Initial WS connect failed", coord.connectDeviceWs())
                    assertEquals(PresenceStates.ACTIVE, coord.uiState.value.presenceState)
                    assertEquals(Decision.HARD_BLOCK, coord.onForegroundAppChanged("com.skew.blocked")?.decision)

                    // Issue control_command("pause") with resume_at = serverNow + 800ms followed by Close 4005
                    val serverNow = System.currentTimeMillis()
                    val resumeAtMs = serverNow + 800L
                    pauseUntilServerMs.set(resumeAtMs)
                    val ws1 = requireNotNull(firstServerWs.get())
                    ws1.send(
                        com.yueguard.android.net.YueGuardJson.encodeToString(
                            com.yueguard.android.net.ControlCommandMessage.serializer(),
                            com.yueguard.android.net.ControlCommandMessage(
                                commandId = "cmd_pause_skew",
                                moduleId = "core",
                                commandType = "pause",
                                payload = buildJsonObject {
                                    put("duration_sec", 1)
                                    put("reason", "clock_offset_test")
                                    put("resume_at", Instant.ofEpochMilli(resumeAtMs).toString())
                                },
                            ),
                        )
                    )
                    ws1.close(com.yueguard.android.net.WsCloseCodes.MONITORING_PAUSED, "monitoring_paused")

                    val pausedDeadline = System.currentTimeMillis() + 1_500L
                    while (System.currentTimeMillis() < pausedDeadline &&
                        (coord.uiState.value.presenceState != PresenceStates.PAUSED || coord.uiState.value.wsConnected)
                    ) {
                        kotlinx.coroutines.delay(5L)
                    }
                    assertEquals(PresenceStates.PAUSED, coord.uiState.value.presenceState)
                    assertEquals(false, coord.uiState.value.wsConnected)

                    // Automatic reconnect MUST wait until >= serverNow + 800ms (0 early dials!) and restore ACTIVE
                    assertTrue(
                        "Expected automatic reconnect after server-adjusted pause deadline",
                        reconnectedLatch.await(4_000L, java.util.concurrent.TimeUnit.MILLISECONDS),
                    )
                    val activeDeadline = System.currentTimeMillis() + 2_000L
                    while (System.currentTimeMillis() < activeDeadline &&
                        (coord.uiState.value.presenceState != PresenceStates.ACTIVE || !coord.uiState.value.wsConnected)
                    ) {
                        kotlinx.coroutines.delay(10L)
                    }
                    assertEquals(
                        "Coordinator MUST honor serverTimeOffsetMs and NEVER dial before server pause expires!",
                        0,
                        earlyDialCount.get(),
                    )
                    assertEquals(PresenceStates.ACTIVE, coord.uiState.value.presenceState)
                    assertTrue(coord.uiState.value.wsConnected)
                    val postResumeDecision = coord.onForegroundAppChanged("com.skew.blocked")
                    assertEquals(
                        "HARD_BLOCK MUST be enforced after pause auto-resume (NOT ALLOW monitoring_paused)!",
                        Decision.HARD_BLOCK,
                        postResumeDecision?.decision,
                    )
                } finally {
                    coord.shutdown()
                }
            } finally {
                workerScope.coroutineContext[kotlinx.coroutines.Job]?.cancel()
                trialGate.close()
                testServer.shutdown()
                trialDir.deleteRecursively()
            }
        }
    }

    @Test
    fun pauseExtension4005RejectionRecoversViaBoundedBackoffAndRestoresHardBlockEnforcement() {
        kotlinx.coroutines.runBlocking {
            val workerScope = kotlinx.coroutines.CoroutineScope(
                kotlinx.coroutines.SupervisorJob() + kotlinx.coroutines.Dispatchers.Default
            )
            val testServer = MockWebServer()
            val trialDir = Files.createTempDirectory("yg_c1_it5_d1_ext").toFile()
            val trialGate = NetworkGate()

            val firstServerWs = java.util.concurrent.atomic.AtomicReference<okhttp3.WebSocket?>(null)
            val pauseUntilServerMs = java.util.concurrent.atomic.AtomicLong(0L)
            val extended4005Count = java.util.concurrent.atomic.AtomicInteger(0)
            val extended4005Latch = java.util.concurrent.CountDownLatch(1)
            val acceptedHelloCount = java.util.concurrent.atomic.AtomicInteger(0)
            val reconnectedLatch = java.util.concurrent.CountDownLatch(1)

            val wsListener = object : okhttp3.WebSocketListener() {
                override fun onOpen(webSocket: okhttp3.WebSocket, response: okhttp3.Response) {
                    firstServerWs.compareAndSet(null, webSocket)
                }

                override fun onMessage(webSocket: okhttp3.WebSocket, text: String) {
                    val obj = com.yueguard.android.net.YueGuardJson.parseToJsonElement(text)
                        as kotlinx.serialization.json.JsonObject
                    val type = (obj["type"] as? kotlinx.serialization.json.JsonPrimitive)?.content.orEmpty()
                    if (type == "hello") {
                        val serverNowMs = System.currentTimeMillis()
                        val pausedUntil = pauseUntilServerMs.get()
                        if (pausedUntil > 0L && serverNowMs < pausedUntil) {
                            extended4005Count.incrementAndGet()
                            extended4005Latch.countDown()
                            webSocket.close(com.yueguard.android.net.WsCloseCodes.MONITORING_PAUSED, "monitoring_paused")
                            return
                        }
                        val n = acceptedHelloCount.incrementAndGet()
                        val ackMsg = com.yueguard.android.net.HelloAckMessage(
                            serverTime = Instant.ofEpochMilli(serverNowMs).toString(),
                            enabledCapabilities = listOf("core.presence.v1", "app_usage.v1"),
                            config = com.yueguard.android.net.ProtocolConfig(batchFlushIntervalSec = 300),
                            policyUpToDate = true,
                            policyBundle = null,
                        )
                        webSocket.send(
                            com.yueguard.android.net.YueGuardJson.encodeToString(
                                com.yueguard.android.net.HelloAckMessage.serializer(),
                                ackMsg,
                            )
                        )
                        if (n >= 2) {
                            reconnectedLatch.countDown()
                        }
                    }
                }

                override fun onClosing(webSocket: okhttp3.WebSocket, code: Int, reason: String) {
                    webSocket.close(code, reason)
                }
            }

            testServer.dispatcher = object : okhttp3.mockwebserver.Dispatcher() {
                override fun dispatch(request: okhttp3.mockwebserver.RecordedRequest): MockResponse {
                    val path = request.path.orEmpty()
                    return when {
                        path.startsWith("/api/v1/ws/device") ->
                            MockResponse().withWebSocketUpgrade(wsListener)
                        path.endsWith("/telemetry") ->
                            MockResponse().setResponseCode(200).setBody("""{"batch_id":"b_ok","accepted":1,"deduplicated":0}""")
                        else -> MockResponse().setResponseCode(200).setBody("{}")
                    }
                }
            }
            testServer.start(java.net.InetAddress.getByName("127.0.0.1"), 0)

            try {
                val bundle = PolicyBundle(
                    deviceId = "dev_c1_it5_ext",
                    policyVersion = 2,
                    policyHash = "sha256:c1_it5_ext",
                    rules = listOf(
                        PolicyRule(
                            id = "r_hard_ext",
                            ruleType = RuleTypes.BLOCKLIST,
                            moduleId = MODULE_ID_APP_USAGE,
                            payload = buildJsonObject {
                                put("package_id", "com.ext.blocked")
                                put("action", "hard_block")
                            },
                        )
                    ),
                )
                val store = LocalStore(trialDir).apply {
                    saveCredentials(
                        CredentialsFile(
                            paired = true,
                            deviceId = "dev_c1_it5_ext",
                            groupId = "grp_1",
                            deviceName = "Pixel Pause Ext",
                            deviceToken = "ygd_tok_ext",
                            offlineUnlockSecret = testSecret,
                        )
                    )
                    savePolicyBundle(bundle)
                }
                val baseUrl = "http://127.0.0.1:${testServer.port}"
                val client = YueGuardClient({ baseUrl }, trialGate)
                val clock = MutableGuardClock(wallOffsetMs = 0L)
                val coord = GuardCoordinator(
                    localStore = store,
                    networkGate = trialGate,
                    client = client,
                    serverUrlProvider = { baseUrl },
                    scope = workerScope,
                    clock = clock,
                )

                try {
                    assertTrue("Initial WS connect failed", coord.connectDeviceWs())
                    assertEquals(PresenceStates.ACTIVE, coord.uiState.value.presenceState)
                    assertEquals(Decision.HARD_BLOCK, coord.onForegroundAppChanged("com.ext.blocked")?.decision)

                    // 1. Server pauses device initially for 400ms and closes WS with 4005
                    val pauseStartMs = System.currentTimeMillis()
                    val initialResumeAtMs = pauseStartMs + 400L
                    pauseUntilServerMs.set(initialResumeAtMs)
                    val ws1 = requireNotNull(firstServerWs.get())
                    ws1.send(
                        com.yueguard.android.net.YueGuardJson.encodeToString(
                            com.yueguard.android.net.ControlCommandMessage.serializer(),
                            com.yueguard.android.net.ControlCommandMessage(
                                commandId = "cmd_pause_ext",
                                moduleId = "core",
                                commandType = "pause",
                                payload = buildJsonObject {
                                    put("duration_sec", 1)
                                    put("reason", "initial_pause")
                                    put("resume_at", Instant.ofEpochMilli(initialResumeAtMs).toString())
                                },
                            ),
                        )
                    )
                    ws1.close(com.yueguard.android.net.WsCloseCodes.MONITORING_PAUSED, "monitoring_paused")

                    val pausedDeadline = System.currentTimeMillis() + 1_500L
                    while (System.currentTimeMillis() < pausedDeadline &&
                        (coord.uiState.value.presenceState != PresenceStates.PAUSED || coord.uiState.value.wsConnected)
                    ) {
                        kotlinx.coroutines.delay(5L)
                    }
                    assertEquals(PresenceStates.PAUSED, coord.uiState.value.presenceState)
                    val duringPauseEval = coord.onForegroundAppChanged("com.ext.blocked")
                    assertEquals(Decision.ALLOW, duringPauseEval?.decision)
                    assertEquals("monitoring_paused", duringPauseEval?.reason)

                    // 2. While paused (WS closed), Guardian extends server pause deadline to pauseStartMs + 1200ms!
                    pauseUntilServerMs.set(pauseStartMs + 1_200L)

                    // 3. First dial (~550ms) MUST hit server and receive Close 4005!
                    assertTrue(
                        "Expected first reconnect dial at ~550ms to receive 4005 during extended pause",
                        extended4005Latch.await(2_500L, java.util.concurrent.TimeUnit.MILLISECONDS),
                    )
                    assertTrue("extended4005Count must be >= 1", extended4005Count.get() >= 1)

                    // 4. Coordinator MUST NOT wedge in PAUSED; bounded backoff MUST retry and recover after 1200ms!
                    assertTrue(
                        "Coordinator MUST recover via bounded backoff after extended pause expires!",
                        reconnectedLatch.await(5_000L, java.util.concurrent.TimeUnit.MILLISECONDS),
                    )
                    val activeDeadline = System.currentTimeMillis() + 2_000L
                    while (System.currentTimeMillis() < activeDeadline &&
                        (coord.uiState.value.presenceState != PresenceStates.ACTIVE || !coord.uiState.value.wsConnected)
                    ) {
                        kotlinx.coroutines.delay(10L)
                    }
                    assertEquals(PresenceStates.ACTIVE, coord.uiState.value.presenceState)
                    assertTrue(coord.uiState.value.wsConnected)

                    // 5. Verify pausedUntilUtcMs is cleared and pauseRetryAttempt reset upon recovery
                    val pausedUntilField = GuardCoordinator::class.java.getDeclaredField("pausedUntilUtcMs").apply {
                        isAccessible = true
                    }
                    val pauseRetryField = GuardCoordinator::class.java.getDeclaredField("pauseRetryAttempt").apply {
                        isAccessible = true
                    }
                    assertEquals("pausedUntilUtcMs must be cleared on recovery", null, pausedUntilField.get(coord))
                    assertEquals("pauseRetryAttempt must be reset to 0 on recovery", 0, pauseRetryField.getInt(coord))

                    // 6. Verify HARD_BLOCK enforcement is fully restored!
                    val postResumeEval = coord.onForegroundAppChanged("com.ext.blocked")
                    assertEquals(
                        "HARD_BLOCK MUST be enforced once extended pause finishes!",
                        Decision.HARD_BLOCK,
                        postResumeEval?.decision,
                    )
                } finally {
                    coord.shutdown()
                }
            } finally {
                workerScope.coroutineContext[kotlinx.coroutines.Job]?.cancel()
                trialGate.close()
                testServer.shutdown()
                trialDir.deleteRecursively()
            }
        }
    }

    @Test
    fun earlyResumeViaStartIfPairedClearsPausedStateReevaluatesAndPreservesSameSessionSplitTcpPause() {
        kotlinx.coroutines.runBlocking {
            // =========================================================================
            // Part (a): R2-IT6-B1 / C2-IT6-D1 — Early Guardian resume + startIfPaired()
            // (matching AppViewModel.switchToGuardedMode()) clears stale PAUSED state,
            // cancels stale 30m pauseResumeJob, clears pausedUntilUtcMs/pauseRetryAttempt,
            // drains queued outbox, immediately re-evaluates foregrounded blocked app,
            // enforces newly-pushed rules, and fences stale expectedDeviceId unpairs.
            // =========================================================================
            run {
                val workerScope = kotlinx.coroutines.CoroutineScope(
                    kotlinx.coroutines.SupervisorJob() + kotlinx.coroutines.Dispatchers.Default
                )
                val testServer = MockWebServer()
                val trialDir = Files.createTempDirectory("yg_r2_it6_b1_early_resume").toFile()
                val trialGate = NetworkGate()

                val serverPaused = java.util.concurrent.atomic.AtomicBoolean(false)
                val wsCount = java.util.concurrent.atomic.AtomicInteger(0)
                val ws1Ref = java.util.concurrent.atomic.AtomicReference<okhttp3.WebSocket?>(null)
                val ws2Ref = java.util.concurrent.atomic.AtomicReference<okhttp3.WebSocket?>(null)
                val ws2HelloAckSentLatch = java.util.concurrent.CountDownLatch(1)
                val policyAckV3Latch = java.util.concurrent.CountDownLatch(1)
                val offlineUnlockDeliveredLatch = java.util.concurrent.CountDownLatch(1)
                val resumeHardBlockEventLatch = java.util.concurrent.CountDownLatch(1)
                val expectingResumeTelemetry = java.util.concurrent.atomic.AtomicBoolean(false)
                val telemetryWhilePausedCount = java.util.concurrent.atomic.AtomicInteger(0)
                val deliveredEventTypes = java.util.concurrent.CopyOnWriteArrayList<String>()

                val bundleV2 = PolicyBundle(
                    deviceId = "dev_it7_resume",
                    policyVersion = 2,
                    policyHash = "sha256:it7_resume_v2",
                    rules = listOf(
                        PolicyRule(
                            id = "r_hard_blocked_game",
                            ruleType = RuleTypes.BLOCKLIST,
                            moduleId = MODULE_ID_APP_USAGE,
                            payload = buildJsonObject {
                                put("package_id", "com.blocked.game")
                                put("action", "hard_block")
                            },
                        )
                    ),
                )
                val bundleV3 = PolicyBundle(
                    deviceId = "dev_it7_resume",
                    policyVersion = 3,
                    policyHash = "sha256:it7_resume_v3",
                    rules = bundleV2.rules + PolicyRule(
                        id = "r_hard_brandnew_v3",
                        ruleType = RuleTypes.BLOCKLIST,
                        moduleId = MODULE_ID_APP_USAGE,
                        payload = buildJsonObject {
                            put("package_id", "com.brandnew.blocked")
                            put("action", "hard_block")
                        },
                    ),
                )

                fun recordTelemetryEvents(events: List<com.yueguard.android.net.TelemetryEnvelope>) {
                    if (serverPaused.get()) {
                        telemetryWhilePausedCount.addAndGet(events.size)
                    }
                    events.forEach { ev ->
                        deliveredEventTypes.add(ev.eventType)
                        if (ev.eventType == "offline_unlock_redeemed") {
                            offlineUnlockDeliveredLatch.countDown()
                        }
                        if (expectingResumeTelemetry.get() && ev.eventType == "hard_block_triggered") {
                            resumeHardBlockEventLatch.countDown()
                        }
                    }
                }

                fun makeWsListener(wsIdx: Int): okhttp3.WebSocketListener = object : okhttp3.WebSocketListener() {
                    override fun onOpen(webSocket: okhttp3.WebSocket, response: okhttp3.Response) {
                        if (wsIdx == 1) ws1Ref.set(webSocket)
                        if (wsIdx == 2) ws2Ref.set(webSocket)
                    }

                    override fun onMessage(webSocket: okhttp3.WebSocket, text: String) {
                        val obj = com.yueguard.android.net.YueGuardJson.parseToJsonElement(text)
                            as kotlinx.serialization.json.JsonObject
                        val type = (obj["type"] as? kotlinx.serialization.json.JsonPrimitive)?.content.orEmpty()
                        when (type) {
                            "hello" -> {
                                if (serverPaused.get()) {
                                    webSocket.close(
                                        com.yueguard.android.net.WsCloseCodes.MONITORING_PAUSED,
                                        "monitoring_paused",
                                    )
                                    return
                                }
                                val ackMsg = com.yueguard.android.net.HelloAckMessage(
                                    serverTime = Instant.ofEpochMilli(System.currentTimeMillis()).toString(),
                                    enabledCapabilities = listOf("core.presence.v1", "app_usage.v1"),
                                    config = com.yueguard.android.net.ProtocolConfig(batchFlushIntervalSec = 300),
                                    policyUpToDate = true,
                                    policyBundle = null,
                                )
                                webSocket.send(
                                    com.yueguard.android.net.YueGuardJson.encodeToString(
                                        com.yueguard.android.net.HelloAckMessage.serializer(),
                                        ackMsg,
                                    )
                                )
                                if (wsIdx == 2) {
                                    ws2HelloAckSentLatch.countDown()
                                }
                            }
                            "telemetry_batch" -> {
                                val batch = com.yueguard.android.net.YueGuardJson.decodeFromString(
                                    com.yueguard.android.net.TelemetryBatchWsMessage.serializer(),
                                    text,
                                )
                                recordTelemetryEvents(batch.events)
                                webSocket.send(
                                    com.yueguard.android.net.YueGuardJson.encodeToString(
                                        com.yueguard.android.net.TelemetryAckMessage.serializer(),
                                        com.yueguard.android.net.TelemetryAckMessage(
                                            batchId = batch.batchId,
                                            accepted = batch.events.size,
                                            deduplicated = 0,
                                        ),
                                    )
                                )
                            }
                            "policy_ack" -> {
                                val ver = (obj["policy_version"] as? kotlinx.serialization.json.JsonPrimitive)
                                    ?.content?.toLongOrNull()
                                if (ver == 3L) {
                                    policyAckV3Latch.countDown()
                                }
                            }
                        }
                    }

                    override fun onClosing(webSocket: okhttp3.WebSocket, code: Int, reason: String) {
                        webSocket.close(code, reason)
                    }
                }

                testServer.dispatcher = object : okhttp3.mockwebserver.Dispatcher() {
                    override fun dispatch(request: okhttp3.mockwebserver.RecordedRequest): MockResponse {
                        val path = request.path.orEmpty()
                        return when {
                            path.startsWith("/api/v1/ws/device") -> {
                                val idx = wsCount.incrementAndGet()
                                MockResponse().withWebSocketUpgrade(makeWsListener(idx))
                            }
                            path.endsWith("/telemetry") -> {
                                val body = request.body.readUtf8()
                                val batch = com.yueguard.android.net.YueGuardJson.decodeFromString(
                                    com.yueguard.android.net.TelemetryBatchRequest.serializer(),
                                    body,
                                )
                                recordTelemetryEvents(batch.events)
                                MockResponse().setResponseCode(200).setBody(
                                    """{"batch_id":"${batch.batchId}","accepted":${batch.events.size},"deduplicated":0}"""
                                )
                            }
                            else -> MockResponse().setResponseCode(200).setBody("{}")
                        }
                    }
                }
                testServer.start(java.net.InetAddress.getByName("127.0.0.1"), 0)

                try {
                    val store = LocalStore(trialDir).apply {
                        saveCredentials(
                            CredentialsFile(
                                paired = true,
                                deviceId = "dev_it7_resume",
                                groupId = "grp_1",
                                deviceName = "Pixel Unified App",
                                deviceToken = "ygd_tok_it7_resume",
                                offlineUnlockSecret = testSecret,
                            )
                        )
                        savePolicyBundle(bundleV2)
                    }
                    val baseUrl = "http://127.0.0.1:${testServer.port}"
                    val client = YueGuardClient({ baseUrl }, trialGate)
                    val clock = MutableGuardClock(wallOffsetMs = 0L)
                    val expectingImmediateReeval = java.util.concurrent.atomic.AtomicBoolean(false)
                    val immediateReevalBlockLatch = java.util.concurrent.CountDownLatch(1)
                    val immediateReevalBlocks = java.util.concurrent.CopyOnWriteArrayList<Pair<String, EvalResult>>()

                    val coord = GuardCoordinator(
                        localStore = store,
                        networkGate = trialGate,
                        client = client,
                        serverUrlProvider = { baseUrl },
                        scope = workerScope,
                        clock = clock,
                        onBlockEnforced = { pkg, _, res ->
                            if (expectingImmediateReeval.get()) {
                                immediateReevalBlocks.add(pkg to res)
                                if (pkg == "com.blocked.game" && res.decision == Decision.HARD_BLOCK) {
                                    immediateReevalBlockLatch.countDown()
                                }
                            }
                        },
                    )

                    val pausedUntilField = GuardCoordinator::class.java.getDeclaredField("pausedUntilUtcMs").apply {
                        isAccessible = true
                    }
                    val pauseRetryField = GuardCoordinator::class.java.getDeclaredField("pauseRetryAttempt").apply {
                        isAccessible = true
                    }
                    val pauseJobField = GuardCoordinator::class.java.getDeclaredField("pauseResumeJob").apply {
                        isAccessible = true
                    }
                    val pauseSessionField = GuardCoordinator::class.java.getDeclaredField("pauseCommandSession").apply {
                        isAccessible = true
                    }

                    try {
                        // 1. Connect WS, verify initial HARD_BLOCK enforcement, and drain initial event
                        assertTrue("Initial WS connect failed", coord.connectDeviceWs())
                        assertEquals(PresenceStates.ACTIVE, coord.uiState.value.presenceState)
                        assertEquals(
                            Decision.HARD_BLOCK,
                            coord.onForegroundAppChanged("com.blocked.game", "Blocked Game", "games")?.decision,
                        )
                        val initialFlushDeadline = System.currentTimeMillis() + 2_000L
                        while (System.currentTimeMillis() < initialFlushDeadline && coord.outboxSize() > 0) {
                            kotlinx.coroutines.delay(10L)
                        }
                        assertEquals("Initial outbox should drain before pause", 0, coord.outboxSize())

                        // 2. Guardian pauses device for 30 minutes (duration_sec = 1800) + Close 4005
                        serverPaused.set(true)
                        val resumeAtMs = System.currentTimeMillis() + 1_800_000L
                        val ws1 = requireNotNull(ws1Ref.get())
                        ws1.send(
                            com.yueguard.android.net.YueGuardJson.encodeToString(
                                com.yueguard.android.net.ControlCommandMessage.serializer(),
                                com.yueguard.android.net.ControlCommandMessage(
                                    commandId = "cmd_pause_1800",
                                    moduleId = "core",
                                    commandType = "pause",
                                    payload = buildJsonObject {
                                        put("duration_sec", 1800)
                                        put("reason", "guardian_pause_30m")
                                        put("resume_at", Instant.ofEpochMilli(resumeAtMs).toString())
                                    },
                                ),
                            )
                        )
                        ws1.close(com.yueguard.android.net.WsCloseCodes.MONITORING_PAUSED, "monitoring_paused")

                        val pausedDeadline = System.currentTimeMillis() + 2_000L
                        while (System.currentTimeMillis() < pausedDeadline &&
                            (coord.uiState.value.presenceState != PresenceStates.PAUSED || coord.uiState.value.wsConnected)
                        ) {
                            kotlinx.coroutines.delay(10L)
                        }
                        assertEquals(PresenceStates.PAUSED, coord.uiState.value.presenceState)
                        assertEquals(false, coord.uiState.value.wsConnected)
                        assertNotNull("pausedUntilUtcMs must be set while paused", pausedUntilField.get(coord))
                        val armedPauseJob = pauseJobField.get(coord) as? kotlinx.coroutines.Job
                        assertNotNull("30m pauseResumeJob must be armed while paused", armedPauseJob)
                        assertTrue("30m pauseResumeJob must be active while paused", armedPauseJob!!.isActive)

                        // 3. While PAUSED: enqueue durable outbox event (for unrelated package) AND
                        // foreground com.blocked.game -> must return ALLOW("monitoring_paused") with 0 telemetry sent!
                        val offCode = OfflineUnlockVerifier.generateCode(
                            testSecret,
                            "dev_it7_resume",
                            15,
                            clock.nowUtcMs(),
                        )
                        assertTrue(
                            coord.redeemOfflineUnlockCode(offCode.code, "com.other.unrelated") is OfflineUnlockResult.Success
                        )
                        val pausedEval = coord.onForegroundAppChanged("com.blocked.game", "Blocked Game", "games")
                        assertEquals(Decision.ALLOW, pausedEval?.decision)
                        assertEquals("monitoring_paused", pausedEval?.reason)
                        assertEquals("Queued event must remain in outbox while paused", 1, coord.outboxSize())
                        assertEquals("Zero telemetry must be sent while paused", 0, telemetryWhilePausedCount.get())

                        // 4. Server resumes early & unified app calls startIfPaired() (AppViewModel.switchToGuardedMode())!
                        serverPaused.set(false)
                        expectingImmediateReeval.set(true)
                        expectingResumeTelemetry.set(true)
                        coord.startIfPaired()

                        assertTrue(
                            "Expected startIfPaired() to open WS2 and receive authoritative hello_ack",
                            ws2HelloAckSentLatch.await(3, java.util.concurrent.TimeUnit.SECONDS),
                        )
                        assertTrue(
                            "hello_ack recovery MUST immediately re-evaluate already-foregrounded com.blocked.game as HARD_BLOCK!",
                            immediateReevalBlockLatch.await(3, java.util.concurrent.TimeUnit.SECONDS),
                        )
                        assertTrue(
                            "Queued outbox event from paused window MUST drain immediately on hello_ack recovery!",
                            offlineUnlockDeliveredLatch.await(3, java.util.concurrent.TimeUnit.SECONDS),
                        )
                        assertTrue(
                            "Immediate re-evaluation hard_block_triggered event MUST flush to server!",
                            resumeHardBlockEventLatch.await(3, java.util.concurrent.TimeUnit.SECONDS),
                        )

                        val activeDeadline = System.currentTimeMillis() + 2_000L
                        while (System.currentTimeMillis() < activeDeadline &&
                            (coord.uiState.value.presenceState != PresenceStates.ACTIVE ||
                                !coord.uiState.value.wsConnected ||
                                coord.outboxSize() > 0)
                        ) {
                            kotlinx.coroutines.delay(10L)
                        }

                        assertEquals(PresenceStates.ACTIVE, coord.uiState.value.presenceState)
                        assertTrue(coord.uiState.value.wsConnected)
                        assertEquals(Decision.HARD_BLOCK, coord.uiState.value.lastDecision?.decision)
                        assertTrue(
                            "onBlockEnforced must fire for com.blocked.game on early resume",
                            immediateReevalBlocks.any { it.first == "com.blocked.game" && it.second.decision == Decision.HARD_BLOCK },
                        )
                        assertEquals("pausedUntilUtcMs MUST be cleared on early resume hello_ack", null, pausedUntilField.get(coord))
                        assertEquals("pauseRetryAttempt MUST be 0 on early resume hello_ack", 0, pauseRetryField.getInt(coord))
                        assertEquals("pauseCommandSession MUST be null after recovery", null, pauseSessionField.get(coord))
                        assertEquals("Stale 30m pauseResumeJob MUST be cleared to null", null, pauseJobField.get(coord))
                        assertTrue("Previously armed 30m pauseResumeJob MUST be cancelled", !armedPauseJob.isActive)
                        assertEquals("Outbox MUST be fully drained after recovery", 0, coord.outboxSize())
                        assertTrue("offline_unlock_redeemed" in deliveredEventTypes)

                        // 5. Subsequent onForegroundAppChanged AND newly-pushed rules MUST enforce HARD_BLOCK!
                        assertEquals(
                            Decision.HARD_BLOCK,
                            coord.onForegroundAppChanged("com.blocked.game", "Blocked Game", "games")?.decision,
                        )
                        val ws2 = requireNotNull(ws2Ref.get())
                        ws2.send(
                            com.yueguard.android.net.YueGuardJson.encodeToString(
                                com.yueguard.android.net.PolicyUpdateMessage.serializer(),
                                com.yueguard.android.net.PolicyUpdateMessage(policyBundle = bundleV3),
                            )
                        )
                        assertTrue(
                            "Expected policy_ack(v3) on live WS2",
                            policyAckV3Latch.await(3, java.util.concurrent.TimeUnit.SECONDS),
                        )
                        val v3Deadline = System.currentTimeMillis() + 2_000L
                        while (System.currentTimeMillis() < v3Deadline && coord.uiState.value.policyVersion != 3L) {
                            kotlinx.coroutines.delay(10L)
                        }
                        assertEquals(3L, coord.uiState.value.policyVersion)
                        assertEquals(
                            Decision.HARD_BLOCK,
                            coord.onForegroundAppChanged("com.brandnew.blocked", "Brand New Blocked", "games")?.decision,
                        )

                        // 6. Defense-in-depth: stale expectedDeviceId unpair MUST NOT wipe current paired device!
                        coord.handlePermanentUnpair("stale_dev_unpair", expectedDeviceId = "dev_stale_other")
                        assertTrue("Stale expectedDeviceId must NOT unpair current device", coord.uiState.value.paired)
                        assertEquals("dev_it7_resume", coord.uiState.value.deviceId)
                        assertEquals(PresenceStates.ACTIVE, coord.uiState.value.presenceState)
                        assertTrue(coord.uiState.value.wsConnected)
                    } finally {
                        coord.shutdown()
                    }
                } finally {
                    workerScope.coroutineContext[kotlinx.coroutines.Job]?.cancel()
                    trialGate.close()
                    testServer.shutdown()
                    trialDir.deleteRecursively()
                }
            }

            // =========================================================================
            // Part (b): Positive C2-IT4-N1 guard — Same-session split-TCP hello_ack +
            // control_command("pause") arriving during handleHelloAck() GET /apps MUST
            // STILL preserve PAUSED, pausedUntilUtcMs != null, live pauseResumeJob, and
            // strictly 0 telemetry sent while paused!
            // =========================================================================
            run {
                val workerScope = kotlinx.coroutines.CoroutineScope(
                    kotlinx.coroutines.SupervisorJob() + kotlinx.coroutines.Dispatchers.Default
                )
                val testServer = MockWebServer()
                val trialDir = Files.createTempDirectory("yg_c2_it4_n1_split_tcp").toFile()
                val trialGate = NetworkGate()

                val bundleV1 = PolicyBundle(
                    deviceId = "dev_it7_split",
                    policyVersion = 1,
                    policyHash = "sha256:it7_split_v1",
                    rules = emptyList(),
                )
                val bundleV2 = PolicyBundle(
                    deviceId = "dev_it7_split",
                    policyVersion = 2,
                    policyHash = "sha256:it7_split_v2",
                    rules = listOf(
                        PolicyRule(
                            id = "r_split_grp",
                            ruleType = RuleTypes.BLOCKLIST,
                            moduleId = MODULE_ID_APP_USAGE,
                            payload = buildJsonObject {
                                put("app_group_id", "ag_split")
                                put("action", "hard_block")
                            },
                        )
                    ),
                )

                val serverWsRef = java.util.concurrent.atomic.AtomicReference<okhttp3.WebSocket?>(null)
                val appsBarrierEntered = java.util.concurrent.CountDownLatch(1)
                val releaseAppsBarrier = java.util.concurrent.CountDownLatch(1)
                val policyAckV2Latch = java.util.concurrent.CountDownLatch(1)
                val telemetrySentCount = java.util.concurrent.atomic.AtomicInteger(0)

                val wsListener = object : okhttp3.WebSocketListener() {
                    override fun onOpen(webSocket: okhttp3.WebSocket, response: okhttp3.Response) {
                        serverWsRef.set(webSocket)
                    }

                    override fun onMessage(webSocket: okhttp3.WebSocket, text: String) {
                        val obj = com.yueguard.android.net.YueGuardJson.parseToJsonElement(text)
                            as kotlinx.serialization.json.JsonObject
                        val type = (obj["type"] as? kotlinx.serialization.json.JsonPrimitive)?.content.orEmpty()
                        when (type) {
                            "hello" -> {
                                val ackMsg = com.yueguard.android.net.HelloAckMessage(
                                    serverTime = Instant.ofEpochMilli(System.currentTimeMillis()).toString(),
                                    enabledCapabilities = listOf("core.presence.v1", "app_usage.v1"),
                                    config = com.yueguard.android.net.ProtocolConfig(batchFlushIntervalSec = 300),
                                    policyUpToDate = false,
                                    policyBundle = bundleV2,
                                )
                                webSocket.send(
                                    com.yueguard.android.net.YueGuardJson.encodeToString(
                                        com.yueguard.android.net.HelloAckMessage.serializer(),
                                        ackMsg,
                                    )
                                )
                            }
                            "policy_ack" -> {
                                val ver = (obj["policy_version"] as? kotlinx.serialization.json.JsonPrimitive)
                                    ?.content?.toLongOrNull()
                                if (ver == 2L) {
                                    policyAckV2Latch.countDown()
                                }
                            }
                            "telemetry_batch" -> {
                                telemetrySentCount.incrementAndGet()
                            }
                        }
                    }

                    override fun onClosing(webSocket: okhttp3.WebSocket, code: Int, reason: String) {
                        webSocket.close(code, reason)
                    }
                }

                testServer.dispatcher = object : okhttp3.mockwebserver.Dispatcher() {
                    override fun dispatch(request: okhttp3.mockwebserver.RecordedRequest): MockResponse {
                        val path = request.path.orEmpty()
                        return when {
                            path.startsWith("/api/v1/ws/device") ->
                                MockResponse().withWebSocketUpgrade(wsListener)
                            path == "/api/v1/modules/app_usage/devices/dev_it7_split/apps" -> {
                                appsBarrierEntered.countDown()
                                releaseAppsBarrier.await(5, java.util.concurrent.TimeUnit.SECONDS)
                                MockResponse().setResponseCode(200).setBody(
                                    """{"apps":[],"app_groups":[{"id":"ag_split","name":"Split","packages":["com.split.game"]}]}"""
                                )
                            }
                            path.endsWith("/telemetry") -> {
                                telemetrySentCount.incrementAndGet()
                                MockResponse().setResponseCode(200).setBody("""{"batch_id":"b_bad","accepted":1,"deduplicated":0}""")
                            }
                            else -> MockResponse().setResponseCode(200).setBody("{}")
                        }
                    }
                }
                testServer.start(java.net.InetAddress.getByName("127.0.0.1"), 0)

                try {
                    val store = LocalStore(trialDir).apply {
                        saveCredentials(
                            CredentialsFile(
                                paired = true,
                                deviceId = "dev_it7_split",
                                groupId = "grp_1",
                                deviceName = "Pixel Split TCP",
                                deviceToken = "ygd_tok_it7_split",
                                offlineUnlockSecret = testSecret,
                            )
                        )
                        savePolicyBundle(bundleV1)
                        saveOutbox(
                            com.yueguard.android.engine.OutboxFile(
                                events = listOf(
                                    com.yueguard.android.net.TelemetryEnvelope(
                                        eventId = "evt_queued_split_1",
                                        deviceId = "dev_it7_split",
                                        moduleId = MODULE_ID_APP_USAGE,
                                        eventType = "usage_session_recorded",
                                        schemaVersion = 1,
                                        occurredAt = Instant.ofEpochMilli(System.currentTimeMillis()).toString(),
                                        monotonicMs = 1_000L,
                                        payload = buildJsonObject { put("package_id", "com.split.game") },
                                    )
                                )
                            )
                        )
                    }
                    val baseUrl = "http://127.0.0.1:${testServer.port}"
                    val client = YueGuardClient({ baseUrl }, trialGate)
                    val coord = GuardCoordinator(
                        localStore = store,
                        networkGate = trialGate,
                        client = client,
                        serverUrlProvider = { baseUrl },
                        scope = workerScope,
                        clock = MutableGuardClock(wallOffsetMs = 0L),
                    )

                    val pausedUntilField = GuardCoordinator::class.java.getDeclaredField("pausedUntilUtcMs").apply {
                        isAccessible = true
                    }
                    val pauseJobField = GuardCoordinator::class.java.getDeclaredField("pauseResumeJob").apply {
                        isAccessible = true
                    }
                    val pauseSessionField = GuardCoordinator::class.java.getDeclaredField("pauseCommandSession").apply {
                        isAccessible = true
                    }

                    try {
                        // Launch connectDeviceWs() asynchronously so handleHelloAck() pauses on GET /apps barrier
                        val connectJob = workerScope.launch {
                            coord.connectDeviceWs()
                        }

                        assertTrue(
                            "Expected handleHelloAck() to enter GET /apps barrier",
                            appsBarrierEntered.await(3, java.util.concurrent.TimeUnit.SECONDS),
                        )

                        // Deliver split-TCP control_command("pause") on the EXACT SAME live session while GET /apps is blocked!
                        val splitResumeAtMs = System.currentTimeMillis() + 60_000L
                        val ws = requireNotNull(serverWsRef.get())
                        ws.send(
                            com.yueguard.android.net.YueGuardJson.encodeToString(
                                com.yueguard.android.net.ControlCommandMessage.serializer(),
                                com.yueguard.android.net.ControlCommandMessage(
                                    commandId = "cmd_split_pause",
                                    moduleId = "core",
                                    commandType = "pause",
                                    payload = buildJsonObject {
                                        put("duration_sec", 60)
                                        put("reason", "split_tcp_pause")
                                        put("resume_at", Instant.ofEpochMilli(splitResumeAtMs).toString())
                                    },
                                ),
                            )
                        )

                        val pausedDeadline = System.currentTimeMillis() + 2_000L
                        while (System.currentTimeMillis() < pausedDeadline &&
                            coord.uiState.value.presenceState != PresenceStates.PAUSED
                        ) {
                            kotlinx.coroutines.delay(5L)
                        }
                        assertEquals(PresenceStates.PAUSED, coord.uiState.value.presenceState)

                        // Now release GET /apps so handleHelloAck() completes its commit block on the SAME session!
                        releaseAppsBarrier.countDown()
                        connectJob.join()

                        assertTrue(
                            "Expected handleHelloAck() to send policy_ack(v2) on same session",
                            policyAckV2Latch.await(3, java.util.concurrent.TimeUnit.SECONDS),
                        )
                        // Brief dwell to verify zero stray telemetry flushes occur while paused
                        kotlinx.coroutines.delay(200L)

                        assertEquals(
                            "Same-session split-TCP pause MUST preserve PAUSED (C2-IT4-N1)!",
                            PresenceStates.PAUSED,
                            coord.uiState.value.presenceState,
                        )
                        assertEquals(2L, coord.uiState.value.policyVersion)
                        assertNotNull(
                            "Same-session split-TCP pause MUST preserve pausedUntilUtcMs!",
                            pausedUntilField.get(coord),
                        )
                        assertNotNull(
                            "Same-session split-TCP pause MUST keep pauseCommandSession bound!",
                            pauseSessionField.get(coord),
                        )
                        val splitPauseJob = pauseJobField.get(coord) as? kotlinx.coroutines.Job
                        assertNotNull("Same-session split-TCP pause MUST preserve live pauseResumeJob!", splitPauseJob)
                        assertTrue("pauseResumeJob MUST remain active during split-TCP pause!", splitPauseJob!!.isActive)
                        assertEquals(
                            "Strictly ZERO telemetry MUST be sent while paused during split-TCP hello_ack!",
                            0,
                            telemetrySentCount.get(),
                        )
                        assertEquals("Queued outbox event MUST remain unsent while paused", 1, coord.outboxSize())
                        val splitEval = coord.onForegroundAppChanged("com.split.game", "Split Game", "games")
                        assertEquals(Decision.ALLOW, splitEval?.decision)
                        assertEquals("monitoring_paused", splitEval?.reason)
                    } finally {
                        releaseAppsBarrier.countDown()
                        coord.shutdown()
                    }
                } finally {
                    workerScope.coroutineContext[kotlinx.coroutines.Job]?.cancel()
                    trialGate.close()
                    testServer.shutdown()
                    trialDir.deleteRecursively()
                }
            }
        }
    }

    @Test
    fun prePauseActiveQuotaAndSessionTimersReArmAcrossNaturalExtendedAndOfflineExpiryWhilePausedSuppressesPeriodicFlush() {
        kotlinx.coroutines.runBlocking {
            val quotaJobField = GuardCoordinator::class.java.getDeclaredField("quotaJob").apply {
                isAccessible = true
            }
            val flushJobField = GuardCoordinator::class.java.getDeclaredField("flushJob").apply {
                isAccessible = true
            }

            // =========================================================================
            // Part (a1): C1-IT7-D1 — Pre-pause active app governed by daily_quota (3s)
            // across natural pause expiry with policy_up_to_date=true MUST preserve the
            // activeSession (zero duplicate usage_session_recorded), re-arm quotaJob,
            // and automatically fire HARD_BLOCK without any foreground app switch!
            // =========================================================================
            run {
                val workerScope = kotlinx.coroutines.CoroutineScope(
                    kotlinx.coroutines.SupervisorJob() + kotlinx.coroutines.Dispatchers.Default
                )
                val testServer = MockWebServer()
                val trialDir = Files.createTempDirectory("yg_c1_it7_d1_daily").toFile()
                val trialGate = NetworkGate()

                val firstServerWs = java.util.concurrent.atomic.AtomicReference<okhttp3.WebSocket?>(null)
                val pauseUntilServerMs = java.util.concurrent.atomic.AtomicLong(0L)
                val helloCount = java.util.concurrent.atomic.AtomicInteger(0)
                val reconnectedLatch = java.util.concurrent.CountDownLatch(1)
                val usageSessionEvents = java.util.concurrent.CopyOnWriteArrayList<com.yueguard.android.net.TelemetryEnvelope>()
                val hardBlockEventLatch = java.util.concurrent.CountDownLatch(1)

                fun recordEvents(events: List<com.yueguard.android.net.TelemetryEnvelope>) {
                    events.forEach { ev ->
                        if (ev.eventType == "usage_session_recorded") {
                            usageSessionEvents.add(ev)
                        }
                        if (ev.eventType == "hard_block_triggered") {
                            hardBlockEventLatch.countDown()
                        }
                    }
                }

                val wsListener = object : okhttp3.WebSocketListener() {
                    override fun onOpen(webSocket: okhttp3.WebSocket, response: okhttp3.Response) {
                        firstServerWs.compareAndSet(null, webSocket)
                    }

                    override fun onMessage(webSocket: okhttp3.WebSocket, text: String) {
                        val obj = com.yueguard.android.net.YueGuardJson.parseToJsonElement(text)
                            as kotlinx.serialization.json.JsonObject
                        val type = (obj["type"] as? kotlinx.serialization.json.JsonPrimitive)?.content.orEmpty()
                        when (type) {
                            "hello" -> {
                                val nowMs = System.currentTimeMillis()
                                val pausedUntil = pauseUntilServerMs.get()
                                if (pausedUntil > 0L && nowMs < pausedUntil) {
                                    webSocket.close(
                                        com.yueguard.android.net.WsCloseCodes.MONITORING_PAUSED,
                                        "monitoring_paused",
                                    )
                                    return
                                }
                                val n = helloCount.incrementAndGet()
                                val ackMsg = com.yueguard.android.net.HelloAckMessage(
                                    serverTime = Instant.ofEpochMilli(nowMs).toString(),
                                    enabledCapabilities = listOf("core.presence.v1", "app_usage.v1"),
                                    config = com.yueguard.android.net.ProtocolConfig(batchFlushIntervalSec = 300),
                                    policyUpToDate = true,
                                    policyBundle = null,
                                )
                                webSocket.send(
                                    com.yueguard.android.net.YueGuardJson.encodeToString(
                                        com.yueguard.android.net.HelloAckMessage.serializer(),
                                        ackMsg,
                                    )
                                )
                                if (n >= 2) {
                                    reconnectedLatch.countDown()
                                }
                            }
                            "telemetry_batch" -> {
                                val batch = com.yueguard.android.net.YueGuardJson.decodeFromString(
                                    com.yueguard.android.net.TelemetryBatchWsMessage.serializer(),
                                    text,
                                )
                                recordEvents(batch.events)
                                webSocket.send(
                                    com.yueguard.android.net.YueGuardJson.encodeToString(
                                        com.yueguard.android.net.TelemetryAckMessage.serializer(),
                                        com.yueguard.android.net.TelemetryAckMessage(
                                            batchId = batch.batchId,
                                            accepted = batch.events.size,
                                            deduplicated = 0,
                                        ),
                                    )
                                )
                            }
                        }
                    }

                    override fun onClosing(webSocket: okhttp3.WebSocket, code: Int, reason: String) {
                        webSocket.close(code, reason)
                    }
                }

                testServer.dispatcher = object : okhttp3.mockwebserver.Dispatcher() {
                    override fun dispatch(request: okhttp3.mockwebserver.RecordedRequest): MockResponse {
                        val path = request.path.orEmpty()
                        return when {
                            path.startsWith("/api/v1/ws/device") ->
                                MockResponse().withWebSocketUpgrade(wsListener)
                            path.endsWith("/telemetry") -> {
                                val batch = com.yueguard.android.net.YueGuardJson.decodeFromString(
                                    com.yueguard.android.net.TelemetryBatchRequest.serializer(),
                                    request.body.readUtf8(),
                                )
                                recordEvents(batch.events)
                                MockResponse().setResponseCode(200).setBody(
                                    """{"batch_id":"${batch.batchId}","accepted":${batch.events.size},"deduplicated":0}"""
                                )
                            }
                            else -> MockResponse().setResponseCode(200).setBody("{}")
                        }
                    }
                }
                testServer.start(java.net.InetAddress.getByName("127.0.0.1"), 0)

                try {
                    val bundle = PolicyBundle(
                        deviceId = "dev_it8_daily",
                        policyVersion = 2,
                        policyHash = "sha256:it8_daily",
                        rules = listOf(
                            PolicyRule(
                                id = "r_daily_3s",
                                ruleType = RuleTypes.DAILY_QUOTA,
                                moduleId = MODULE_ID_APP_USAGE,
                                payload = buildJsonObject {
                                    put("package_id", "com.prepause.daily")
                                    put("weekday_limit_sec", 3)
                                    put("weekend_limit_sec", 3)
                                    put("action", "hard_block")
                                },
                            )
                        ),
                    )
                    val store = LocalStore(trialDir).apply {
                        saveCredentials(
                            CredentialsFile(
                                paired = true,
                                deviceId = "dev_it8_daily",
                                groupId = "grp_1",
                                deviceName = "Pixel Daily Pause",
                                deviceToken = "ygd_tok_it8_daily",
                                offlineUnlockSecret = testSecret,
                            )
                        )
                        savePolicyBundle(bundle)
                    }
                    val baseUrl = "http://127.0.0.1:${testServer.port}"
                    val client = YueGuardClient({ baseUrl }, trialGate)
                    val blockedLatch = java.util.concurrent.CountDownLatch(1)
                    val blockedEvents = java.util.concurrent.CopyOnWriteArrayList<Pair<String, EvalResult>>()

                    val coord = GuardCoordinator(
                        localStore = store,
                        networkGate = trialGate,
                        client = client,
                        serverUrlProvider = { baseUrl },
                        scope = workerScope,
                        clock = MutableGuardClock(wallOffsetMs = 0L),
                        onBlockEnforced = { pkg, _, res ->
                            blockedEvents.add(pkg to res)
                            if (pkg == "com.prepause.daily" && res.decision == Decision.HARD_BLOCK) {
                                blockedLatch.countDown()
                            }
                        },
                    )

                    try {
                        assertTrue("Initial WS connect failed", coord.connectDeviceWs())
                        val openRes = coord.onForegroundAppChanged("com.prepause.daily", "Daily Game", "games")
                        assertEquals(Decision.ALLOW, openRes?.decision)
                        assertEquals(3L, openRes?.nextDeadlineSec)
                        val initialQuotaJob = quotaJobField.get(coord) as? kotlinx.coroutines.Job
                        assertNotNull("quotaJob must be armed before pause", initialQuotaJob)
                        assertTrue("quotaJob must be active before pause", initialQuotaJob!!.isActive)

                        // Pause for 500ms + Close 4005 while user stays inside com.prepause.daily
                        val resumeAtMs = System.currentTimeMillis() + 500L
                        pauseUntilServerMs.set(resumeAtMs)
                        val ws1 = requireNotNull(firstServerWs.get())
                        ws1.send(
                            com.yueguard.android.net.YueGuardJson.encodeToString(
                                com.yueguard.android.net.ControlCommandMessage.serializer(),
                                com.yueguard.android.net.ControlCommandMessage(
                                    commandId = "cmd_pause_daily",
                                    moduleId = "core",
                                    commandType = "pause",
                                    payload = buildJsonObject {
                                        put("duration_sec", 1)
                                        put("reason", "natural_expiry_daily_test")
                                        put("resume_at", Instant.ofEpochMilli(resumeAtMs).toString())
                                    },
                                ),
                            )
                        )
                        ws1.close(com.yueguard.android.net.WsCloseCodes.MONITORING_PAUSED, "monitoring_paused")

                        val pausedDeadline = System.currentTimeMillis() + 2_000L
                        while (System.currentTimeMillis() < pausedDeadline &&
                            (coord.uiState.value.presenceState != PresenceStates.PAUSED || coord.uiState.value.wsConnected)
                        ) {
                            kotlinx.coroutines.delay(5L)
                        }
                        assertEquals(PresenceStates.PAUSED, coord.uiState.value.presenceState)
                        assertEquals("quotaJob MUST be cancelled/null while paused", null, quotaJobField.get(coord))
                        assertEquals("com.prepause.daily", coord.uiState.value.activeApp)

                        // Do NOT switch apps! Let natural pause expiry reconnect with policy_up_to_date=true.
                        assertTrue(
                            "Expected natural pause expiry reconnect hello_ack",
                            reconnectedLatch.await(3, java.util.concurrent.TimeUnit.SECONDS),
                        )
                        val activeDeadline = System.currentTimeMillis() + 2_000L
                        while (System.currentTimeMillis() < activeDeadline &&
                            (coord.uiState.value.presenceState != PresenceStates.ACTIVE || !coord.uiState.value.wsConnected)
                        ) {
                            kotlinx.coroutines.delay(5L)
                        }
                        assertEquals(PresenceStates.ACTIVE, coord.uiState.value.presenceState)
                        assertTrue(coord.uiState.value.wsConnected)

                        // Immediately after hello_ack, quotaJob MUST be re-armed (or already blocked),
                        // and activeSession MUST NOT have emitted a premature/duplicate session record!
                        val rearmedJob = quotaJobField.get(coord) as? kotlinx.coroutines.Job
                        assertTrue(
                            "quotaJob MUST be re-armed after natural pause expiry hello_ack (or immediately blocked)!",
                            (rearmedJob != null && rearmedJob.isActive) || blockedLatch.count == 0L,
                        )
                        if (blockedLatch.count > 0L) {
                            assertEquals(
                                "Re-evaluating activeSession on hello_ack MUST NOT finalize/duplicate session!",
                                0,
                                usageSessionEvents.size,
                            )
                        }

                        // Without any foreground app switch, automatic HARD_BLOCK MUST fire when 3s daily_quota expires!
                        assertTrue(
                            "Pre-pause daily_quota MUST automatically fire HARD_BLOCK after natural pause expiry!",
                            blockedLatch.await(5, java.util.concurrent.TimeUnit.SECONDS),
                        )
                        assertTrue(
                            "Expected daily_quota_exhausted HARD_BLOCK for com.prepause.daily (got=$blockedEvents)",
                            blockedEvents.any {
                                it.first == "com.prepause.daily" &&
                                    it.second.decision == Decision.HARD_BLOCK &&
                                    it.second.reason == "daily_quota_exhausted"
                            },
                        )
                        assertTrue(
                            "Expected hard_block_triggered flush after automatic quota expiry",
                            hardBlockEventLatch.await(3, java.util.concurrent.TimeUnit.SECONDS),
                        )
                        val recordedForApp = usageSessionEvents.count {
                            it.payload["package_id"].toString() == "\"com.prepause.daily\""
                        }
                        assertEquals(
                            "Exactly one finalized usage_session_recorded expected (zero duplication)!",
                            1,
                            recordedForApp,
                        )
                    } finally {
                        coord.shutdown()
                    }
                } finally {
                    workerScope.coroutineContext[kotlinx.coroutines.Job]?.cancel()
                    trialGate.close()
                    testServer.shutdown()
                    trialDir.deleteRecursively()
                }
            }

            // =========================================================================
            // Part (a2): C1-IT7-D1 — Pre-pause active app governed by session_limit (3s)
            // across extended pause 4005 backoff recovery with policy_up_to_date=true!
            // =========================================================================
            run {
                val workerScope = kotlinx.coroutines.CoroutineScope(
                    kotlinx.coroutines.SupervisorJob() + kotlinx.coroutines.Dispatchers.Default
                )
                val testServer = MockWebServer()
                val trialDir = Files.createTempDirectory("yg_c1_it7_d1_session_ext").toFile()
                val trialGate = NetworkGate()

                val firstServerWs = java.util.concurrent.atomic.AtomicReference<okhttp3.WebSocket?>(null)
                val pauseUntilServerMs = java.util.concurrent.atomic.AtomicLong(0L)
                val extended4005Latch = java.util.concurrent.CountDownLatch(1)
                val helloCount = java.util.concurrent.atomic.AtomicInteger(0)
                val reconnectedLatch = java.util.concurrent.CountDownLatch(1)

                val wsListener = object : okhttp3.WebSocketListener() {
                    override fun onOpen(webSocket: okhttp3.WebSocket, response: okhttp3.Response) {
                        firstServerWs.compareAndSet(null, webSocket)
                    }

                    override fun onMessage(webSocket: okhttp3.WebSocket, text: String) {
                        val obj = com.yueguard.android.net.YueGuardJson.parseToJsonElement(text)
                            as kotlinx.serialization.json.JsonObject
                        val type = (obj["type"] as? kotlinx.serialization.json.JsonPrimitive)?.content.orEmpty()
                        if (type == "hello") {
                            val nowMs = System.currentTimeMillis()
                            val pausedUntil = pauseUntilServerMs.get()
                            if (pausedUntil > 0L && nowMs < pausedUntil) {
                                extended4005Latch.countDown()
                                webSocket.close(
                                    com.yueguard.android.net.WsCloseCodes.MONITORING_PAUSED,
                                    "monitoring_paused",
                                )
                                return
                            }
                            val n = helloCount.incrementAndGet()
                            val ackMsg = com.yueguard.android.net.HelloAckMessage(
                                serverTime = Instant.ofEpochMilli(nowMs).toString(),
                                enabledCapabilities = listOf("core.presence.v1", "app_usage.v1"),
                                config = com.yueguard.android.net.ProtocolConfig(batchFlushIntervalSec = 300),
                                policyUpToDate = true,
                                policyBundle = null,
                            )
                            webSocket.send(
                                com.yueguard.android.net.YueGuardJson.encodeToString(
                                    com.yueguard.android.net.HelloAckMessage.serializer(),
                                    ackMsg,
                                )
                            )
                            if (n >= 2) {
                                reconnectedLatch.countDown()
                            }
                        } else if (type == "telemetry_batch") {
                            val batch = com.yueguard.android.net.YueGuardJson.decodeFromString(
                                com.yueguard.android.net.TelemetryBatchWsMessage.serializer(),
                                text,
                            )
                            webSocket.send(
                                com.yueguard.android.net.YueGuardJson.encodeToString(
                                    com.yueguard.android.net.TelemetryAckMessage.serializer(),
                                    com.yueguard.android.net.TelemetryAckMessage(
                                        batchId = batch.batchId,
                                        accepted = batch.events.size,
                                        deduplicated = 0,
                                    ),
                                )
                            )
                        }
                    }

                    override fun onClosing(webSocket: okhttp3.WebSocket, code: Int, reason: String) {
                        webSocket.close(code, reason)
                    }
                }

                testServer.dispatcher = object : okhttp3.mockwebserver.Dispatcher() {
                    override fun dispatch(request: okhttp3.mockwebserver.RecordedRequest): MockResponse {
                        val path = request.path.orEmpty()
                        return when {
                            path.startsWith("/api/v1/ws/device") ->
                                MockResponse().withWebSocketUpgrade(wsListener)
                            path.endsWith("/telemetry") ->
                                MockResponse().setResponseCode(200).setBody("""{"batch_id":"b_ok","accepted":1,"deduplicated":0}""")
                            else -> MockResponse().setResponseCode(200).setBody("{}")
                        }
                    }
                }
                testServer.start(java.net.InetAddress.getByName("127.0.0.1"), 0)

                try {
                    val bundle = PolicyBundle(
                        deviceId = "dev_it8_session",
                        policyVersion = 2,
                        policyHash = "sha256:it8_session",
                        rules = listOf(
                            PolicyRule(
                                id = "r_session_3s",
                                ruleType = RuleTypes.SESSION_LIMIT,
                                moduleId = MODULE_ID_APP_USAGE,
                                payload = buildJsonObject {
                                    put("package_id", "com.prepause.session")
                                    put("max_continuous_sec", 3)
                                    put("cooldown_sec", 60)
                                    put("action", "hard_block")
                                },
                            )
                        ),
                    )
                    val store = LocalStore(trialDir).apply {
                        saveCredentials(
                            CredentialsFile(
                                paired = true,
                                deviceId = "dev_it8_session",
                                groupId = "grp_1",
                                deviceName = "Pixel Session Pause",
                                deviceToken = "ygd_tok_it8_session",
                                offlineUnlockSecret = testSecret,
                            )
                        )
                        savePolicyBundle(bundle)
                    }
                    val baseUrl = "http://127.0.0.1:${testServer.port}"
                    val client = YueGuardClient({ baseUrl }, trialGate)
                    val blockedLatch = java.util.concurrent.CountDownLatch(1)
                    val blockedEvents = java.util.concurrent.CopyOnWriteArrayList<Pair<String, EvalResult>>()

                    val coord = GuardCoordinator(
                        localStore = store,
                        networkGate = trialGate,
                        client = client,
                        serverUrlProvider = { baseUrl },
                        scope = workerScope,
                        clock = MutableGuardClock(wallOffsetMs = 0L),
                        onBlockEnforced = { pkg, _, res ->
                            blockedEvents.add(pkg to res)
                            if (pkg == "com.prepause.session" && res.decision == Decision.HARD_BLOCK) {
                                blockedLatch.countDown()
                            }
                        },
                    )

                    try {
                        assertTrue("Initial WS connect failed", coord.connectDeviceWs())
                        val openRes = coord.onForegroundAppChanged("com.prepause.session", "Session Video", "video")
                        assertEquals(Decision.ALLOW, openRes?.decision)
                        assertNotNull("quotaJob must be armed before pause", quotaJobField.get(coord))

                        // Initial 300ms pause + 4005, then extend pause to +850ms so first expiry dial hits 4005!
                        val t0 = System.currentTimeMillis()
                        val initialResumeMs = t0 + 300L
                        pauseUntilServerMs.set(t0 + 850L)
                        val ws1 = requireNotNull(firstServerWs.get())
                        ws1.send(
                            com.yueguard.android.net.YueGuardJson.encodeToString(
                                com.yueguard.android.net.ControlCommandMessage.serializer(),
                                com.yueguard.android.net.ControlCommandMessage(
                                    commandId = "cmd_pause_session",
                                    moduleId = "core",
                                    commandType = "pause",
                                    payload = buildJsonObject {
                                        put("duration_sec", 1)
                                        put("reason", "extended_pause_session_test")
                                        put("resume_at", Instant.ofEpochMilli(initialResumeMs).toString())
                                    },
                                ),
                            )
                        )
                        ws1.close(com.yueguard.android.net.WsCloseCodes.MONITORING_PAUSED, "monitoring_paused")

                        // Confirm extended 4005 rejection keeps device PAUSED with quotaJob == null!
                        assertTrue(
                            "Expected first expiry dial to hit extended pause 4005",
                            extended4005Latch.await(2_500L, java.util.concurrent.TimeUnit.MILLISECONDS),
                        )
                        kotlinx.coroutines.delay(50L)
                        assertEquals(PresenceStates.PAUSED, coord.uiState.value.presenceState)
                        assertEquals("quotaJob MUST stay null during extended 4005 pause!", null, quotaJobField.get(coord))
                        assertEquals("Must NOT block while extended 4005 pause is active", 1L, blockedLatch.count)

                        // Do NOT switch apps! Bounded backoff recovers via hello_ack(policy_up_to_date=true).
                        assertTrue(
                            "Expected recovery via hello_ack after extended pause expires",
                            reconnectedLatch.await(4, java.util.concurrent.TimeUnit.SECONDS),
                        )
                        val activeDeadline = System.currentTimeMillis() + 2_000L
                        while (System.currentTimeMillis() < activeDeadline &&
                            (coord.uiState.value.presenceState != PresenceStates.ACTIVE || !coord.uiState.value.wsConnected)
                        ) {
                            kotlinx.coroutines.delay(5L)
                        }
                        assertEquals(PresenceStates.ACTIVE, coord.uiState.value.presenceState)
                        assertTrue(coord.uiState.value.wsConnected)
                        val rearmedJob = quotaJobField.get(coord) as? kotlinx.coroutines.Job
                        assertTrue(
                            "quotaJob MUST be re-armed after extended 4005 recovery (or already blocked)!",
                            (rearmedJob != null && rearmedJob.isActive) || blockedLatch.count == 0L,
                        )

                        assertTrue(
                            "Pre-pause session_limit MUST automatically fire HARD_BLOCK after extended 4005 recovery!",
                            blockedLatch.await(5, java.util.concurrent.TimeUnit.SECONDS),
                        )
                        assertTrue(
                            "Expected session_limit_exhausted HARD_BLOCK for com.prepause.session (got=$blockedEvents)",
                            blockedEvents.any {
                                it.first == "com.prepause.session" &&
                                    it.second.decision == Decision.HARD_BLOCK &&
                                    it.second.reason == "session_limit_exhausted"
                            },
                        )
                    } finally {
                        coord.shutdown()
                    }
                } finally {
                    workerScope.coroutineContext[kotlinx.coroutines.Job]?.cancel()
                    trialGate.close()
                    testServer.shutdown()
                    trialDir.deleteRecursively()
                }
            }

            // =========================================================================
            // Part (b): C1-IT7-D1 Defense-in-Depth — Offline natural pause expiry
            // fallback when server returns 503 (network outage, NOT 4005) on expiry dial!
            // =========================================================================
            run {
                val workerScope = kotlinx.coroutines.CoroutineScope(
                    kotlinx.coroutines.SupervisorJob() + kotlinx.coroutines.Dispatchers.Default
                )
                val testServer = MockWebServer()
                val trialDir = Files.createTempDirectory("yg_c1_it7_d1_offline").toFile()
                val trialGate = NetworkGate()

                val firstServerWs = java.util.concurrent.atomic.AtomicReference<okhttp3.WebSocket?>(null)
                val outageActive = java.util.concurrent.atomic.AtomicBoolean(false)
                val outageDialLatch = java.util.concurrent.CountDownLatch(1)

                val wsListener = object : okhttp3.WebSocketListener() {
                    override fun onOpen(webSocket: okhttp3.WebSocket, response: okhttp3.Response) {
                        firstServerWs.compareAndSet(null, webSocket)
                    }

                    override fun onMessage(webSocket: okhttp3.WebSocket, text: String) {
                        val obj = com.yueguard.android.net.YueGuardJson.parseToJsonElement(text)
                            as kotlinx.serialization.json.JsonObject
                        val type = (obj["type"] as? kotlinx.serialization.json.JsonPrimitive)?.content.orEmpty()
                        if (type == "hello") {
                            val ackMsg = com.yueguard.android.net.HelloAckMessage(
                                serverTime = Instant.ofEpochMilli(System.currentTimeMillis()).toString(),
                                enabledCapabilities = listOf("core.presence.v1", "app_usage.v1"),
                                config = com.yueguard.android.net.ProtocolConfig(
                                    graceWindowSec = 10,
                                    batchFlushIntervalSec = 300,
                                ),
                                policyUpToDate = true,
                                policyBundle = null,
                            )
                            webSocket.send(
                                com.yueguard.android.net.YueGuardJson.encodeToString(
                                    com.yueguard.android.net.HelloAckMessage.serializer(),
                                    ackMsg,
                                )
                            )
                        }
                    }

                    override fun onClosing(webSocket: okhttp3.WebSocket, code: Int, reason: String) {
                        webSocket.close(code, reason)
                    }
                }

                testServer.dispatcher = object : okhttp3.mockwebserver.Dispatcher() {
                    override fun dispatch(request: okhttp3.mockwebserver.RecordedRequest): MockResponse {
                        val path = request.path.orEmpty()
                        if (outageActive.get()) {
                            if (path.startsWith("/api/v1/ws/device")) {
                                outageDialLatch.countDown()
                            }
                            return MockResponse()
                                .setResponseCode(503)
                                .setBody("""{"error":{"code":"UNAVAILABLE","message":"offline outage"}}""")
                        }
                        return when {
                            path.startsWith("/api/v1/ws/device") ->
                                MockResponse().withWebSocketUpgrade(wsListener)
                            else -> MockResponse().setResponseCode(200).setBody("{}")
                        }
                    }
                }
                testServer.start(java.net.InetAddress.getByName("127.0.0.1"), 0)

                try {
                    val bundle = PolicyBundle(
                        deviceId = "dev_it8_offline",
                        policyVersion = 2,
                        policyHash = "sha256:it8_offline",
                        rules = listOf(
                            PolicyRule(
                                id = "r_offline_daily_2s",
                                ruleType = RuleTypes.DAILY_QUOTA,
                                moduleId = MODULE_ID_APP_USAGE,
                                payload = buildJsonObject {
                                    put("package_id", "com.offline.daily")
                                    put("weekday_limit_sec", 2)
                                    put("weekend_limit_sec", 2)
                                    put("action", "hard_block")
                                },
                            )
                        ),
                    )
                    val store = LocalStore(trialDir).apply {
                        saveCredentials(
                            CredentialsFile(
                                paired = true,
                                deviceId = "dev_it8_offline",
                                groupId = "grp_1",
                                deviceName = "Pixel Offline Pause",
                                deviceToken = "ygd_tok_it8_offline",
                                offlineUnlockSecret = testSecret,
                            )
                        )
                        savePolicyBundle(bundle)
                    }
                    val baseUrl = "http://127.0.0.1:${testServer.port}"
                    val client = YueGuardClient({ baseUrl }, trialGate)
                    val offlineBlockedLatch = java.util.concurrent.CountDownLatch(1)
                    val blockedEvents = java.util.concurrent.CopyOnWriteArrayList<Pair<String, EvalResult>>()

                    val coord = GuardCoordinator(
                        localStore = store,
                        networkGate = trialGate,
                        client = client,
                        serverUrlProvider = { baseUrl },
                        scope = workerScope,
                        clock = MutableGuardClock(wallOffsetMs = 0L),
                        onBlockEnforced = { pkg, _, res ->
                            blockedEvents.add(pkg to res)
                            if (pkg == "com.offline.daily" && res.decision == Decision.HARD_BLOCK) {
                                offlineBlockedLatch.countDown()
                            }
                        },
                    )

                    try {
                        assertTrue("Initial WS connect failed", coord.connectDeviceWs())
                        val openRes = coord.onForegroundAppChanged("com.offline.daily", "Offline Daily", "games")
                        assertEquals(Decision.ALLOW, openRes?.decision)
                        assertNotNull("quotaJob must be armed before pause", quotaJobField.get(coord))

                        // Pause for 350ms + Close 4005, then induce full 503 network outage before expiry!
                        val resumeAtMs = System.currentTimeMillis() + 350L
                        val ws1 = requireNotNull(firstServerWs.get())
                        ws1.send(
                            com.yueguard.android.net.YueGuardJson.encodeToString(
                                com.yueguard.android.net.ControlCommandMessage.serializer(),
                                com.yueguard.android.net.ControlCommandMessage(
                                    commandId = "cmd_pause_offline",
                                    moduleId = "core",
                                    commandType = "pause",
                                    payload = buildJsonObject {
                                        put("duration_sec", 1)
                                        put("reason", "offline_expiry_test")
                                        put("resume_at", Instant.ofEpochMilli(resumeAtMs).toString())
                                    },
                                ),
                            )
                        )
                        ws1.close(com.yueguard.android.net.WsCloseCodes.MONITORING_PAUSED, "monitoring_paused")

                        val pausedDeadline = System.currentTimeMillis() + 2_000L
                        while (System.currentTimeMillis() < pausedDeadline &&
                            (coord.uiState.value.presenceState != PresenceStates.PAUSED || coord.uiState.value.wsConnected)
                        ) {
                            kotlinx.coroutines.delay(5L)
                        }
                        assertEquals(PresenceStates.PAUSED, coord.uiState.value.presenceState)
                        assertEquals(null, quotaJobField.get(coord))

                        outageActive.set(true)

                        // Pause expires during outage -> WS dial fails with 503 (NOT 4005)!
                        assertTrue(
                            "Expected expiry dial to hit 503 outage",
                            outageDialLatch.await(2_500L, java.util.concurrent.TimeUnit.MILLISECONDS),
                        )
                        val rearmedDeadline = System.currentTimeMillis() + 1_500L
                        while (System.currentTimeMillis() < rearmedDeadline &&
                            quotaJobField.get(coord) == null &&
                            offlineBlockedLatch.count > 0L
                        ) {
                            kotlinx.coroutines.delay(10L)
                        }
                        assertEquals(PresenceStates.ACTIVE, coord.uiState.value.presenceState)
                        assertEquals("WS must remain offline during 503 outage", false, coord.uiState.value.wsConnected)
                        val offlineJob = quotaJobField.get(coord) as? kotlinx.coroutines.Job
                        assertTrue(
                            "Offline natural pause expiry MUST re-arm quotaJob locally (or immediately block)!",
                            (offlineJob != null && offlineJob.isActive) || offlineBlockedLatch.count == 0L,
                        )

                        // Local offline enforcement MUST fire HARD_BLOCK automatically when 2s daily_quota expires!
                        assertTrue(
                            "Offline local daily_quota MUST automatically fire HARD_BLOCK while server is 503!",
                            offlineBlockedLatch.await(4, java.util.concurrent.TimeUnit.SECONDS),
                        )
                        assertEquals(false, coord.uiState.value.wsConnected)
                        assertTrue(
                            "Expected local offline daily_quota_exhausted HARD_BLOCK (got=$blockedEvents)",
                            blockedEvents.any {
                                it.first == "com.offline.daily" &&
                                    it.second.decision == Decision.HARD_BLOCK &&
                                    it.second.reason == "daily_quota_exhausted"
                            },
                        )
                    } finally {
                        coord.shutdown()
                    }
                } finally {
                    workerScope.coroutineContext[kotlinx.coroutines.Job]?.cancel()
                    trialGate.close()
                    testServer.shutdown()
                    trialDir.deleteRecursively()
                }
            }

            // =========================================================================
            // Part (c): C1-IT7-N1 & launchWakeSync L350 — Paused periodic flush
            // suppression (batchFlushIntervalSec=1) + startIfPaired() while still 4005
            // paused sends 0 HTTP /telemetry requests, then drains immediately on resume!
            // =========================================================================
            run {
                val workerScope = kotlinx.coroutines.CoroutineScope(
                    kotlinx.coroutines.SupervisorJob() + kotlinx.coroutines.Dispatchers.Default
                )
                val testServer = MockWebServer()
                val trialDir = Files.createTempDirectory("yg_c1_it7_n1_paused_flush").toFile()
                val trialGate = NetworkGate()

                val serverPaused = java.util.concurrent.atomic.AtomicBoolean(false)
                val firstServerWs = java.util.concurrent.atomic.AtomicReference<okhttp3.WebSocket?>(null)
                val stillPaused4005Latch = java.util.concurrent.CountDownLatch(1)
                val resumedHelloAckLatch = java.util.concurrent.CountDownLatch(1)
                val helloCount = java.util.concurrent.atomic.AtomicInteger(0)
                val httpTelemetryWhilePaused = java.util.concurrent.atomic.AtomicInteger(0)
                val wsTelemetryWhilePaused = java.util.concurrent.atomic.AtomicInteger(0)
                val offlineUnlockDeliveredLatch = java.util.concurrent.CountDownLatch(1)

                val wsListener = object : okhttp3.WebSocketListener() {
                    override fun onOpen(webSocket: okhttp3.WebSocket, response: okhttp3.Response) {
                        firstServerWs.compareAndSet(null, webSocket)
                    }

                    override fun onMessage(webSocket: okhttp3.WebSocket, text: String) {
                        val obj = com.yueguard.android.net.YueGuardJson.parseToJsonElement(text)
                            as kotlinx.serialization.json.JsonObject
                        val type = (obj["type"] as? kotlinx.serialization.json.JsonPrimitive)?.content.orEmpty()
                        when (type) {
                            "hello" -> {
                                if (serverPaused.get()) {
                                    stillPaused4005Latch.countDown()
                                    webSocket.close(
                                        com.yueguard.android.net.WsCloseCodes.MONITORING_PAUSED,
                                        "monitoring_paused",
                                    )
                                    return
                                }
                                val n = helloCount.incrementAndGet()
                                val ackMsg = com.yueguard.android.net.HelloAckMessage(
                                    serverTime = Instant.ofEpochMilli(System.currentTimeMillis()).toString(),
                                    enabledCapabilities = listOf("core.presence.v1", "app_usage.v1"),
                                    config = com.yueguard.android.net.ProtocolConfig(batchFlushIntervalSec = 1),
                                    policyUpToDate = true,
                                    policyBundle = null,
                                )
                                webSocket.send(
                                    com.yueguard.android.net.YueGuardJson.encodeToString(
                                        com.yueguard.android.net.HelloAckMessage.serializer(),
                                        ackMsg,
                                    )
                                )
                                if (n >= 2) {
                                    resumedHelloAckLatch.countDown()
                                }
                            }
                            "telemetry_batch" -> {
                                if (serverPaused.get()) {
                                    wsTelemetryWhilePaused.incrementAndGet()
                                }
                                val batch = com.yueguard.android.net.YueGuardJson.decodeFromString(
                                    com.yueguard.android.net.TelemetryBatchWsMessage.serializer(),
                                    text,
                                )
                                if (batch.events.any { it.eventType == "offline_unlock_redeemed" }) {
                                    offlineUnlockDeliveredLatch.countDown()
                                }
                                webSocket.send(
                                    com.yueguard.android.net.YueGuardJson.encodeToString(
                                        com.yueguard.android.net.TelemetryAckMessage.serializer(),
                                        com.yueguard.android.net.TelemetryAckMessage(
                                            batchId = batch.batchId,
                                            accepted = batch.events.size,
                                            deduplicated = 0,
                                        ),
                                    )
                                )
                            }
                        }
                    }

                    override fun onClosing(webSocket: okhttp3.WebSocket, code: Int, reason: String) {
                        webSocket.close(code, reason)
                    }
                }

                testServer.dispatcher = object : okhttp3.mockwebserver.Dispatcher() {
                    override fun dispatch(request: okhttp3.mockwebserver.RecordedRequest): MockResponse {
                        val path = request.path.orEmpty()
                        return when {
                            path.startsWith("/api/v1/ws/device") ->
                                MockResponse().withWebSocketUpgrade(wsListener)
                            path.endsWith("/telemetry") -> {
                                if (serverPaused.get()) {
                                    httpTelemetryWhilePaused.incrementAndGet()
                                }
                                val batch = com.yueguard.android.net.YueGuardJson.decodeFromString(
                                    com.yueguard.android.net.TelemetryBatchRequest.serializer(),
                                    request.body.readUtf8(),
                                )
                                if (batch.events.any { it.eventType == "offline_unlock_redeemed" }) {
                                    offlineUnlockDeliveredLatch.countDown()
                                }
                                MockResponse().setResponseCode(200).setBody(
                                    """{"batch_id":"${batch.batchId}","accepted":${batch.events.size},"deduplicated":0}"""
                                )
                            }
                            else -> MockResponse().setResponseCode(200).setBody("{}")
                        }
                    }
                }
                testServer.start(java.net.InetAddress.getByName("127.0.0.1"), 0)

                try {
                    val store = LocalStore(trialDir).apply {
                        saveCredentials(
                            CredentialsFile(
                                paired = true,
                                deviceId = "dev_it8_paused_flush",
                                groupId = "grp_1",
                                deviceName = "Pixel Paused Flush",
                                deviceToken = "ygd_tok_it8_flush",
                                offlineUnlockSecret = testSecret,
                            )
                        )
                        savePolicyBundle(PolicyBundle(deviceId = "dev_it8_paused_flush", policyVersion = 1))
                    }
                    val baseUrl = "http://127.0.0.1:${testServer.port}"
                    val client = YueGuardClient({ baseUrl }, trialGate)
                    val clock = MutableGuardClock(wallOffsetMs = 0L)
                    val coord = GuardCoordinator(
                        localStore = store,
                        networkGate = trialGate,
                        client = client,
                        serverUrlProvider = { baseUrl },
                        scope = workerScope,
                        clock = clock,
                    )

                    try {
                        // 1. Connect WS configuring batchFlushIntervalSec = 1
                        assertTrue("Initial WS connect failed", coord.connectDeviceWs())
                        assertEquals(1, coord.protocolConfig.batchFlushIntervalSec)

                        // 2. Pause for 60s + Close 4005
                        serverPaused.set(true)
                        val resumeAtMs = System.currentTimeMillis() + 60_000L
                        val ws1 = requireNotNull(firstServerWs.get())
                        ws1.send(
                            com.yueguard.android.net.YueGuardJson.encodeToString(
                                com.yueguard.android.net.ControlCommandMessage.serializer(),
                                com.yueguard.android.net.ControlCommandMessage(
                                    commandId = "cmd_pause_flush",
                                    moduleId = "core",
                                    commandType = "pause",
                                    payload = buildJsonObject {
                                        put("duration_sec", 60)
                                        put("reason", "paused_flush_suppression_test")
                                        put("resume_at", Instant.ofEpochMilli(resumeAtMs).toString())
                                    },
                                ),
                            )
                        )
                        ws1.close(com.yueguard.android.net.WsCloseCodes.MONITORING_PAUSED, "monitoring_paused")

                        val pausedDeadline = System.currentTimeMillis() + 2_000L
                        while (System.currentTimeMillis() < pausedDeadline &&
                            (coord.uiState.value.presenceState != PresenceStates.PAUSED || coord.uiState.value.wsConnected)
                        ) {
                            kotlinx.coroutines.delay(5L)
                        }
                        assertEquals(PresenceStates.PAUSED, coord.uiState.value.presenceState)
                        assertEquals("flushJob MUST be cancelled/null when paused", null, flushJobField.get(coord))

                        // 3. Enqueue offline unlock while PAUSED -> dwell 1.3s (> batchFlushIntervalSec = 1s)
                        val code = OfflineUnlockVerifier.generateCode(
                            testSecret,
                            "dev_it8_paused_flush",
                            15,
                            clock.nowUtcMs(),
                        )
                        assertTrue(coord.redeemOfflineUnlockCode(code.code, "*") is OfflineUnlockResult.Success)
                        assertEquals(1, coord.outboxSize())
                        assertEquals(
                            "armBatchFlushTimerIfNeededLocked MUST NOT arm flushJob while PAUSED!",
                            null,
                            flushJobField.get(coord),
                        )

                        kotlinx.coroutines.delay(1_300L)
                        assertEquals(
                            "Zero HTTP /telemetry requests may fire during PAUSED despite batchFlushIntervalSec=1!",
                            0,
                            httpTelemetryWhilePaused.get(),
                        )
                        assertEquals(0, wsTelemetryWhilePaused.get())
                        assertEquals("Queued offline unlock must remain in outbox while PAUSED", 1, coord.outboxSize())

                        // 4. Calling startIfPaired() while server is STILL paused (4005) MUST NOT flush HTTP telemetry!
                        coord.startIfPaired()
                        assertTrue(
                            "Expected startIfPaired() dial to receive 4005 while still paused",
                            stillPaused4005Latch.await(2, java.util.concurrent.TimeUnit.SECONDS),
                        )
                        kotlinx.coroutines.delay(250L)
                        assertEquals(PresenceStates.PAUSED, coord.uiState.value.presenceState)
                        assertEquals(
                            "launchWakeSync() MUST NOT flush HTTP /telemetry while still PAUSED after 4005!",
                            0,
                            httpTelemetryWhilePaused.get(),
                        )
                        assertEquals(1, coord.outboxSize())

                        // 5. Resume via hello_ack -> queued outbox MUST drain immediately!
                        serverPaused.set(false)
                        coord.startIfPaired()
                        assertTrue(
                            "Expected resumed hello_ack after server unpaused",
                            resumedHelloAckLatch.await(3, java.util.concurrent.TimeUnit.SECONDS),
                        )
                        assertTrue(
                            "Queued offline_unlock_redeemed MUST drain immediately upon hello_ack resume!",
                            offlineUnlockDeliveredLatch.await(3, java.util.concurrent.TimeUnit.SECONDS),
                        )
                        val drainDeadline = System.currentTimeMillis() + 2_000L
                        while (System.currentTimeMillis() < drainDeadline &&
                            (coord.outboxSize() > 0 || coord.uiState.value.presenceState != PresenceStates.ACTIVE)
                        ) {
                            kotlinx.coroutines.delay(10L)
                        }
                        assertEquals(PresenceStates.ACTIVE, coord.uiState.value.presenceState)
                        assertTrue(coord.uiState.value.wsConnected)
                        assertEquals("Outbox MUST be empty immediately after resume", 0, coord.outboxSize())
                    } finally {
                        coord.shutdown()
                    }
                } finally {
                    workerScope.coroutineContext[kotlinx.coroutines.Job]?.cancel()
                    trialGate.close()
                    testServer.shutdown()
                    trialDir.deleteRecursively()
                }
            }
        }
    }

    @Test
    fun unpairWithPinFailsClosedInStandbySilentAndOnInvalidPinWithoutWipingState() = runTest {
        val bundle = PolicyBundle(
            deviceId = "dev_test_001",
            policyVersion = 3,
            policyHash = "hash_v3",
            guardianPinHash = fastPinHash,
            rules = listOf(
                PolicyRule(
                    id = "r_blk",
                    ruleId = "r_blk",
                    moduleId = MODULE_ID_APP_USAGE,
                    ruleType = RuleTypes.BLOCKLIST,
                    enabled = true,
                    payload = buildJsonObject {
                        put("package_id", "com.blocked.game")
                        put("action", "hard_block")
                    },
                )
            ),
        )
        val store = seedPairedStore(bundle)
        val client = YueGuardClient({ server.url("/").toString().trimEnd('/') }, gate)
        val coord = GuardCoordinator(
            localStore = store,
            networkGate = gate,
            client = client,
            serverUrlProvider = { server.url("/").toString().trimEnd('/') },
            scope = this,
            clock = VirtualGuardClock(this),
        )
        try {
            // 1. Enter STANDBY_SILENT -> unpairWithPin MUST throw StandbyNetworkBlockedException,
            //    emit 0 HTTP calls, and preserve paired credentials & policyBundle intact (G2-2)!
            gate.enterStandbySilent()
            try {
                coord.unpairWithPin("000000")
                fail("Expected StandbyNetworkBlockedException when calling unpairWithPin in STANDBY_SILENT")
            } catch (_: StandbyNetworkBlockedException) {
                // expected fail-closed rejection
            }
            assertEquals("Expected 0 HTTP calls during STANDBY_SILENT unpair attempt", 0, server.requestCount)
            assertTrue("Credentials MUST remain paired after rejected standby unpair", store.loadCredentials().paired)
            assertEquals("Policy bundle MUST remain intact after rejected standby unpair", 3L, store.loadPolicyBundle().policyVersion)
            assertTrue(coord.uiState.value.paired)

            // 2. Wake to ACTIVE_ONLINE -> server 401 INVALID_PIN MUST also keep device paired & guarded!
            gate.wakeToActive()
            server.enqueue(
                MockResponse()
                    .setResponseCode(401)
                    .setHeader("Content-Type", "application/json")
                    .setBody("""{"error":{"code":"INVALID_PIN","message":"invalid PIN"},"attempts_remaining":2}""")
            )
            try {
                coord.unpairWithPin("000000")
                fail("Expected ApiException(401) on invalid PIN")
            } catch (api: com.yueguard.android.net.ApiException) {
                assertEquals(401, api.statusCode)
                assertEquals("INVALID_PIN", api.errorCode)
            }
            assertTrue("Credentials MUST remain paired after 401 INVALID_PIN", store.loadCredentials().paired)
            assertEquals(1, store.loadUsageState().pinFailedAttempts)
        } finally {
            coord.shutdown()
        }
    }

    @Test
    fun reconcileStartupStateAcrossLocalMidnightCreditsPostMidnightSliceOnDay2() = runTest {
        // Crash session started on 2026-06-15 23:55:00 UTC (Day 1); process restarts on 2026-06-16 00:05:00 UTC (Day 2).
        val day1StartMs = Instant.parse("2026-06-15T23:55:00Z").toEpochMilli()
        val day2RestartMs = Instant.parse("2026-06-16T00:05:00Z").toEpochMilli()

        val bundle = PolicyBundle(
            deviceId = "dev_test_001",
            policyVersion = 2,
            rules = listOf(
                PolicyRule(
                    id = "r_dq_600",
                    ruleId = "r_dq_600",
                    moduleId = MODULE_ID_APP_USAGE,
                    ruleType = RuleTypes.DAILY_QUOTA,
                    enabled = true,
                    payload = buildJsonObject {
                        put("package_id", "com.midnight.crash")
                        put("weekday_limit_sec", 600)
                        put("weekend_limit_sec", 600)
                        put("action", "hard_block")
                    },
                )
            ),
        )
        val store = seedPairedStore(bundle)
        store.saveUsageState(
            UsageStateFile(
                localDate = "2026-06-15",
                timezoneOffsetMin = 0,
                dailyAppUsedMs = mapOf("com.midnight.crash" to 500_000L),
                dailyCategoryUsedMs = mapOf("games" to 500_000L),
                dailyGlobalUsedMs = 500_000L,
                activeSession = ActiveSessionRecord(
                    sessionId = "sess_crash_mid",
                    packageId = "com.midnight.crash",
                    displayName = "MidnightCrash",
                    category = "games",
                    startedAtUtcMs = day1StartMs,
                    startedMonoMs = 1_000L,
                    accumulatedMs = 0L,
                    timezoneOffsetMin = 0,
                ),
            )
        )
        store.saveRuntimeMarker(
            RuntimeMarkerFile(
                cleanExit = false,
                pid = 4242L,
                startedAt = "2026-06-15T23:50:00Z",
                lastSeenAt = "2026-06-15T23:59:00Z",
                wasStandby = false,
            )
        )

        val client = YueGuardClient({ server.url("/").toString().trimEnd('/') }, gate)
        val coord = GuardCoordinator(
            localStore = store,
            networkGate = gate,
            client = client,
            serverUrlProvider = { server.url("/").toString().trimEnd('/') },
            scope = this,
            clock = VirtualGuardClock(this, baseUtcMs = day2RestartMs, tzMin = 0),
        )
        try {
            val reconciled = store.loadUsageState()
            assertEquals("2026-06-16", reconciled.localDate)
            assertEquals(null, reconciled.activeSession)
            // Post-midnight slice (00:00:00..00:05:00 = 300_000ms) MUST be credited to Day 2 (NOT wiped to 0)!
            assertEquals(300_000L, reconciled.dailyAppUsedMs["com.midnight.crash"])
            assertEquals(300_000L, reconciled.dailyCategoryUsedMs["games"])
            assertEquals(300_000L, reconciled.dailyGlobalUsedMs)

            // Evaluating com.midnight.crash on Day 2 sees 300s remaining (out of 600s limit)!
            val evalRes = coord.onForegroundAppChanged("com.midnight.crash", "MidnightCrash", "games")
            assertNotNull(evalRes)
            assertEquals(Decision.ALLOW, evalRes!!.decision)
            assertEquals(300L, evalRes.remainingSec)
        } finally {
            coord.shutdown()
        }
    }

    @Test
    fun onlinePinFailuresMirrorIntoLocalLockoutPreventingStandbyBypass() = runTest {
        val bundle = PolicyBundle(
            deviceId = "dev_test_001",
            policyVersion = 2,
            guardianPinHash = fastPinHash,
        )
        val store = seedPairedStore(bundle)
        val client = YueGuardClient({ server.url("/").toString().trimEnd('/') }, gate)
        val coord = GuardCoordinator(
            localStore = store,
            networkGate = gate,
            client = client,
            serverUrlProvider = { server.url("/").toString().trimEnd('/') },
            scope = this,
            clock = VirtualGuardClock(this),
        )
        try {
            // 2 online 401 INVALID_PIN failures (attempts_remaining = 2, then 1)
            server.enqueue(
                MockResponse()
                    .setResponseCode(401)
                    .setHeader("Content-Type", "application/json")
                    .setBody("""{"error":{"code":"INVALID_PIN","message":"invalid PIN"},"attempts_remaining":2}""")
            )
            server.enqueue(
                MockResponse()
                    .setResponseCode(401)
                    .setHeader("Content-Type", "application/json")
                    .setBody("""{"error":{"code":"INVALID_PIN","message":"invalid PIN"},"attempts_remaining":1}""")
            )
            val r1 = coord.verifyGuardianPin("000000")
            assertTrue(r1 is PinVerifyUiResult.Invalid && r1.attemptsRemaining == 2)
            val r2 = coord.verifyGuardianPin("000000")
            assertTrue(r2 is PinVerifyUiResult.Invalid && r2.attemptsRemaining == 1)
            assertEquals(2, store.loadUsageState().pinFailedAttempts)

            // Enter STANDBY_SILENT -> 3rd wrong PIN offline MUST lock immediately for 30s (NOT reset to 3 attempts)!
            gate.enterStandbySilent()
            val r3 = coord.verifyGuardianPin("000000")
            assertTrue("Expected immediate 30s lockout on 3rd failure offline, got $r3", r3 is PinVerifyUiResult.Locked && r3.retryAfterSec == 30L)
            assertEquals("Zero network calls allowed in STANDBY_SILENT", 2, server.requestCount)
        } finally {
            coord.shutdown()
        }
    }

    @Test
    fun checkpointActiveSessionPersistsElapsedWithoutDoubleCountingOrStoppingTracking() = runTest {
        val store = seedPairedStore(PolicyBundle(deviceId = "dev_test_001", policyVersion = 1))
        val client = YueGuardClient({ server.url("/").toString().trimEnd('/') }, gate)
        var nowUtcMs = 1_735_689_600_000L
        var nowMonoMs = 10_000L
        val clock = object : GuardClock {
            override fun nowUtcMs(): Long = nowUtcMs
            override fun monotonicElapsedMs(): Long = nowMonoMs
            override fun timezoneOffsetMin(): Int = 0
        }
        val coord = GuardCoordinator(
            localStore = store,
            networkGate = gate,
            client = client,
            serverUrlProvider = { server.url("/").toString().trimEnd('/') },
            scope = this,
            clock = clock,
            permissionChecker = {
                com.yueguard.android.net.DevicePermissions(
                    usageStats = true,
                    overlay = true,
                    accessibility = true,
                )
            },
        )
        try {
            coord.onForegroundAppChanged("com.video.app", "Video", "video")
            nowUtcMs += 30_000L
            nowMonoMs += 30_000L

            coord.checkpointActiveSession("task_removed")

            val afterCheckpoint = store.loadUsageState()
            assertEquals(30_000L, afterCheckpoint.dailyAppUsedMs["com.video.app"])
            assertEquals("com.video.app", afterCheckpoint.activeSession?.packageId)
            assertEquals(nowUtcMs, afterCheckpoint.activeSession?.startedAtUtcMs)
            assertEquals(0L, afterCheckpoint.activeSession?.accumulatedMs)
            val firstSessionId = store.loadOutbox().events.single().payload["session_id"]?.toString()

            // Advance another 20s and switch apps -> total MUST be 50s (no double-counting!) with a new sessionId
            nowUtcMs += 20_000L
            nowMonoMs += 20_000L
            coord.onForegroundAppChanged("com.other.app", "Other", "other")

            val afterSwitch = store.loadUsageState()
            assertEquals(50_000L, afterSwitch.dailyAppUsedMs["com.video.app"])
            val sessionEvents = store.loadOutbox().events.filter { it.eventType == "usage_session_recorded" }
            assertEquals(2, sessionEvents.size)
            assertTrue(sessionEvents[1].payload["session_id"]?.toString() != firstSessionId)
        } finally {
            coord.shutdown()
        }
    }

    @Test
    fun onBlockFallbackRunsWhenAccessibilityServiceInactive() = runTest {
        val bundle = PolicyBundle(
            deviceId = "dev_test_001",
            policyVersion = 2,
            rules = listOf(
                com.yueguard.android.net.PolicyRule(
                    id = "r_block",
                    ruleId = "r_block",
                    moduleId = MODULE_ID_APP_USAGE,
                    ruleType = "blocklist",
                    enabled = true,
                    priority = 100,
                    payload = buildJsonObject {
                        put("target", buildJsonObject {
                            put("type", "package")
                            put("value", "com.blocked.game")
                        })
                        put("action", "hard_block")
                    },
                )
            ),
        )
        val store = seedPairedStore(bundle)
        val client = YueGuardClient({ server.url("/").toString().trimEnd('/') }, gate)
        var fallbackPkg: String? = null
        val coord = GuardCoordinator(
            localStore = store,
            networkGate = gate,
            client = client,
            serverUrlProvider = { server.url("/").toString().trimEnd('/') },
            scope = this,
            clock = VirtualGuardClock(this),
            onBlockFallback = { pkg, _, _ -> fallbackPkg = pkg },
        )
        try {
            coord.onForegroundAppChanged("com.blocked.game", "Game", "games")
            assertEquals("com.blocked.game", fallbackPkg)
        } finally {
            coord.shutdown()
        }
    }
}


