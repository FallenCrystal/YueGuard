package com.yueguard.android.net

import com.yueguard.android.engine.NetworkGate
import com.yueguard.android.engine.RuleTypes
import com.yueguard.android.engine.StandbyNetworkBlockedException
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.put
import okhttp3.Response
import okhttp3.WebSocket
import okhttp3.WebSocketListener
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Test

class YueGuardClientAndWsTest {

    private lateinit var server: MockWebServer
    private lateinit var gate: NetworkGate
    private lateinit var client: YueGuardClient

    @Before
    fun setUp() {
        server = MockWebServer()
        server.start()
        gate = NetworkGate()
        client = YueGuardClient({ server.url("/").toString().trimEnd('/') }, gate)
    }

    @After
    fun tearDown() {
        gate.close()
        server.shutdown()
    }

    @Test
    fun restPairingLoginConditionalPolicy304RuleConflictSummaryAndUnlockWork(): Unit = runBlocking {
        // 1. Pairing
        server.enqueue(
            MockResponse().setResponseCode(201).setBody(
                """
                {
                  "device": {
                    "id": "dev_1",
                    "group_id": "grp_1",
                    "name": "Pixel 9",
                    "device_name": "Pixel 9",
                    "platform": "android",
                    "app_version": "1.0.0",
                    "presence_state": "ACTIVE",
                    "policy_version": 1,
                    "capabilities": ["core.presence.v1"],
                    "created_at": "2026-06-15T10:00:00Z"
                  },
                  "device_token": "ygd_abc123",
                  "offline_unlock_secret": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                  "policy_bundle": {
                    "device_id": "dev_1",
                    "policy_version": 1,
                    "policy_hash": "sha256:1111111111111111111111111111111111111111111111111111111111111111",
                    "updated_at": "2026-06-15T10:00:00Z",
                    "rules": [],
                    "active_grants": [],
                    "extension_configs": {}
                  }
                }
                """.trimIndent()
            )
        )
        val paired = client.pairDevice("YUE-1234-56", "Pixel 9")
        assertEquals("dev_1", paired.device.id)
        assertEquals("ygd_abc123", paired.deviceToken)
        val reqPair = server.takeRequest()
        assertEquals("/api/v1/devices/pair", reqPair.path)

        // 2. Conditional GET /policy -> 200 with double-quoted ETag, then 304 Not Modified!
        val policyHash = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        server.enqueue(
            MockResponse()
                .setResponseCode(200)
                .addHeader("ETag", "\"$policyHash\"")
                .setBody(
                    """
                    {
                      "device_id": "dev_1",
                      "policy_version": 2,
                      "policy_hash": "$policyHash",
                      "updated_at": "2026-06-15T10:01:00Z",
                      "rules": [],
                      "active_grants": [],
                      "extension_configs": {}
                    }
                    """.trimIndent()
                )
        )
        val p1 = client.getPolicy("ygd_abc123", "dev_1", isDeviceToken = true)
        assertTrue(p1 is PolicyFetchResult.Updated)
        assertEquals(2L, (p1 as PolicyFetchResult.Updated).bundle.policyVersion)
        assertEquals("\"$policyHash\"", p1.etag)
        server.takeRequest()

        server.enqueue(MockResponse().setResponseCode(304))
        val p2 = client.getPolicy("ygd_abc123", "dev_1", isDeviceToken = true, ifNoneMatchHashOrEtag = policyHash)
        assertTrue(p2 is PolicyFetchResult.NotModified)
        val req304 = server.takeRequest()
        assertEquals("\"$policyHash\"", req304.getHeader("If-None-Match"))

        // 3. Error envelope 409 CONFLICT decoding
        server.enqueue(
            MockResponse().setResponseCode(409).setBody(
                """{"error":{"code":"CONFLICT","message":"conflicting app_block and whitelist"}}"""
            )
        )
        try {
            client.createPolicyRule(
                accessToken = "jwt.tok.sig",
                deviceId = "dev_1",
                request = CreatePolicyRuleRequest(
                    ruleType = RuleTypes.WHITELIST,
                    payload = buildJsonObject { put("package_id", "com.game.a") },
                ),
            )
            fail("Expected ApiException 409")
        } catch (api: ApiException) {
            assertEquals(409, api.statusCode)
            assertEquals("CONFLICT", api.errorCode)
        }
        server.takeRequest()

        // 4. Usage Summary parsing
        server.enqueue(
            MockResponse().setResponseCode(200).setBody(
                """
                {
                  "period": "daily",
                  "date": "2026-06-15",
                  "start_date": "2026-06-15",
                  "end_date": "2026-06-15",
                  "total_duration_ms": 3600000,
                  "prior_period_duration_ms": 1800000,
                  "delta_ms": 1800000,
                  "daily_average_ms": 3600000,
                  "hourly_ms": [0,0,0,0,0,0,0,0,0,0,1800000,1800000,0,0,0,0,0,0,0,0,0,0,0,0],
                  "daily_breakdown": [{"date":"2026-06-15","duration_ms":3600000}],
                  "by_app": [{"package_id":"com.game.a","display_name":"Game A","category":"games","duration_ms":3600000,"launch_count":2,"daily_limit_sec":3600,"utilization_pct":100.0}],
                  "by_category": [{"category":"games","duration_ms":3600000,"share_pct":100.0}]
                }
                """.trimIndent()
            )
        )
        val summary = client.getUsageSummary("jwt.tok.sig", "dev_1", period = "daily")
        assertEquals(3_600_000L, summary.totalDurationMs)
        assertEquals(24, summary.hourlyMs.size)
        assertEquals(1, summary.byApp.size)
        assertEquals(3600L, summary.byApp.first().dailyLimitSec)
        server.takeRequest()
        Unit
    }

    @Test
    fun guardedRestCallsBlockedSynchronouslyInStandbySilentWithZeroServerRequests(): Unit = runBlocking {
        gate.enterStandbySilent()
        try {
            client.getPolicy("ygd_tok", "dev_1", isDeviceToken = true)
            fail("Expected StandbyNetworkBlockedException")
        } catch (_: StandbyNetworkBlockedException) {
        }
        assertEquals(0, server.requestCount)
        assertEquals(1L, gate.standbyBlockedAttempts)
    }

    @Test
    fun deviceWsSessionCompletesHelloPolicyUpdateTelemetryAnd4001StandbyClose(): Unit = runBlocking {
        val serverReceivedTypes = CopyOnWriteArrayList<String>()
        val serverObservedCloseCode = AtomicInteger(0)
        val closeLatch = CountDownLatch(1)
        val policyUpdateReceived = CountDownLatch(1)

        server.enqueue(
            MockResponse().withWebSocketUpgrade(object : WebSocketListener() {
                override fun onMessage(webSocket: WebSocket, text: String) {
                    val obj = YueGuardJson.parseToJsonElement(text) as JsonObject
                    val type = (obj["type"] as JsonPrimitive).contentOrNull.orEmpty()
                    serverReceivedTypes.add(type)
                    when (type) {
                        "hello" -> {
                            webSocket.send(
                                """
                                {
                                  "type": "hello_ack",
                                  "server_time": "2026-06-15T12:00:00Z",
                                  "clock_skew_ms": 0,
                                  "enabled_capabilities": ["core.presence.v1"],
                                  "config": {
                                    "heartbeat_interval_sec": 60,
                                    "heartbeat_timeout_sec": 135,
                                    "grace_window_sec": 10,
                                    "batch_flush_interval_sec": 300,
                                    "batch_max_events": 20,
                                    "standby_debounce_ms": 2000,
                                    "standby_flush_timeout_ms": 2000
                                  },
                                  "policy_up_to_date": true,
                                  "policy_bundle": null
                                }
                                """.trimIndent()
                            )
                            webSocket.send(
                                """
                                {
                                  "type": "policy_update",
                                  "policy_bundle": {
                                    "device_id": "dev_1",
                                    "policy_version": 5,
                                    "policy_hash": "sha256:bbbb",
                                    "updated_at": "2026-06-15T12:00:01Z",
                                    "rules": [],
                                    "active_grants": [],
                                    "extension_configs": {}
                                  }
                                }
                                """.trimIndent()
                            )
                        }
                        "telemetry_batch" -> {
                            val bid = (obj["batch_id"] as JsonPrimitive).content
                            webSocket.send("""{"type":"telemetry_ack","batch_id":"$bid","accepted":1,"deduplicated":0}""")
                        }
                        "state_transition" -> {
                            val seq = (obj["state_seq"] as JsonPrimitive).content.toLong()
                            webSocket.send("""{"type":"standby_ack","state_seq":$seq,"standby_since":"2026-06-15T12:00:05Z"}""")
                        }
                    }
                }

                override fun onClosing(webSocket: WebSocket, code: Int, reason: String) {
                    serverObservedCloseCode.set(code)
                    webSocket.close(code, reason)
                    closeLatch.countDown()
                }
            })
        )

        var updatedVersion = 0L
        val session = DeviceWsSession(
            serverUrl = server.url("/").toString(),
            deviceToken = "ygd_test_tok",
            networkGate = gate,
            scope = this,
            callbacks = object : DeviceWsCallbacks {
                override fun onPolicyUpdate(session: DeviceWsSession, bundle: PolicyBundle) {
                    updatedVersion = bundle.policyVersion
                    policyUpdateReceived.countDown()
                }
                override fun onControlCommand(session: DeviceWsSession, command: ControlCommandMessage) {}
                override fun onSessionClosed(session: DeviceWsSession, closeCode: Int, httpStatus: Int?, cause: Throwable?) {}
            },
        )

        val ack = session.connectAndHello(
            HelloMessage(
                connectionId = session.connectionId,
                policyVersion = 4,
                timezoneOffsetMin = 480,
                deviceWallTime = "2026-06-15T12:00:00Z",
                monotonicUptimeMs = 5000L,
                permissions = DevicePermissions(true, true, true),
                lastExitInfo = LastExitInfo(reason = "user_requested", exitTs = "2026-06-15T11:50:00Z"),
            )
        )
        assertTrue(ack.policyUpToDate)
        assertEquals(60, ack.config.heartbeatIntervalSec)

        assertTrue(policyUpdateReceived.await(3, TimeUnit.SECONDS))
        assertEquals(5L, updatedVersion)
        session.sendPolicyAck(5L)

        val telAck = session.sendTelemetryBatchAndAwaitAck(
            batchId = "b_1",
            deviceWallTime = "2026-06-15T12:00:02Z",
            events = listOf(
                TelemetryEnvelope(
                    eventId = "evt_1",
                    deviceId = "dev_1",
                    moduleId = MODULE_ID_APP_USAGE,
                    eventType = "quota_warning",
                    occurredAt = "2026-06-15T12:00:02Z",
                    monotonicMs = 6000L,
                )
            ),
        )
        assertEquals("b_1", telAck.batchId)
        assertEquals(1, telAck.accepted)

        // Transition to PRE_STANDBY_FLUSH, send STANDBY -> receive standby_ack -> close 4001!
        gate.beginPreStandbyFlush()
        val standbyAck = session.sendStandbyTransitionAndAwaitAck(
            stateSeq = 1L,
            reason = "screen_off",
            clientTs = "2026-06-15T12:00:05Z",
        )
        assertEquals(1L, standbyAck?.stateSeq)

        session.closeForStandby()
        assertTrue(closeLatch.await(3, TimeUnit.SECONDS))
        assertEquals(WsCloseCodes.STANDBY_QUIESCE, serverObservedCloseCode.get())
        assertTrue(serverReceivedTypes.containsAll(listOf("hello", "policy_ack", "telemetry_batch", "state_transition")))
    }

    @Test
    fun wsReconnectSuppressionAndBackoffLogicMatchesGoSpec() {
        assertTrue(DeviceWsSession.shouldSuppressReconnect(WsCloseCodes.STANDBY_QUIESCE, null))
        assertTrue(DeviceWsSession.shouldSuppressReconnect(WsCloseCodes.SUPERSEDED_CONNECTION, null))
        assertTrue(DeviceWsSession.shouldSuppressReconnect(WsCloseCodes.DEVICE_UNPAIRED, null))
        assertTrue(DeviceWsSession.shouldSuppressReconnect(WsCloseCodes.AUTH_INVALID, null))
        assertTrue(DeviceWsSession.shouldSuppressReconnect(WsCloseCodes.MONITORING_PAUSED, null))
        assertTrue(DeviceWsSession.shouldSuppressReconnect(0, 401))
        assertFalse(DeviceWsSession.shouldSuppressReconnect(1006, null))
        assertFalse(DeviceWsSession.shouldSuppressReconnect(0, 503))

        // Attempt 0 targets rapid reconnect inside grace_window_sec / 2
        val d0Min = DeviceWsSession.computeReconnectDelayMs(attempt = 0, graceWindowSec = 10, rngDouble = 0.0)
        val d0Max = DeviceWsSession.computeReconnectDelayMs(attempt = 0, graceWindowSec = 10, rngDouble = 1.0)
        assertEquals(500L, d0Min)
        assertEquals(1000L, d0Max)

        // High attempts capped at 60s
        val dHigh = DeviceWsSession.computeReconnectDelayMs(attempt = 8, graceWindowSec = 10, rngDouble = 1.0)
        assertEquals(60_000L, dHigh)
    }

    @Test
    fun deviceWsSessionSendsClientTerminatingCleanly(): Unit = runBlocking {
        val termLatch = CountDownLatch(1)
        var capturedReason = ""
        server.enqueue(
            MockResponse().withWebSocketUpgrade(object : WebSocketListener() {
                override fun onMessage(webSocket: WebSocket, text: String) {
                    val obj = YueGuardJson.parseToJsonElement(text) as JsonObject
                    val type = (obj["type"] as JsonPrimitive).contentOrNull.orEmpty()
                    if (type == "hello") {
                        webSocket.send(
                            """
                            {
                              "type": "hello_ack",
                              "server_time": "2026-06-15T12:00:00Z",
                              "clock_skew_ms": 0,
                              "enabled_capabilities": ["core.presence.v1"],
                              "config": {
                                "heartbeat_interval_sec": 60,
                                "heartbeat_timeout_sec": 135,
                                "grace_window_sec": 10,
                                "batch_flush_interval_sec": 300,
                                "batch_max_events": 20,
                                "standby_debounce_ms": 2000,
                                "standby_flush_timeout_ms": 2000
                              },
                              "policy_up_to_date": true,
                              "policy_bundle": null
                            }
                            """.trimIndent()
                        )
                    } else if (type == "client_terminating") {
                        capturedReason = (obj["reason"] as JsonPrimitive).contentOrNull.orEmpty()
                        termLatch.countDown()
                    }
                }

                override fun onClosing(webSocket: WebSocket, code: Int, reason: String) {
                    webSocket.close(code, reason)
                }
            })
        )

        val session = DeviceWsSession(
            serverUrl = server.url("/").toString(),
            deviceToken = "ygd_test_tok",
            networkGate = gate,
            scope = this,
            callbacks = object : DeviceWsCallbacks {
                override fun onPolicyUpdate(session: DeviceWsSession, bundle: PolicyBundle) {}
                override fun onControlCommand(session: DeviceWsSession, command: ControlCommandMessage) {}
                override fun onSessionClosed(session: DeviceWsSession, closeCode: Int, httpStatus: Int?, cause: Throwable?) {}
            },
        )
        session.connectAndHello(
            HelloMessage(
                connectionId = session.connectionId,
                deviceWallTime = "2026-06-15T12:00:00Z",
            )
        )
        session.sendClientTerminating("task_removed", "2026-06-15T12:00:01Z")
        // Call closeNormal BEFORE awaiting termLatch to prove queued frame always flushes before teardown!
        session.closeNormal("task_removed")
        assertTrue(termLatch.await(3, TimeUnit.SECONDS))
        assertEquals("task_removed", capturedReason)
    }

    @Test
    fun deviceWsSessionSendClientTerminatingAndCloseFlushes10ConsecutiveTrials(): Unit = runBlocking {
        for (trial in 1..10) {
            val termLatch = CountDownLatch(1)
            val receivedReason = java.util.concurrent.atomic.AtomicReference("")
            server.enqueue(
                MockResponse().withWebSocketUpgrade(object : WebSocketListener() {
                    override fun onMessage(webSocket: WebSocket, text: String) {
                        val obj = YueGuardJson.parseToJsonElement(text) as JsonObject
                        val type = (obj["type"] as JsonPrimitive).contentOrNull.orEmpty()
                        if (type == "hello") {
                            webSocket.send(
                                """{"type":"hello_ack","server_time":"2026-06-15T12:00:00Z","clock_skew_ms":0,"enabled_capabilities":["core.presence.v1"],"config":{},"policy_up_to_date":true,"policy_bundle":null}"""
                            )
                        } else if (type == "client_terminating") {
                            receivedReason.set((obj["reason"] as JsonPrimitive).contentOrNull.orEmpty())
                            termLatch.countDown()
                            webSocket.close(1000, "ack")
                        }
                    }

                    override fun onClosing(webSocket: WebSocket, code: Int, reason: String) {
                        webSocket.close(code, reason)
                    }
                })
            )

            val session = DeviceWsSession(
                serverUrl = server.url("/").toString(),
                deviceToken = "ygd_test_tok",
                networkGate = gate,
                scope = this,
                callbacks = object : DeviceWsCallbacks {
                    override fun onPolicyUpdate(session: DeviceWsSession, bundle: PolicyBundle) {}
                    override fun onControlCommand(session: DeviceWsSession, command: ControlCommandMessage) {}
                    override fun onSessionClosed(session: DeviceWsSession, closeCode: Int, httpStatus: Int?, cause: Throwable?) {}
                },
            )
            session.connectAndHello(
                HelloMessage(
                    connectionId = session.connectionId,
                    deviceWallTime = "2026-06-15T12:00:00Z",
                )
            )
            if (trial % 2 == 0) {
                session.sendClientTerminatingAndClose("task_removed_$trial", "2026-06-15T12:00:01Z")
            } else {
                session.sendClientTerminating("task_removed_$trial", "2026-06-15T12:00:01Z")
                session.closeNormal("task_removed_$trial")
            }
            assertTrue("Trial $trial dropped client_terminating frame!", termLatch.await(3, TimeUnit.SECONDS))
            assertEquals("task_removed_$trial", receivedReason.get())
        }
    }

    @Test
    fun restUnlockRequestAndDecisionRoundTrip(): Unit = runBlocking {
        server.enqueue(
            MockResponse().setResponseCode(201).setBody(
                """
                {
                  "id": "req_1",
                  "device_id": "dev_1",
                  "group_id": "grp_1",
                  "package_id": "com.game.a",
                  "requested_sec": 900,
                  "reason": "almost finished level",
                  "status": "pending",
                  "expires_at": "2026-06-15T13:00:00Z",
                  "created_at": "2026-06-15T12:00:00Z",
                  "updated_at": "2026-06-15T12:00:00Z"
                }
                """.trimIndent()
            )
        )
        val created = client.createUnlockRequest("ygd_tok", "dev_1", "com.game.a", 900, "almost finished level")
        assertEquals("req_1", created.id)
        assertEquals("pending", created.status)
        server.takeRequest()

        server.enqueue(
            MockResponse().setResponseCode(200).setBody(
                """
                {
                  "unlock_request": {
                    "id": "req_1",
                    "device_id": "dev_1",
                    "group_id": "grp_1",
                    "package_id": "com.game.a",
                    "requested_sec": 900,
                    "status": "approved",
                    "granted_sec": 600,
                    "grant_id": "grt_1",
                    "expires_at": "2026-06-15T13:00:00Z",
                    "created_at": "2026-06-15T12:00:00Z",
                    "updated_at": "2026-06-15T12:01:00Z"
                  },
                  "grant": {
                    "id": "grt_1",
                    "grant_id": "grt_1",
                    "module_id": "app_usage",
                    "grant_type": "extra_time",
                    "duration_sec": 600,
                    "override_hard_block": false,
                    "expires_at": "2026-06-15T12:11:00Z",
                    "payload": {"package_id": "com.game.a"}
                  },
                  "policy_version": 6
                }
                """.trimIndent()
            )
        )
        val decided = client.decideUnlockRequest("jwt.tok.sig", "req_1", "approve", grantedSec = 600)
        assertEquals("approved", decided.unlockRequest.status)
        assertEquals("grt_1", decided.grant?.canonicalId)
        assertEquals(6L, decided.policyVersion)
        server.takeRequest()
        Unit
    }

    @Test
    fun deriveWsUrlHandlesHttpHttpsAndSubPathsCleanly() {
        assertEquals("ws://192.168.1.5:8080/api/v1/ws/device", deriveWsUrl("http://192.168.1.5:8080/", "/api/v1/ws/device"))
        assertEquals("wss://guard.example.com/sub/api/v1/ws/guardian", deriveWsUrl("https://guard.example.com/sub", "/api/v1/ws/guardian"))
    }

    @Test
    fun parseInstantUtcMsSupportsZuluAndNonZuluOffsets() {
        val utcMs = parseInstantUtcMs("2026-06-15T12:00:00Z")
        val plus8Ms = parseInstantUtcMs("2026-06-15T20:00:00+08:00")
        val minus5Ms = parseInstantUtcMs("2026-06-15T07:00:00-05:00")
        assertEquals(utcMs, plus8Ms)
        assertEquals(utcMs, minus5Ms)
        assertEquals(null, parseInstantUtcMs("   "))
        assertEquals(null, parseInstantUtcMs("not-a-timestamp"))
    }

    @Test
    fun deviceWsConnectAndHelloAbortsHelloAckImmediatelyOnPreStandbyFlushAndHttpRespectsCoroutineTimeout(): Unit = runBlocking {
        // Part 1: WebSocket opens & receives hello, never sends hello_ack -> beginPreStandbyFlush() MUST abort immediately!
        val helloArrived = CountDownLatch(1)
        server.enqueue(
            MockResponse().withWebSocketUpgrade(object : WebSocketListener() {
                override fun onMessage(webSocket: WebSocket, text: String) {
                    helloArrived.countDown()
                    // Intentionally withhold hello_ack to stall helloAckDeferred.await()
                }
            })
        )

        val session = DeviceWsSession(
            serverUrl = server.url("/").toString(),
            deviceToken = "ygd_test_tok",
            networkGate = gate,
            scope = this,
            callbacks = object : DeviceWsCallbacks {
                override fun onPolicyUpdate(session: DeviceWsSession, bundle: PolicyBundle) {}
                override fun onControlCommand(session: DeviceWsSession, command: ControlCommandMessage) {}
                override fun onSessionClosed(session: DeviceWsSession, closeCode: Int, httpStatus: Int?, cause: Throwable?) {}
            },
        )

        val connectStart = System.nanoTime()
        val triggerJob = launch(kotlinx.coroutines.Dispatchers.Default) {
            assertTrue("Expected server to receive hello", helloArrived.await(2, TimeUnit.SECONDS))
            gate.beginPreStandbyFlush()
        }
        try {
            session.connectAndHello(
                HelloMessage(
                    connectionId = session.connectionId,
                    deviceWallTime = "2026-06-15T12:00:00Z",
                ),
                timeoutMs = 5_000L,
            )
            fail("Expected StandbyNetworkBlockedException on beginPreStandbyFlush() during hello_ack wait")
        } catch (_: StandbyNetworkBlockedException) {
            // Expected!
        } finally {
            triggerJob.join()
        }
        val abortElapsedMs = (System.nanoTime() - connectStart) / 1_000_000L
        assertTrue("helloAckDeferred abort took ${abortElapsedMs}ms (must be <1000ms, NOT 5000ms!)", abortElapsedMs < 1000L)
        assertFalse("Session without hello_ack must NOT report isOpen=true", session.isOpen)

        // Part 2: Blackholed HTTP pre-standby flush MUST abort immediately when withTimeoutOrNull(300L) expires!
        gate.wakeToActive()
        gate.beginPreStandbyFlush()
        server.enqueue(MockResponse().setSocketPolicy(okhttp3.mockwebserver.SocketPolicy.NO_RESPONSE))

        val httpStart = System.nanoTime()
        val timedOutResult = kotlinx.coroutines.withTimeoutOrNull(300L) {
            client.sendTelemetryBatch(
                deviceToken = "ygd_test_tok",
                deviceId = "dev_1",
                batch = TelemetryBatchRequest(
                    batchId = "b_timeout",
                    deviceWallTime = "2026-06-15T12:00:00Z",
                    events = emptyList(),
                ),
                allowPreStandby = true,
            )
        }
        val httpElapsedMs = (System.nanoTime() - httpStart) / 1_000_000L
        assertEquals("Expected withTimeoutOrNull to return null on blackholed HTTP", null, timedOutResult)
        assertTrue(
            "Blackholed pre-standby HTTP call took ${httpElapsedMs}ms (must abort near 300ms, NOT 10000ms readTimeout!)",
            httpElapsedMs < 1500L,
        )
    }
}
