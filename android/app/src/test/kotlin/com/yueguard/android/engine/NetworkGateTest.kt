package com.yueguard.android.engine

import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import okhttp3.Request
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

class NetworkGateTest {

    private lateinit var server: MockWebServer
    private lateinit var gate: NetworkGate

    @Before
    fun setUp() {
        server = MockWebServer()
        server.start()
        gate = NetworkGate()
    }

    @After
    fun tearDown() {
        gate.close()
        server.shutdown()
    }

    @Test
    fun activeOnlineAllowsHttpAndIncrementsCounter() {
        assertEquals(GateState.ACTIVE_ONLINE, gate.state)
        assertTrue(gate.activeJob.isActive)
        assertTrue(gate.onlineJob.isActive)

        server.enqueue(MockResponse().setResponseCode(200).setBody("""{"ok":true}"""))
        val req = Request.Builder().url(server.url("/healthz")).get().build()
        gate.executeHttp(req).use { resp ->
            assertEquals(200, resp.code)
        }

        assertEquals(1L, gate.networkRequestsSent)
        assertEquals(0L, gate.standbyBlockedAttempts)
        assertEquals(1, server.requestCount)
    }

    @Test
    fun preStandbyFlushCancelsOnlineJobBlocksDialAndAllowsPreStandbyFrameOnly() {
        val onlineBefore = gate.onlineJob
        val activeBefore = gate.activeJob

        assertEquals(GateState.PRE_STANDBY_FLUSH, gate.beginPreStandbyFlush())
        assertEquals(GateState.PRE_STANDBY_FLUSH, gate.state)
        assertFalse(onlineBefore.isActive)
        assertTrue(activeBefore.isActive)

        // Normal WS frame blocked during PRE_STANDBY_FLUSH
        try {
            gate.allowWsFrame(allowPreStandby = false)
            fail("Expected StandbyNetworkBlockedException")
        } catch (_: StandbyNetworkBlockedException) {
        }
        assertEquals(0L, gate.wsFramesSent)

        // Pre-standby WS frame explicitly permitted
        gate.allowWsFrame(allowPreStandby = true)
        assertEquals(1L, gate.wsFramesSent)

        // WS dial blocked during PRE_STANDBY_FLUSH WITHOUT inflating standbyBlockedAttempts
        val req = Request.Builder().url(server.url("/api/v1/ws/device")).build()
        try {
            gate.dialWebSocket(req, object : WebSocketListener() {})
            fail("Expected StandbyNetworkBlockedException on WS dial during PRE_STANDBY_FLUSH")
        } catch (_: StandbyNetworkBlockedException) {
        }
        assertEquals(0L, gate.standbyBlockedAttempts)
        assertEquals(0, server.requestCount)
    }

    @Test
    fun standbySilentBlocksAllOutboundIoWithZeroRealPackets() {
        val activeBefore = gate.activeJob
        val onlineBefore = gate.onlineJob

        gate.enterStandbySilent()
        assertEquals(GateState.STANDBY_SILENT, gate.state)
        assertFalse(activeBefore.isActive)
        assertFalse(onlineBefore.isActive)

        val httpReq = Request.Builder().url(server.url("/api/v1/devices/d1/telemetry")).get().build()
        try {
            gate.executeHttp(httpReq)
            fail("Expected StandbyNetworkBlockedException")
        } catch (_: StandbyNetworkBlockedException) {
        }

        // Even allowPreStandby=true is blocked in STANDBY_SILENT
        try {
            gate.executeHttp(httpReq, allowPreStandby = true)
            fail("Expected StandbyNetworkBlockedException")
        } catch (_: StandbyNetworkBlockedException) {
        }

        // Direct httpClient call is ALSO blocked by interceptor
        try {
            gate.httpClient.newCall(httpReq).execute()
            fail("Expected StandbyNetworkBlockedException from direct httpClient")
        } catch (_: StandbyNetworkBlockedException) {
        }

        // WS dial blocked
        try {
            gate.dialWebSocket(httpReq, object : WebSocketListener() {})
            fail("Expected StandbyNetworkBlockedException on dial")
        } catch (_: StandbyNetworkBlockedException) {
        }

        // WS frame blocked
        try {
            gate.allowWsFrame(allowPreStandby = true)
            fail("Expected StandbyNetworkBlockedException on WS frame")
        } catch (_: StandbyNetworkBlockedException) {
        }

        assertEquals(0, server.requestCount)
        assertEquals(0L, gate.networkRequestsSent)
        assertEquals(0L, gate.wsFramesSent)
        assertEquals(5L, gate.standbyBlockedAttempts)
    }

    @Test
    fun wakeToActiveRestoresFreshJobsAndPermitsTrafficAgain() {
        gate.enterStandbySilent()
        assertEquals(GateState.STANDBY_SILENT, gate.state)

        gate.wakeToActive()
        assertEquals(GateState.ACTIVE_ONLINE, gate.state)
        assertTrue(gate.activeJob.isActive)
        assertTrue(gate.onlineJob.isActive)

        server.enqueue(MockResponse().setResponseCode(200).setBody("ok"))
        val req = Request.Builder().url(server.url("/ping")).get().build()
        gate.executeHttp(req).use { resp ->
            assertEquals(200, resp.code)
        }
        assertEquals(1, server.requestCount)
        assertEquals(1L, gate.networkRequestsSent)
    }

    @Test
    fun concurrentStandbyTransitionsRemainRaceSafe() {
        val threads = 8
        val pool = Executors.newFixedThreadPool(threads)
        val latch = CountDownLatch(threads)
        val blockedCount = AtomicInteger(0)
        val successCount = AtomicInteger(0)

        repeat(20) {
            server.enqueue(MockResponse().setResponseCode(200).setBody("ok"))
        }

        gate.enterStandbySilent()
        for (i in 0 until threads) {
            pool.submit {
                try {
                    val req = Request.Builder().url(server.url("/c/$i")).get().build()
                    gate.executeHttp(req).use {
                        successCount.incrementAndGet()
                    }
                } catch (_: StandbyNetworkBlockedException) {
                    blockedCount.incrementAndGet()
                } finally {
                    latch.countDown()
                }
            }
        }
        assertTrue(latch.await(5, TimeUnit.SECONDS))
        pool.shutdownNow()

        assertEquals(threads, blockedCount.get())
        assertEquals(0, successCount.get())
        assertEquals(0, server.requestCount)
        assertEquals(threads.toLong(), gate.standbyBlockedAttempts)
    }
}
