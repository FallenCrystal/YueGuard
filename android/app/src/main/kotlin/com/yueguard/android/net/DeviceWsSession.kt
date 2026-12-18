package com.yueguard.android.net

import com.yueguard.android.engine.GateState
import com.yueguard.android.engine.NetworkGate
import com.yueguard.android.engine.StandbyNetworkBlockedException
import java.io.IOException
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import kotlin.math.min
import kotlin.math.pow
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.serialization.KSerializer
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull
import okhttp3.Request
import okhttp3.Response
import okhttp3.WebSocket
import okhttp3.WebSocketListener

interface DeviceWsCallbacks {
    fun onPolicyUpdate(session: DeviceWsSession, bundle: PolicyBundle)
    fun onControlCommand(session: DeviceWsSession, command: ControlCommandMessage)
    fun onWsError(session: DeviceWsSession, error: WsErrorMessage) {}
    fun onSessionClosed(session: DeviceWsSession, closeCode: Int, httpStatus: Int?, cause: Throwable?)
}

/**
 * Production Device WebSocket session (`WS /api/v1/ws/device`) matching `backend/internal/agent/ws_client.go`:
 * - Flat JSON wire frames (NO outer wrapper)
 * - Unique `connection_id` fencing
 * - Separate `NetworkGate.wsClient` (`pingInterval=0`, `GatedSocketFactory`)
 * - Traffic-piggybacked adaptive single-shot heartbeat (zero periodic tickers!)
 * - Exact close code handling (`4001`–`4005` & HTTP `401` suppress reconnect)
 */
class DeviceWsSession(
    private val serverUrl: String,
    private val deviceToken: String,
    private val networkGate: NetworkGate,
    private val scope: CoroutineScope,
    private val callbacks: DeviceWsCallbacks,
    val connectionId: String = "conn_${UUID.randomUUID()}",
) {
    companion object {
        fun shouldSuppressReconnect(closeCode: Int, httpStatus: Int?): Boolean {
            if (httpStatus == 401) return true
            return closeCode in WsCloseCodes.STANDBY_QUIESCE..WsCloseCodes.MONITORING_PAUSED
        }

        /**
         * Grace-window-aware jittered exponential backoff matching `agent/ws_client.go:ComputeReconnectDelay`.
         */
        fun computeReconnectDelayMs(
            attempt: Int,
            graceWindowSec: Int,
            rngDouble: Double = Math.random(),
        ): Long {
            val clampedRng = rngDouble.coerceIn(0.0, 1.0)
            val jitter = 0.5 + 0.5 * clampedRng
            return if (attempt <= 0) {
                val baseMs = (graceWindowSec.toLong() * 250L).coerceIn(200L, 1000L)
                (baseMs * jitter).toLong().coerceAtLeast(100L)
            } else {
                val exp = min(attempt, 10)
                val baseSec = min(60.0, 2.0.pow(exp.toDouble()))
                (baseSec * jitter * 1000.0).toLong().coerceAtLeast(100L)
            }
        }
    }

    private val sendLock = Any()
    private val heartbeatLock = Any()

    @Volatile
    private var webSocket: WebSocket? = null

    private val openDeferred = CompletableDeferred<Unit>()
    private val helloAckDeferred = CompletableDeferred<HelloAckMessage>()
    private val closedDeferred = CompletableDeferred<Unit>()
    private val closedLatch = CountDownLatch(1)

    private val pendingTelemetryAcks = ConcurrentHashMap<String, CompletableDeferred<TelemetryAckMessage>>()
    private val pendingStandbyAcks = ConcurrentHashMap<Long, CompletableDeferred<StandbyAckMessage>>()

    private val receivedCloseCode = AtomicInteger(0)
    private val receivedHttpStatus = AtomicInteger(0)
    private val closedNotified = AtomicBoolean(false)
    private val pingSeq = AtomicLong(0)

    @Volatile
    private var heartbeatIntervalSec: Int = 60

    @Volatile
    private var helloAcked: Boolean = false

    private var heartbeatJob: Job? = null

    val isOpen: Boolean
        get() = openDeferred.isCompleted &&
            !openDeferred.isCancelled &&
            helloAcked &&
            !closedDeferred.isCompleted

    val closeCode: Int
        get() = receivedCloseCode.get()

    val lastHttpStatus: Int?
        get() = receivedHttpStatus.get().takeIf { it > 0 }

    suspend fun connectAndHello(
        hello: HelloMessage,
        timeoutMs: Long = 5_000L,
    ): HelloAckMessage {
        val wsUrl = deriveWsUrl(serverUrl, "/api/v1/ws/device")
        val request = Request.Builder()
            .url(wsUrl)
            .header("Authorization", "Bearer $deviceToken")
            .build()

        val snap = networkGate.snapshotStateAndJobs()
        val ws = networkGate.dialWebSocket(request, listener)
        webSocket = ws

        val cancelOnStandby: (Throwable?) -> Unit = {
            val blocked = StandbyNetworkBlockedException("WS connect/hello cancelled on standby")
            var aborted = false
            if (!openDeferred.isCompleted) {
                openDeferred.completeExceptionally(blocked)
                aborted = true
            }
            if (!helloAckDeferred.isCompleted) {
                helloAckDeferred.completeExceptionally(blocked)
                aborted = true
            }
            if (aborted) {
                helloAcked = false
                try {
                    ws.cancel()
                } catch (_: Exception) {
                }
                finishSession(receivedCloseCode.get(), lastHttpStatus, blocked)
            }
        }
        val onlineHandle = snap.onlineJob.invokeOnCompletion(cancelOnStandby)
        val activeHandle = snap.activeJob.invokeOnCompletion(cancelOnStandby)

        try {
            withTimeout(timeoutMs) {
                openDeferred.await()
            }
            sendFrame(HelloMessage.serializer(), hello, allowPreStandby = false)
            val ack = withTimeout(timeoutMs) {
                helloAckDeferred.await()
            }
            if (!closedDeferred.isCompleted) {
                helloAcked = true
            }
            if (ack.config.heartbeatIntervalSec > 0) {
                heartbeatIntervalSec = ack.config.heartbeatIntervalSec
            }
            resetAdaptiveHeartbeat()
            return ack
        } catch (t: Throwable) {
            cancelImmediately()
            throw t
        } finally {
            onlineHandle.dispose()
            activeHandle.dispose()
        }
    }

    fun updateHeartbeatIntervalSec(intervalSec: Int) {
        if (intervalSec > 0) {
            heartbeatIntervalSec = intervalSec
            resetAdaptiveHeartbeat()
        }
    }

    /**
     * Traffic-piggybacked adaptive single-shot heartbeat.
     * Any inbound or outbound WS frame resets this single timer; zero periodic polling loops.
     */
    fun resetAdaptiveHeartbeat() {
        synchronized(heartbeatLock) {
            heartbeatJob?.cancel()
            heartbeatJob = null
            if (closedDeferred.isCompleted || networkGate.state != GateState.ACTIVE_ONLINE) {
                return
            }
            val intervalMs = (heartbeatIntervalSec.coerceAtLeast(1) * 1000L)
            heartbeatJob = scope.launch {
                delay(intervalMs)
                if (closedDeferred.isCompleted || networkGate.state != GateState.ACTIVE_ONLINE) {
                    return@launch
                }
                try {
                    sendPing()
                } catch (_: Exception) {
                    // Socket failure or standby transition will be handled by listener/gate.
                }
            }
        }
    }

    fun stopHeartbeat() {
        synchronized(heartbeatLock) {
            heartbeatJob?.cancel()
            heartbeatJob = null
        }
    }

    @Throws(IOException::class)
    fun sendPing(): Long {
        val seq = pingSeq.incrementAndGet()
        sendFrame(PingMessage.serializer(), PingMessage(seq = seq), allowPreStandby = false)
        resetAdaptiveHeartbeat()
        return seq
    }

    @Throws(IOException::class)
    fun sendPolicyAck(policyVersion: Long) {
        sendFrame(PolicyAckMessage.serializer(), PolicyAckMessage(policyVersion = policyVersion), allowPreStandby = false)
        resetAdaptiveHeartbeat()
    }

    @Throws(IOException::class)
    fun sendClientTerminating(reason: String, clientTs: String) {
        stopHeartbeat()
        sendFrame(
            ClientTerminatingMessage.serializer(),
            ClientTerminatingMessage(reason = reason, clientTs = clientTs),
            allowPreStandby = true,
        )
    }

    suspend fun sendTelemetryBatchAndAwaitAck(
        batchId: String,
        deviceWallTime: String,
        events: List<TelemetryEnvelope>,
        timeoutMs: Long = 4_000L,
        allowPreStandby: Boolean = false,
    ): TelemetryAckMessage {
        val snap = networkGate.snapshotStateAndJobs()
        val deferred = CompletableDeferred<TelemetryAckMessage>()
        pendingTelemetryAcks[batchId] = deferred
        val boundJob = if (allowPreStandby) snap.activeJob else snap.onlineJob
        val standbyHandle = boundJob.invokeOnCompletion {
            if (!deferred.isCompleted) {
                deferred.completeExceptionally(
                    StandbyNetworkBlockedException("telemetry_ack wait aborted on standby")
                )
            }
        }
        try {
            sendFrame(
                TelemetryBatchWsMessage.serializer(),
                TelemetryBatchWsMessage(
                    batchId = batchId,
                    deviceWallTime = deviceWallTime,
                    events = events,
                ),
                allowPreStandby = allowPreStandby,
            )
            if (!allowPreStandby) {
                resetAdaptiveHeartbeat()
            }
            return withTimeout(timeoutMs) {
                deferred.await()
            }
        } finally {
            standbyHandle.dispose()
            pendingTelemetryAcks.remove(batchId)
        }
    }

    @Throws(IOException::class)
    fun sendStateTransition(
        stateSeq: Long,
        toState: String,
        reason: String,
        missingPermissions: List<String>? = null,
        clientTs: String,
        allowPreStandby: Boolean = false,
    ) {
        sendFrame(
            StateTransitionMessage.serializer(),
            StateTransitionMessage(
                stateSeq = stateSeq,
                toState = toState,
                reason = reason,
                missingPermissions = missingPermissions?.takeIf { it.isNotEmpty() },
                clientTs = clientTs,
            ),
            allowPreStandby = allowPreStandby,
        )
        if (!allowPreStandby) {
            resetAdaptiveHeartbeat()
        }
    }

    suspend fun sendStandbyTransitionAndAwaitAck(
        stateSeq: Long,
        reason: String,
        clientTs: String,
        timeoutMs: Long = 2_000L,
    ): StandbyAckMessage? {
        stopHeartbeat()
        val snap = networkGate.snapshotStateAndJobs()
        val deferred = CompletableDeferred<StandbyAckMessage>()
        pendingStandbyAcks[stateSeq] = deferred
        val standbyHandle = snap.activeJob.invokeOnCompletion {
            if (!deferred.isCompleted) {
                deferred.completeExceptionally(
                    StandbyNetworkBlockedException("standby_ack wait aborted on STANDBY_SILENT")
                )
            }
        }
        return try {
            sendStateTransition(
                stateSeq = stateSeq,
                toState = PresenceStates.STANDBY,
                reason = reason,
                clientTs = clientTs,
                allowPreStandby = true,
            )
            withTimeoutOrNull(timeoutMs.coerceAtLeast(50L)) {
                deferred.await()
            }
        } finally {
            standbyHandle.dispose()
            pendingStandbyAcks.remove(stateSeq)
        }
    }

    /**
     * Sends custom close code `4001 STANDBY_QUIESCE`, awaits peer close up to [closeWaitMs],
     * and ALWAYS cancels the underlying WebSocket so zero sockets leak.
     */
    suspend fun closeForStandby(closeWaitMs: Long = 250L) {
        stopHeartbeat()
        receivedCloseCode.compareAndSet(0, WsCloseCodes.STANDBY_QUIESCE)
        val ws = webSocket
        if (ws != null && !closedDeferred.isCompleted) {
            try {
                synchronized(sendLock) {
                    ws.close(WsCloseCodes.STANDBY_QUIESCE, WsCloseCodes.reasonFor(WsCloseCodes.STANDBY_QUIESCE))
                }
            } catch (_: Exception) {
            }
            if (closeWaitMs > 0L) {
                withTimeoutOrNull(closeWaitMs) {
                    closedDeferred.await()
                }
            }
            try {
                ws.cancel()
            } catch (_: Exception) {
            }
        }
        finishSession(WsCloseCodes.STANDBY_QUIESCE, null, null)
    }

    /**
     * Sends `client_terminating` followed by normal WS Close `1000`, awaiting peer close/flush
     * up to [drainTimeoutMs] before falling back to `ws.cancel()` so queued frames always reach wire.
     */
    suspend fun sendClientTerminatingAndClose(
        reason: String,
        clientTs: String,
        drainTimeoutMs: Long = 300L,
    ) {
        try {
            sendClientTerminating(reason, clientTs)
        } catch (_: Exception) {
        }
        val ws = webSocket
        val safeReason = reason.take(64)
        if (ws != null && !closedDeferred.isCompleted) {
            try {
                synchronized(sendLock) {
                    ws.close(1000, safeReason)
                }
            } catch (_: Exception) {
            }
            if (drainTimeoutMs > 0L) {
                withTimeoutOrNull(drainTimeoutMs) {
                    closedDeferred.await()
                }
            }
            try {
                ws.cancel()
            } catch (_: Exception) {
            }
        }
        finishSession(1000, null, null)
    }

    /**
     * Closes normally with code `1000` and waits up to [drainTimeoutMs] for queued frames
     * (such as `client_terminating`) and the peer close handshake to flush before cancelling.
     */
    fun closeNormal(reason: String = "client_closed", drainTimeoutMs: Long = 300L) {
        stopHeartbeat()
        val ws = webSocket
        val safeReason = reason.take(64)
        if (ws != null && !closedDeferred.isCompleted) {
            try {
                synchronized(sendLock) {
                    ws.close(1000, safeReason)
                }
            } catch (_: Exception) {
            }
            if (drainTimeoutMs > 0L) {
                try {
                    closedLatch.await(drainTimeoutMs, TimeUnit.MILLISECONDS)
                } catch (_: InterruptedException) {
                    Thread.currentThread().interrupt()
                }
            }
            try {
                ws.cancel()
            } catch (_: Exception) {
            }
        }
        finishSession(1000, null, null)
    }

    fun cancelImmediately() {
        stopHeartbeat()
        try {
            webSocket?.cancel()
        } catch (_: Exception) {
        }
        finishSession(receivedCloseCode.get(), lastHttpStatus, null)
    }

    @Throws(IOException::class)
    private fun <T> sendFrame(
        serializer: KSerializer<T>,
        message: T,
        allowPreStandby: Boolean,
    ) {
        val ws = webSocket ?: throw IOException("WebSocket is not open")
        networkGate.allowWsFrame(allowPreStandby = allowPreStandby)
        val text = YueGuardJson.encodeToString(serializer, message)
        val sent = synchronized(sendLock) {
            ws.send(text)
        }
        if (!sent) {
            throw IOException("WebSocket send rejected (socket closing or closed)")
        }
    }

    private fun handleInboundText(text: String) {
        resetAdaptiveHeartbeat()
        val obj = try {
            YueGuardJson.parseToJsonElement(text) as? JsonObject ?: return
        } catch (_: Exception) {
            return
        }
        val frameType = (obj["type"] as? JsonPrimitive)?.contentOrNull ?: return
        when (frameType) {
            "hello_ack" -> {
                try {
                    val ack = YueGuardJson.decodeFromString(HelloAckMessage.serializer(), text)
                    if (helloAckDeferred.complete(ack)) {
                        helloAcked = true
                    }
                } catch (e: Exception) {
                    helloAckDeferred.completeExceptionally(e)
                }
            }
            "pong" -> {
                // Heartbeat already refreshed on inbound frame.
            }
            "telemetry_ack" -> {
                try {
                    val ack = YueGuardJson.decodeFromString(TelemetryAckMessage.serializer(), text)
                    pendingTelemetryAcks.remove(ack.batchId)?.complete(ack)
                } catch (_: Exception) {
                }
            }
            "standby_ack" -> {
                try {
                    val ack = YueGuardJson.decodeFromString(StandbyAckMessage.serializer(), text)
                    val matched = pendingStandbyAcks.remove(ack.stateSeq)
                    if (matched != null) {
                        matched.complete(ack)
                    } else {
                        pendingStandbyAcks.values.forEach { it.complete(ack) }
                        pendingStandbyAcks.clear()
                    }
                } catch (_: Exception) {
                }
            }
            "policy_update" -> {
                try {
                    val msg = YueGuardJson.decodeFromString(PolicyUpdateMessage.serializer(), text)
                    callbacks.onPolicyUpdate(this, msg.policyBundle)
                } catch (_: Exception) {
                }
            }
            "control_command" -> {
                try {
                    val msg = YueGuardJson.decodeFromString(ControlCommandMessage.serializer(), text)
                    callbacks.onControlCommand(this, msg)
                } catch (_: Exception) {
                }
            }
            "error" -> {
                try {
                    val msg = YueGuardJson.decodeFromString(WsErrorMessage.serializer(), text)
                    callbacks.onWsError(this, msg)
                } catch (_: Exception) {
                }
            }
        }
    }

    private fun finishSession(code: Int, httpStatus: Int?, cause: Throwable?) {
        stopHeartbeat()
        helloAcked = false
        if (code != 0) {
            receivedCloseCode.compareAndSet(0, code)
        }
        if (httpStatus != null && httpStatus > 0) {
            receivedHttpStatus.compareAndSet(0, httpStatus)
        }
        val err = cause ?: IOException("WebSocket closed (code=${receivedCloseCode.get()}, http=$httpStatus)")
        if (!openDeferred.isCompleted) openDeferred.completeExceptionally(err)
        if (!helloAckDeferred.isCompleted) helloAckDeferred.completeExceptionally(err)
        pendingTelemetryAcks.values.forEach { it.completeExceptionally(err) }
        pendingTelemetryAcks.clear()
        pendingStandbyAcks.values.forEach { it.completeExceptionally(err) }
        pendingStandbyAcks.clear()
        closedDeferred.complete(Unit)
        closedLatch.countDown()

        if (closedNotified.compareAndSet(false, true)) {
            callbacks.onSessionClosed(this, receivedCloseCode.get(), lastHttpStatus, cause)
        }
    }

    private val listener = object : WebSocketListener() {
        override fun onOpen(webSocket: WebSocket, response: Response) {
            openDeferred.complete(Unit)
        }

        override fun onMessage(webSocket: WebSocket, text: String) {
            handleInboundText(text)
        }

        override fun onClosing(webSocket: WebSocket, code: Int, reason: String) {
            receivedCloseCode.compareAndSet(0, code)
            try {
                webSocket.close(code, reason)
            } catch (_: Exception) {
            }
        }

        override fun onClosed(webSocket: WebSocket, code: Int, reason: String) {
            receivedCloseCode.compareAndSet(0, code)
            finishSession(code, null, null)
        }

        override fun onFailure(webSocket: WebSocket, t: Throwable, response: Response?) {
            val httpCode = response?.code
            finishSession(receivedCloseCode.get(), httpCode, t)
        }
    }
}
