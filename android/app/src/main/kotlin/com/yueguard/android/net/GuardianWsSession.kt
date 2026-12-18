package com.yueguard.android.net

import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.Response
import okhttp3.WebSocket
import okhttp3.WebSocketListener

/**
 * Guardian Real-Time WebSocket Stream (`WS /api/v1/ws/guardian`) receiving initial `snapshot`
 * and live group-scoped `RealtimeEvent` broadcasts.
 */
class GuardianWsSession(
    private val serverUrl: String,
    private val accessToken: String,
    private val httpClient: OkHttpClient,
    private val scope: CoroutineScope,
    private val onEvent: (RealtimeEvent) -> Unit,
    private val onConnectionStateChanged: (Boolean) -> Unit = {},
    private val onAuthFailure: () -> Unit = {},
) {
    private val socketLock = Any()
    private val running = AtomicBoolean(false)
    private val permanentlyStopped = AtomicBoolean(false)
    private val attempt = AtomicInteger(0)

    @Volatile
    private var webSocket: WebSocket? = null

    @Volatile
    private var reconnectJob: Job? = null

    fun start() {
        val shouldConnect = synchronized(socketLock) {
            if (permanentlyStopped.get() || !running.compareAndSet(false, true)) {
                false
            } else {
                attempt.set(0)
                true
            }
        }
        if (shouldConnect) {
            connect()
        }
    }

    fun stop() {
        val (wasRunning, toClose) = synchronized(socketLock) {
            permanentlyStopped.set(true)
            val was = running.compareAndSet(true, false)
            reconnectJob?.cancel()
            reconnectJob = null
            val current = webSocket
            webSocket = null
            was to current
        }
        try {
            toClose?.close(1000, "guardian_closed")
        } catch (_: Exception) {
        }
        try {
            toClose?.cancel()
        } catch (_: Exception) {
        }
        if (wasRunning) {
            onConnectionStateChanged(false)
        }
    }

    private fun isCurrentSocket(ws: WebSocket): Boolean = synchronized(socketLock) {
        !permanentlyStopped.get() && running.get() && webSocket === ws
    }

    private fun connect() {
        val staleToCancel: WebSocket? = synchronized(socketLock) {
            if (permanentlyStopped.get() || !running.get()) return
            val prev = webSocket
            val wsUrl = deriveWsUrl(serverUrl, "/api/v1/ws/guardian")
            val req = Request.Builder()
                .url(wsUrl)
                .header("Authorization", "Bearer $accessToken")
                .build()
            webSocket = httpClient.newWebSocket(req, listener)
            prev
        }
        if (staleToCancel != null) {
            try {
                staleToCancel.cancel()
            } catch (_: Exception) {
            }
        }
    }

    private fun scheduleReconnect(httpStatus: Int?) {
        if (httpStatus == 401 || httpStatus == 403) {
            val shouldNotifyAuth = synchronized(socketLock) {
                if (permanentlyStopped.get() || !running.compareAndSet(true, false)) {
                    return@synchronized false
                }
                permanentlyStopped.set(true)
                reconnectJob?.cancel()
                reconnectJob = null
                webSocket = null
                true
            }
            if (shouldNotifyAuth) {
                onConnectionStateChanged(false)
                if (httpStatus == 401) {
                    onAuthFailure()
                }
            }
            return
        }
        synchronized(socketLock) {
            if (permanentlyStopped.get() || !running.get()) return
            reconnectJob?.cancel()
            val curAttempt = attempt.getAndIncrement().coerceAtMost(5)
            val delayMs = (1000L shl curAttempt).coerceAtMost(30_000L)
            reconnectJob = scope.launch {
                delay(delayMs)
                connect()
            }
        }
    }

    private val listener = object : WebSocketListener() {
        override fun onOpen(webSocket: WebSocket, response: Response) {
            if (!isCurrentSocket(webSocket)) {
                try {
                    webSocket.cancel()
                } catch (_: Exception) {
                }
                return
            }
            attempt.set(0)
            onConnectionStateChanged(true)
        }

        override fun onMessage(webSocket: WebSocket, text: String) {
            if (!isCurrentSocket(webSocket)) return
            try {
                val event = YueGuardJson.decodeFromString(RealtimeEvent.serializer(), text)
                onEvent(event)
            } catch (_: Exception) {
            }
        }

        override fun onClosing(webSocket: WebSocket, code: Int, reason: String) {
            try {
                webSocket.close(code, reason)
            } catch (_: Exception) {
            }
        }

        override fun onClosed(webSocket: WebSocket, code: Int, reason: String) {
            if (!isCurrentSocket(webSocket)) return
            onConnectionStateChanged(false)
            scheduleReconnect(null)
        }

        override fun onFailure(webSocket: WebSocket, t: Throwable, response: Response?) {
            if (!isCurrentSocket(webSocket)) return
            onConnectionStateChanged(false)
            scheduleReconnect(response?.code)
        }
    }
}
