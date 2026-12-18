package com.yueguard.android.engine

import java.io.IOException
import java.net.InetAddress
import java.net.Socket
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicLong
import javax.net.SocketFactory
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException
import kotlinx.coroutines.CompletableJob
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.suspendCancellableCoroutine
import okhttp3.Call
import okhttp3.Callback
import okhttp3.ConnectionPool
import okhttp3.Interceptor
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.Response
import okhttp3.WebSocket
import okhttp3.WebSocketListener

enum class GateState {
    ACTIVE_ONLINE,
    PRE_STANDBY_FLUSH,
    STANDBY_SILENT,
}

class StandbyNetworkBlockedException(
    message: String = "outbound network access blocked while in STANDBY_SILENT",
) : IOException(message)

data class GateSnapshot(
    val state: GateState,
    val activeJob: Job,
    val onlineJob: Job,
)

data class RawHttpResponse(
    val code: Int,
    val isSuccessful: Boolean,
    val body: String,
    val etag: String?,
)

/**
 * Hard 3-state client NetworkGate ensuring strictly zero outbound network traffic
 * in [GateState.STANDBY_SILENT]. Mirrors `backend/internal/agent/network_gate.go`.
 */
class NetworkGate : AutoCloseable {
    private val gateLock = Any()

    @Volatile
    private var currentState: GateState = GateState.ACTIVE_ONLINE

    private var activeJobInternal: CompletableJob = SupervisorJob()
    private var onlineJobInternal: CompletableJob = SupervisorJob()

    private val networkRequestsSentCounter = AtomicLong(0)
    private val wsFramesSentCounter = AtomicLong(0)
    private val standbyBlockedAttemptsCounter = AtomicLong(0)

    val state: GateState
        get() = currentState

    val networkRequestsSent: Long
        get() = networkRequestsSentCounter.get()

    val wsFramesSent: Long
        get() = wsFramesSentCounter.get()

    val standbyBlockedAttempts: Long
        get() = standbyBlockedAttemptsCounter.get()

    val activeJob: Job
        get() = synchronized(gateLock) { activeJobInternal }

    val onlineJob: Job
        get() = synchronized(gateLock) { onlineJobInternal }

    fun snapshotStateAndJobs(): GateSnapshot = synchronized(gateLock) {
        GateSnapshot(currentState, activeJobInternal, onlineJobInternal)
    }

    internal fun recordStandbyBlock() {
        standbyBlockedAttemptsCounter.incrementAndGet()
    }

    private val gatedSocketFactory: SocketFactory = GatedSocketFactory(
        delegate = SocketFactory.getDefault(),
        gate = this,
    )

    private val httpGateInterceptor = Interceptor { chain ->
        val snap = snapshotStateAndJobs()
        if (snap.state == GateState.STANDBY_SILENT) {
            standbyBlockedAttemptsCounter.incrementAndGet()
            throw StandbyNetworkBlockedException()
        }
        networkRequestsSentCounter.incrementAndGet()
        chain.proceed(chain.request())
    }

    /**
     * Guarded REST HTTP client. Every request counts toward [networkRequestsSent] and
     * is synchronously blocked during [GateState.STANDBY_SILENT].
     */
    val httpClient: OkHttpClient = OkHttpClient.Builder()
        .socketFactory(gatedSocketFactory)
        .addInterceptor(httpGateInterceptor)
        .cache(null)
        .retryOnConnectionFailure(false)
        .connectTimeout(5, TimeUnit.SECONDS)
        .readTimeout(10, TimeUnit.SECONDS)
        .writeTimeout(10, TimeUnit.SECONDS)
        .connectionPool(ConnectionPool(4, 30, TimeUnit.SECONDS))
        .build()

    /**
     * Separate Guarded WebSocket client so WS upgrades do NOT double-count [networkRequestsSent]
     * and OkHttp RFC 6455 automatic pings are strictly disabled (`pingInterval(0)`).
     */
    val wsClient: OkHttpClient = OkHttpClient.Builder()
        .socketFactory(gatedSocketFactory)
        .cache(null)
        .pingInterval(0, TimeUnit.MILLISECONDS)
        .retryOnConnectionFailure(false)
        .connectTimeout(5, TimeUnit.SECONDS)
        .readTimeout(0, TimeUnit.MILLISECONDS)
        .writeTimeout(10, TimeUnit.SECONDS)
        .connectionPool(ConnectionPool(2, 30, TimeUnit.SECONDS))
        .build()

    /**
     * Transitions `ACTIVE_ONLINE` -> `PRE_STANDBY_FLUSH`.
     * Immediately cancels [onlineJob] (aborting background WS dials & AppGroup syncs)
     * while preserving [activeJob] for the single bounded pre-standby flush and `STANDBY` transition.
     */
    fun beginPreStandbyFlush(): GateState {
        val oldOnline: CompletableJob?
        val result: GateState
        synchronized(gateLock) {
            if (currentState == GateState.STANDBY_SILENT) {
                return GateState.STANDBY_SILENT
            }
            currentState = GateState.PRE_STANDBY_FLUSH
            oldOnline = onlineJobInternal
            onlineJobInternal = cancelledJob()
            result = currentState
        }
        oldOnline?.cancel()
        return result
    }

    /**
     * Enters `STANDBY_SILENT`: cancels ALL jobs ([onlineJob] and [activeJob]),
     * cancels all queued/in-flight OkHttp calls, and evicts all pooled TCP connections.
     */
    fun enterStandbySilent() {
        val oldActive: CompletableJob
        val oldOnline: CompletableJob
        synchronized(gateLock) {
            currentState = GateState.STANDBY_SILENT
            oldActive = activeJobInternal
            oldOnline = onlineJobInternal
            activeJobInternal = cancelledJob()
            onlineJobInternal = cancelledJob()
        }
        oldOnline.cancel()
        oldActive.cancel()
        httpClient.dispatcher.cancelAll()
        wsClient.dispatcher.cancelAll()
        httpClient.connectionPool.evictAll()
        wsClient.connectionPool.evictAll()
    }

    /**
     * Wakes `NetworkGate` back to `ACTIVE_ONLINE` with fresh cancellation scopes.
     */
    fun wakeToActive() {
        synchronized(gateLock) {
            if (currentState == GateState.ACTIVE_ONLINE && activeJobInternal.isActive && onlineJobInternal.isActive) {
                return
            }
            currentState = GateState.ACTIVE_ONLINE
            activeJobInternal = SupervisorJob()
            onlineJobInternal = SupervisorJob()
        }
    }

    /**
     * Executes an HTTP request through [httpClient], bound to [onlineJob] (or [activeJob] when
     * `allowPreStandby = true`). Synchronously blocks and increments [standbyBlockedAttempts]
     * if in `STANDBY_SILENT`.
     */
    @Throws(IOException::class)
    fun executeHttp(request: Request, allowPreStandby: Boolean = false): Response {
        val snap = snapshotStateAndJobs()
        when (snap.state) {
            GateState.STANDBY_SILENT -> {
                standbyBlockedAttemptsCounter.incrementAndGet()
                throw StandbyNetworkBlockedException()
            }
            GateState.PRE_STANDBY_FLUSH -> {
                if (!allowPreStandby) {
                    throw StandbyNetworkBlockedException("outbound HTTP blocked during PRE_STANDBY_FLUSH")
                }
            }
            GateState.ACTIVE_ONLINE -> Unit
        }

        val boundJob = if (allowPreStandby) snap.activeJob else snap.onlineJob
        if (!boundJob.isActive) {
            if (currentState == GateState.STANDBY_SILENT) {
                standbyBlockedAttemptsCounter.incrementAndGet()
            }
            throw StandbyNetworkBlockedException()
        }

        val call: Call = httpClient.newCall(request)
        val boundHandle = boundJob.invokeOnCompletion { call.cancel() }
        return try {
            call.execute()
        } catch (e: IOException) {
            if (e is StandbyNetworkBlockedException) throw e
            if (currentState == GateState.STANDBY_SILENT) {
                throw StandbyNetworkBlockedException("outbound HTTP aborted on STANDBY_SILENT")
            }
            throw e
        } finally {
            boundHandle.dispose()
        }
    }

    /**
     * Coroutine-cancellable HTTP execution routed strictly through [httpClient].
     * Cancelling either the caller coroutine (e.g., `withTimeoutOrNull`) OR the gate's
     * [onlineJob]/[activeJob] immediately invokes `call.cancel()` and aborts blocked sockets.
     */
    suspend fun executeHttpSuspend(request: Request, allowPreStandby: Boolean = false): RawHttpResponse {
        val snap = snapshotStateAndJobs()
        when (snap.state) {
            GateState.STANDBY_SILENT -> {
                standbyBlockedAttemptsCounter.incrementAndGet()
                throw StandbyNetworkBlockedException()
            }
            GateState.PRE_STANDBY_FLUSH -> {
                if (!allowPreStandby) {
                    throw StandbyNetworkBlockedException("outbound HTTP blocked during PRE_STANDBY_FLUSH")
                }
            }
            GateState.ACTIVE_ONLINE -> Unit
        }

        val boundJob = if (allowPreStandby) snap.activeJob else snap.onlineJob
        if (!boundJob.isActive) {
            if (currentState == GateState.STANDBY_SILENT) {
                standbyBlockedAttemptsCounter.incrementAndGet()
            }
            throw StandbyNetworkBlockedException()
        }

        return suspendCancellableCoroutine { cont ->
            val call = httpClient.newCall(request)
            val boundHandle = boundJob.invokeOnCompletion { call.cancel() }
            cont.invokeOnCancellation {
                boundHandle.dispose()
                call.cancel()
            }
            call.enqueue(object : Callback {
                override fun onFailure(call: Call, e: IOException) {
                    boundHandle.dispose()
                    if (!cont.isActive) return
                    val mapped = when {
                        e is StandbyNetworkBlockedException -> e
                        currentState == GateState.STANDBY_SILENT ->
                            StandbyNetworkBlockedException("outbound HTTP aborted on STANDBY_SILENT")
                        else -> e
                    }
                    cont.resumeWithException(mapped)
                }

                override fun onResponse(call: Call, response: Response) {
                    if (!cont.isActive) {
                        boundHandle.dispose()
                        try {
                            response.close()
                        } catch (_: Exception) {
                        }
                        return
                    }
                    try {
                        val raw = response.use { resp ->
                            RawHttpResponse(
                                code = resp.code,
                                isSuccessful = resp.isSuccessful,
                                body = resp.body?.string().orEmpty(),
                                etag = resp.header("ETag"),
                            )
                        }
                        boundHandle.dispose()
                        if (cont.isActive) {
                            cont.resume(raw)
                        }
                    } catch (e: IOException) {
                        boundHandle.dispose()
                        if (cont.isActive) {
                            val mapped = when {
                                e is StandbyNetworkBlockedException -> e
                                currentState == GateState.STANDBY_SILENT ->
                                    StandbyNetworkBlockedException("outbound HTTP aborted on STANDBY_SILENT")
                                else -> e
                            }
                            cont.resumeWithException(mapped)
                        }
                    } catch (t: Throwable) {
                        boundHandle.dispose()
                        if (cont.isActive) {
                            cont.resumeWithException(t)
                        }
                    }
                }
            })
        }
    }

    /**
     * Dials a Device WebSocket strictly in `ACTIVE_ONLINE`.
     * - `STANDBY_SILENT`: increments [standbyBlockedAttempts] and throws [StandbyNetworkBlockedException].
     * - `PRE_STANDBY_FLUSH`: throws [StandbyNetworkBlockedException] WITHOUT incrementing [standbyBlockedAttempts].
     */
    @Throws(StandbyNetworkBlockedException::class)
    fun dialWebSocket(request: Request, listener: WebSocketListener): WebSocket {
        val snap = snapshotStateAndJobs()
        when (snap.state) {
            GateState.STANDBY_SILENT -> {
                standbyBlockedAttemptsCounter.incrementAndGet()
                throw StandbyNetworkBlockedException()
            }
            GateState.PRE_STANDBY_FLUSH -> {
                throw StandbyNetworkBlockedException("WebSocket dial blocked during PRE_STANDBY_FLUSH")
            }
            GateState.ACTIVE_ONLINE -> Unit
        }
        if (!snap.onlineJob.isActive) {
            throw StandbyNetworkBlockedException()
        }
        return wsClient.newWebSocket(request, listener)
    }

    /**
     * Checks whether sending a WS frame is allowed and increments [wsFramesSent] on success.
     */
    @Throws(StandbyNetworkBlockedException::class)
    fun allowWsFrame(allowPreStandby: Boolean = false) {
        when (currentState) {
            GateState.STANDBY_SILENT -> {
                standbyBlockedAttemptsCounter.incrementAndGet()
                throw StandbyNetworkBlockedException()
            }
            GateState.PRE_STANDBY_FLUSH -> {
                if (!allowPreStandby) {
                    throw StandbyNetworkBlockedException("WS frame blocked during PRE_STANDBY_FLUSH")
                }
            }
            GateState.ACTIVE_ONLINE -> Unit
        }
        wsFramesSentCounter.incrementAndGet()
    }

    override fun close() {
        enterStandbySilent()
        httpClient.dispatcher.executorService.shutdown()
        wsClient.dispatcher.executorService.shutdown()
    }

    private fun cancelledJob(): CompletableJob = SupervisorJob().apply { cancel() }
}

/**
 * Socket-layer zero-standby barrier & TCP keepalive disabler (`socket.keepAlive = false`),
 * mirroring Go's `net.Dialer{KeepAlive: -1}`.
 */
private class GatedSocketFactory(
    private val delegate: SocketFactory,
    private val gate: NetworkGate,
) : SocketFactory() {

    private fun checkAndConfigure(creator: () -> Socket): Socket {
        if (gate.state == GateState.STANDBY_SILENT) {
            gate.recordStandbyBlock()
            throw StandbyNetworkBlockedException("socket creation blocked in STANDBY_SILENT")
        }
        val socket = creator()
        try {
            socket.keepAlive = false
        } catch (_: Exception) {
            // Unbound or platform-restricted sockets may defer SO_KEEPALIVE; best-effort disable.
        }
        if (gate.state == GateState.STANDBY_SILENT) {
            try {
                socket.close()
            } catch (_: Exception) {
            }
            gate.recordStandbyBlock()
            throw StandbyNetworkBlockedException("socket closed immediately on STANDBY_SILENT")
        }
        return socket
    }

    override fun createSocket(): Socket = checkAndConfigure { delegate.createSocket() }

    override fun createSocket(host: String, port: Int): Socket =
        checkAndConfigure { delegate.createSocket(host, port) }

    override fun createSocket(host: String, port: Int, localHost: InetAddress, localPort: Int): Socket =
        checkAndConfigure { delegate.createSocket(host, port, localHost, localPort) }

    override fun createSocket(host: InetAddress, port: Int): Socket =
        checkAndConfigure { delegate.createSocket(host, port) }

    override fun createSocket(address: InetAddress, port: Int, localAddress: InetAddress, localPort: Int): Socket =
        checkAndConfigure { delegate.createSocket(address, port, localAddress, localPort) }
}
