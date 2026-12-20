package com.yueguard.android.guard

import android.content.Context
import android.os.Process
import android.os.SystemClock
import android.provider.Settings
import com.yueguard.android.engine.ActiveSessionRecord
import com.yueguard.android.engine.CredentialsFile
import com.yueguard.android.engine.Decision
import com.yueguard.android.engine.EvalInput
import com.yueguard.android.engine.EvalResult
import com.yueguard.android.engine.GateState
import com.yueguard.android.engine.GuardianPinVerifier
import com.yueguard.android.engine.LocalStore
import com.yueguard.android.engine.MidnightSplitter
import com.yueguard.android.engine.NetworkGate
import com.yueguard.android.engine.OfflineUnlockVerifier
import com.yueguard.android.engine.OutboxFile
import com.yueguard.android.engine.PinLockoutState
import com.yueguard.android.engine.PinVerifyOutcome
import com.yueguard.android.engine.PolicyEvaluator
import com.yueguard.android.engine.RedeemedOfflineCodeRecord
import com.yueguard.android.engine.RuntimeMarkerFile
import com.yueguard.android.engine.StandbyNetworkBlockedException
import com.yueguard.android.engine.UsageStateFile
import com.yueguard.android.engine.normalizeCategory
import com.yueguard.android.net.APP_PLATFORM_ANDROID
import com.yueguard.android.net.APP_VERSION_NAME
import com.yueguard.android.net.ApiException
import com.yueguard.android.net.ControlCommandMessage
import com.yueguard.android.net.DEFAULT_CAPABILITIES
import com.yueguard.android.net.DevicePermissions
import com.yueguard.android.net.DeviceWsCallbacks
import com.yueguard.android.net.DeviceWsSession
import com.yueguard.android.net.HelloMessage
import com.yueguard.android.net.LastExitInfo
import com.yueguard.android.net.MODULE_ID_APP_USAGE
import com.yueguard.android.net.PolicyBundle
import com.yueguard.android.net.PolicyFetchResult
import com.yueguard.android.net.PresenceStates
import com.yueguard.android.net.ProtocolConfig
import com.yueguard.android.net.TelemetryBatchRequest
import com.yueguard.android.net.TelemetryEnvelope
import com.yueguard.android.net.TemporaryGrant
import com.yueguard.android.net.UnlockRequestDto
import com.yueguard.android.net.WsCloseCodes
import com.yueguard.android.net.YueGuardClient
import com.yueguard.android.net.formatInstantUtc
import com.yueguard.android.net.parseInstantUtcMs
import java.io.IOException
import java.time.Instant
import java.time.ZoneId
import java.time.ZoneOffset
import java.util.UUID
import java.util.concurrent.atomic.AtomicLong
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Job
import kotlinx.coroutines.TimeoutCancellationException
import kotlin.coroutines.coroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.longOrNull
import kotlinx.serialization.json.put

interface GuardClock {
    fun nowUtcMs(): Long
    fun monotonicElapsedMs(): Long
    fun timezoneOffsetMin(): Int
}

class SystemGuardClock : GuardClock {
    override fun nowUtcMs(): Long = System.currentTimeMillis()
    override fun monotonicElapsedMs(): Long = SystemClock.elapsedRealtime()
    override fun timezoneOffsetMin(): Int =
        ZoneId.systemDefault().rules.getOffset(Instant.now()).totalSeconds / 60
}

data class StandbyEnterResult(
    val gateState: GateState,
    val standbyAckReceived: Boolean,
)

sealed class OfflineUnlockResult {
    data class Success(val durationBucketMin: Int, val grant: TemporaryGrant) : OfflineUnlockResult()
    data class Invalid(val reason: String) : OfflineUnlockResult()
    data class AlreadyUsed(val reason: String = "该解锁码已使用过") : OfflineUnlockResult()
}

sealed class PinVerifyUiResult {
    data object Valid : PinVerifyUiResult()
    data class Invalid(val attemptsRemaining: Int) : PinVerifyUiResult()
    data class Locked(val retryAfterSec: Long, val triggeredTamper: Boolean = false) : PinVerifyUiResult()
    data class NotConfigured(val message: String = "尚未设置保护密码") : PinVerifyUiResult()
    data class Error(val message: String) : PinVerifyUiResult()
}

data class GuardUiSnapshot(
    val paired: Boolean = false,
    val deviceId: String = "",
    val deviceName: String = "",
    val presenceState: String = PresenceStates.UNPAIRED,
    val gateState: GateState = GateState.ACTIVE_ONLINE,
    val wsConnected: Boolean = false,
    val policyVersion: Long = 0,
    val activeApp: String? = null,
    val permissions: DevicePermissions = DevicePermissions(),
    val networkRequestsSent: Long = 0,
    val wsFramesSent: Long = 0,
    val standbyBlockedAttempts: Long = 0,
    val outboxLen: Int = 0,
    val dailyAppUsedMs: Map<String, Long> = emptyMap(),
    val activeGrants: List<TemporaryGrant> = emptyList(),
    val policyBundle: PolicyBundle = PolicyBundle(),
    val appGroups: Map<String, List<String>> = emptyMap(),
    val lastDecision: EvalResult? = null,
    val protocolConfig: ProtocolConfig = ProtocolConfig(),
)

/**
 * Process-wide holder allowing Android `AccessibilityService`, `StandbyReceiver`,
 * and `LockShieldActivity` to communicate cleanly with the active `GuardCoordinator`.
 */
object GuardServiceLocator {
    private val vmLock = Any()

    @Volatile
    var coordinator: GuardCoordinator? = null

    @Volatile
    var standbyController: StandbyController? = null

    @Volatile
    var localStore: LocalStore? = null

    @Volatile
    var client: YueGuardClient? = null

    @Volatile
    var networkGate: NetworkGate? = null

    @Volatile
    var appViewModel: com.yueguard.android.ui.AppViewModel? = null

    fun getOrCreateAppViewModel(
        store: LocalStore,
        client: YueGuardClient,
        coordinator: GuardCoordinator,
    ): com.yueguard.android.ui.AppViewModel = synchronized(vmLock) {
        appViewModel ?: com.yueguard.android.ui.AppViewModel(
            localStore = store,
            client = client,
            guardCoordinator = coordinator,
        ).also { appViewModel = it }
    }

    fun disposeAppViewModel() {
        val existing = synchronized(vmLock) {
            val vm = appViewModel
            appViewModel = null
            vm
        }
        existing?.dispose()
    }
}

/**
 * Production Kotlin Guarded Runtime Coordinator mirroring `backend/internal/agent/runtime.go`:
 * - Acyclic mutex DAG: `standbyMutex`, `flushMutex`, `policyUpdateMutex` (mutually disjoint) -> `stateLock` (leaf: `NetworkGate.gateLock`)
 * - Zero polling loops: strictly event-driven foreground switches + single-shot exact-deadline `quotaJob`
 * - Strict zero-standby-network (`PRE_STANDBY_FLUSH` -> `4001` -> `STANDBY_SILENT`)
 * - Durable offline 9-tier enforcement, offline 8-digit HMAC unlock, and Argon2id 3-strike PIN verifier
 */
class GuardCoordinator(
    private val localStore: LocalStore,
    val networkGate: NetworkGate,
    private val client: YueGuardClient,
    private val serverUrlProvider: () -> String,
    private val scope: CoroutineScope,
    private val clock: GuardClock = SystemGuardClock(),
    private val exitInfoSource: ExitInfoSource? = null,
    private val permissionChecker: () -> DevicePermissions = { DevicePermissions() },
    private val usageStatsCollector: UsageStatsCollector? = null,
    private val onBlockEnforced: (packageId: String, displayName: String, result: EvalResult) -> Unit = { _, _, _ -> },
    private val onBlockFallback: (packageId: String, displayName: String, result: EvalResult) -> Unit = { _, _, _ -> },
    private val onWarnEnforced: (packageId: String, displayName: String, result: EvalResult) -> Unit = { _, _, _ -> },
    private val wsSessionFactory: (String, String, NetworkGate, CoroutineScope, DeviceWsCallbacks) -> DeviceWsSession =
        { url, token, gate, sc, cb -> DeviceWsSession(url, token, gate, sc, cb) },
) {
    // Acyclic mutex hierarchy: standbyMutex, flushMutex, policyUpdateMutex (mutually disjoint) -> stateLock
    private val standbyMutex = Mutex()
    private val flushMutex = Mutex()
    private val policyUpdateMutex = Mutex()
    private val stateLock = Any()

    private var credentials: CredentialsFile = localStore.loadCredentials()
    private var policyBundle: PolicyBundle = localStore.loadPolicyBundle()
    private var usageState: UsageStateFile = localStore.loadUsageState()
    private var outbox: MutableList<TelemetryEnvelope> = localStore.loadOutbox().events.toMutableList()
    private var redeemedCodes = localStore.loadRedeemedCodes()

    @Volatile
    var protocolConfig: ProtocolConfig = ProtocolConfig()
        private set

    private var presenceState: String = if (credentials.paired) PresenceStates.ACTIVE else PresenceStates.UNPAIRED
    private var serverTimeOffsetMs: Long = 0L // server_time - realNow
    private var serverSkewMs: Long = 0L       // device_wall_time - server_time
    @Volatile
    private var activeWsSession: DeviceWsSession? = null
    private var reconnectAttempt: Int = 0
    private var pauseRetryAttempt: Int = 0
    private var pausedUntilUtcMs: Long? = null
    private var pauseCommandSession: DeviceWsSession? = null
    private var pausedForegroundPackage: String? = null
    private var softBlockBypassedPackage: String? = null
    private var lastDecision: EvalResult? = null
    private var accessibilityConnectedOverride: Boolean? = null

    private var quotaJob: Job? = null
    private var flushJob: Job? = null
    private var reconnectJob: Job? = null
    private var pauseResumeJob: Job? = null
    private var wakeSyncJob: Job? = null
    private var policyUpdateJob: Job? = null
    private var pendingPolicyUpdate: Pair<DeviceWsSession, PolicyBundle>? = null
    private val quotaGeneration = AtomicLong(0)

    private data class PendingPolicyWork(
        val session: DeviceWsSession,
        val bundle: PolicyBundle,
        val needGroupSync: Boolean,
        val deviceId: String,
    )

    private val _uiState = MutableStateFlow(buildSnapshotLocked())
    val uiState: StateFlow<GuardUiSnapshot> = _uiState.asStateFlow()

    init {
        reconcileStartupState()
        publishSnapshot()
    }

    private fun currentLocalDateStr(utcMs: Long, tzOffsetMin: Int): String =
        Instant.ofEpochMilli(utcMs).atOffset(ZoneOffset.ofTotalSeconds(tzOffsetMin * 60)).toLocalDate().toString()

    private fun reconcileStartupState() {
        val nowUtcMs = clock.nowUtcMs()
        val nowMonoMs = clock.monotonicElapsedMs()
        val tzMin = clock.timezoneOffsetMin()

        synchronized(stateLock) {
            // 1. Inspect API 30+ ApplicationExitInfo or fallback to runtime_marker.json
            val prevMarker = localStore.loadRuntimeMarker()
            var discoveredExit: LastExitInfo? = usageState.pendingLastExitInfo
            var latestExitTs = usageState.lastReportedExitTsMs

            val inspected = exitInfoSource?.inspectLatestExit(latestExitTs)
            if (inspected != null) {
                discoveredExit = inspected.first
                latestExitTs = inspected.second
            } else if (discoveredExit == null && prevMarker != null && !prevMarker.cleanExit && !prevMarker.wasStandby) {
                discoveredExit = LastExitInfo(
                    reason = "sigkill",
                    exitTs = prevMarker.lastSeenAt.ifBlank { formatInstantUtc(nowUtcMs) },
                    description = "unclean process termination detected via runtime_marker",
                )
            }

            // 2. Roll local midnight FIRST so today's date is authoritative before crediting
            //    any post-midnight slice of a reconciled session from a prior killed process (G2-7).
            rollLocalMidnightLocked(nowUtcMs, tzMin)

            // 3. Reconcile any lingering active session from prior killed process (clamped endedAt <= now)
            val prevSession = usageState.activeSession
            if (prevSession != null) {
                val endedUtc = minOf(nowUtcMs, maxOf(prevSession.startedAtUtcMs, nowUtcMs))
                val durMs = maxOf(prevSession.accumulatedMs, endedUtc - prevSession.startedAtUtcMs)
                if (durMs > 0L && credentials.paired) {
                    appendUsageSessionLocked(
                        session = prevSession,
                        endedAtUtcMs = endedUtc,
                        durationMs = durMs,
                        terminationReason = "process_restarted_reconciled",
                        monoMs = nowMonoMs,
                    )
                }
                usageState = usageState.copy(activeSession = null)
            }

            usageState = usageState.copy(
                pendingLastExitInfo = discoveredExit,
                lastReportedExitTsMs = latestExitTs,
                permissions = effectivePermissions(),
            )
            localStore.saveUsageState(usageState)
            localStore.saveRuntimeMarker(
                RuntimeMarkerFile(
                    cleanExit = false,
                    pid = try {
                        Process.myPid().toLong()
                    } catch (_: Throwable) {
                        0L
                    },
                    startedAt = formatInstantUtc(nowUtcMs),
                    lastSeenAt = formatInstantUtc(nowUtcMs),
                    wasStandby = false,
                )
            )
        }
    }

    private fun effectivePermissions(): DevicePermissions {
        val checked = try {
            permissionChecker()
        } catch (_: Throwable) {
            DevicePermissions()
        }
        val a11y = accessibilityConnectedOverride ?: checked.accessibility
        return checked.copy(accessibility = a11y)
    }

    fun startIfPaired() {
        val snap = networkGate.snapshotStateAndJobs()
        if (snap.state != GateState.ACTIVE_ONLINE || !snap.onlineJob.isActive) return
        val isPaired = synchronized(stateLock) { credentials.paired && credentials.deviceToken.isNotBlank() }
        if (!isPaired) return
        launchWakeSync(snap.onlineJob)
    }

    private fun launchWakeSync(expectedOnlineJob: Job) {
        synchronized(stateLock) {
            if (!credentials.paired || credentials.deviceToken.isBlank()) return
            if (!expectedOnlineJob.isActive || networkGate.state != GateState.ACTIVE_ONLINE) return
            if (activeWsSession?.isOpen == true && outbox.isEmpty()) return
            if (wakeSyncJob?.isActive == true) return
            val launched = scope.launch {
                if (!expectedOnlineJob.isActive || networkGate.state != GateState.ACTIVE_ONLINE) return@launch
                val connected = if (activeWsSession?.isOpen == true) {
                    true
                } else {
                    connectDeviceWs()
                }
                if (!expectedOnlineJob.isActive || networkGate.state != GateState.ACTIVE_ONLINE) return@launch
                val shouldFlush = synchronized(stateLock) {
                    credentials.paired &&
                        outbox.isNotEmpty() &&
                        presenceState != PresenceStates.PAUSED &&
                        (connected || networkGate.state == GateState.ACTIVE_ONLINE)
                }
                if (shouldFlush) {
                    try {
                        flushOutbox()
                    } catch (ce: CancellationException) {
                        throw ce
                    } catch (_: Exception) {
                    }
                }
            }
            wakeSyncJob = launched
            val cancelHandle = expectedOnlineJob.invokeOnCompletion { launched.cancel() }
            launched.invokeOnCompletion {
                cancelHandle.dispose()
                synchronized(stateLock) {
                    if (wakeSyncJob === launched) {
                        wakeSyncJob = null
                    }
                }
            }
        }
    }

    private fun launchBackgroundFlush() {
        if (networkGate.state != GateState.ACTIVE_ONLINE) return
        scope.launch {
            if (networkGate.state != GateState.ACTIVE_ONLINE) return@launch
            try {
                flushOutbox()
            } catch (ce: CancellationException) {
                throw ce
            } catch (_: Exception) {
                // Keep events durable in outbox.json for subsequent retry/wake flush
            }
        }
    }

    fun forceSilentStandbyWithoutNetwork() {
        cancelAllTimersLockedSafe()
        networkGate.enterStandbySilent()
        synchronized(stateLock) {
            presenceState = PresenceStates.STANDBY
            pauseCommandSession = null
            pausedForegroundPackage = null
            localStore.saveRuntimeMarker(
                RuntimeMarkerFile(
                    cleanExit = false,
                    startedAt = formatInstantUtc(clock.nowUtcMs()),
                    lastSeenAt = formatInstantUtc(clock.nowUtcMs()),
                    wasStandby = true,
                )
            )
        }
        YueGuardAccessibilityService.resetLastObservedPackage()
        publishSnapshot()
    }

    // --- Pairing & Unpairing ---

    suspend fun pairWithCode(code: String, deviceName: String): CredentialsFile {
        if (networkGate.state == GateState.STANDBY_SILENT) {
            networkGate.wakeToActive()
        }
        val resp = client.pairDevice(
            code = code,
            deviceName = deviceName,
            platform = APP_PLATFORM_ANDROID,
            appVersion = APP_VERSION_NAME,
            capabilities = DEFAULT_CAPABILITIES,
            useDeviceGate = true,
        )
        // Security invariant (F12): entering Guarded mode purges any local Guardian JWTs!
        localStore.clearGuardianSession()

        val newCreds = CredentialsFile(
            paired = true,
            deviceId = resp.device.id,
            groupId = resp.device.groupId,
            deviceName = resp.device.canonicalName,
            platform = APP_PLATFORM_ANDROID,
            deviceToken = resp.deviceToken,
            offlineUnlockSecret = resp.offlineUnlockSecret,
        )
        val previousWs: DeviceWsSession?
        synchronized(stateLock) {
            val replacingDifferentDevice = credentials.paired &&
                credentials.deviceId.isNotBlank() &&
                credentials.deviceId != newCreds.deviceId
            cancelAllTimersLocked()
            previousWs = activeWsSession
            activeWsSession = null
            val perms = effectivePermissions()
            credentials = newCreds
            policyBundle = resp.policyBundle
            presenceState = if (perms.allGranted()) PresenceStates.ACTIVE else PresenceStates.PERMISSION_REVOKED
            pausedUntilUtcMs = null
            pauseRetryAttempt = 0
            pauseCommandSession = null
            pausedForegroundPackage = null
            reconnectAttempt = 0
            if (replacingDifferentDevice) {
                outbox.clear()
                softBlockBypassedPackage = null
                lastDecision = null
                usageState = UsageStateFile(permissions = perms)
                localStore.saveOutbox(OutboxFile())
                localStore.saveUsageState(usageState)
            } else {
                usageState = usageState.copy(permissions = perms)
                localStore.saveUsageState(usageState)
            }
            localStore.saveCredentials(newCreds)
            localStore.savePolicyBundle(resp.policyBundle)
        }
        previousWs?.cancelImmediately()
        publishSnapshot()

        // Sync installed app inventory & connect device WS for the newly paired device
        scope.launch {
            syncInstalledAppsBestEffort()
            val stillCurrentDevice = synchronized(stateLock) {
                credentials.paired &&
                    credentials.deviceId == newCreds.deviceId &&
                    networkGate.state == GateState.ACTIVE_ONLINE
            }
            if (stillCurrentDevice) {
                connectDeviceWs()
            }
        }
        return newCreds
    }

    suspend fun unpairWithPin(pin: String) {
        val creds = synchronized(stateLock) { credentials }
        if (!creds.paired || creds.deviceToken.isBlank()) {
            handlePermanentUnpair(reason = "user_unpaired")
            return
        }
        // Fail closed outside ACTIVE_ONLINE (G2-2): NEVER silently wipe local guard state during
        // STANDBY_SILENT without server PIN verification and token revocation!
        if (networkGate.state != GateState.ACTIVE_ONLINE) {
            throw StandbyNetworkBlockedException(
                "Unpairing requires an active online connection to verify the Guardian PIN and revoke the device token."
            )
        }
        try {
            client.unpairDevice(
                token = creds.deviceToken,
                deviceId = creds.deviceId,
                pin = pin,
                isDeviceToken = true,
            )
        } catch (api: ApiException) {
            mirrorOnlinePinApiError(api)
            throw api
        }
        handlePermanentUnpair(
            reason = "user_unpaired",
            expectedDeviceId = creds.deviceId,
        )
    }

    fun handlePermanentUnpair(reason: String, expectedDeviceId: String? = null) {
        val wsToClose: DeviceWsSession?
        synchronized(stateLock) {
            if (expectedDeviceId != null && credentials.deviceId != expectedDeviceId) {
                return
            }
            cancelAllTimersLocked()
            wsToClose = activeWsSession
            activeWsSession = null
            pauseCommandSession = null
            pausedForegroundPackage = null
            credentials = CredentialsFile()
            policyBundle = PolicyBundle()
            outbox.clear()
            presenceState = PresenceStates.UNPAIRED
            pausedUntilUtcMs = null
            pauseRetryAttempt = 0
            reconnectAttempt = 0
            lastDecision = null
            usageState = UsageStateFile()
            localStore.clearCredentials()
            localStore.savePolicyBundle(policyBundle)
            localStore.saveOutbox(OutboxFile())
            localStore.saveUsageState(usageState)
        }
        wsToClose?.closeNormal(reason)
        publishSnapshot()
    }

    // --- Event-Driven Foreground Tracking & Single-Shot Exact-Deadline Scheduler ---

    fun displayNameForPackage(packageId: String): String = synchronized(stateLock) {
        usageState.installedApps.firstOrNull { it.packageId == packageId }?.displayName ?: packageId
    }

    fun categoryForPackage(packageId: String): String = synchronized(stateLock) {
        usageState.installedApps.firstOrNull { it.packageId == packageId }?.category
            ?: UsageStatsCollector.inferCategoryHint(packageId)
    }

    fun onForegroundAppChanged(
        packageId: String,
        displayName: String? = null,
        category: String? = null,
    ): EvalResult? {
        val pkg = packageId.trim()
        if (pkg.isEmpty()) return null

        val nowUtcMs = clock.nowUtcMs()
        val nowMonoMs = clock.monotonicElapsedMs()
        val tzMin = clock.timezoneOffsetMin()

        var urgentFlushNeeded = false
        var batchThresholdHit = false
        var flushJobToStart: Job? = null
        var blockCallbackPayload: Triple<String, String, EvalResult>? = null
        var warnCallbackPayload: Triple<String, String, EvalResult>? = null
        val evalResult: EvalResult

        synchronized(stateLock) {
            if (!credentials.paired) return null

            rollLocalMidnightLocked(nowUtcMs, tzMin)

            // Finalize previous active session if switching to a different app
            val prev = usageState.activeSession
            if (prev != null && prev.packageId != pkg) {
                finalizeActiveSessionLocked(nowUtcMs, nowMonoMs, "app_switched")
                softBlockBypassedPackage = null
            }

            if (presenceState == PresenceStates.PAUSED) {
                pausedForegroundPackage = pkg
                val res = EvalResult(Decision.ALLOW, tier = 1, reason = "monitoring_paused")
                lastDecision = res
                publishSnapshotLocked()
                return res
            }
            pausedForegroundPackage = null

            val resolvedName = displayName?.takeIf { it.isNotBlank() }
                ?: usageState.installedApps.firstOrNull { it.packageId == pkg }?.displayName
                ?: pkg
            val resolvedCat = normalizeCategory(
                category?.takeIf { it.isNotBlank() }
                    ?: usageState.installedApps.firstOrNull { it.packageId == pkg }?.category
                    ?: UsageStatsCollector.inferCategoryHint(pkg)
            ).ifBlank { "other" }

            // Check soft-block bypass for this foreground session
            val rawEval = evaluatePackageLocked(pkg, resolvedCat, nowUtcMs, nowMonoMs, tzMin)
            evalResult = if (rawEval.decision == Decision.SOFT_BLOCK && softBlockBypassedPackage == pkg) {
                rawEval.copy(decision = Decision.ALLOW, reason = "soft_block_bypassed")
            } else {
                rawEval
            }
            lastDecision = evalResult

            when (evalResult.decision) {
                Decision.ALLOW, Decision.WARN -> {
                    if (usageState.activeSession?.packageId != pkg) {
                        usageState = usageState.copy(
                            activeSession = ActiveSessionRecord(
                                sessionId = "ses_${UUID.randomUUID()}",
                                packageId = pkg,
                                displayName = resolvedName,
                                category = resolvedCat,
                                startedAtUtcMs = nowUtcMs,
                                startedMonoMs = nowMonoMs,
                                accumulatedMs = 0L,
                                timezoneOffsetMin = tzMin,
                            )
                        )
                    }
                    if (evalResult.decision == Decision.WARN && evalResult.warnKey.isNotEmpty()) {
                        recordWarningFiredLocked(pkg, resolvedCat, evalResult, nowUtcMs, nowMonoMs)
                        warnCallbackPayload = Triple(pkg, resolvedName, evalResult)
                    }
                    armQuotaDeadlineLocked(evalResult.nextDeadlineSec)
                }
                Decision.HARD_BLOCK, Decision.SOFT_BLOCK -> {
                    quotaJob?.cancel()
                    quotaJob = null
                    if (usageState.activeSession != null) {
                        finalizeActiveSessionLocked(nowUtcMs, nowMonoMs, "policy_blocked")
                    }
                    if (evalResult.reason == "session_limit_exhausted" && evalResult.cooldownSec > 0L && evalResult.ruleId.isNotEmpty()) {
                        val adjustedNow = nowUtcMs - serverSkewMs
                        val updatedCd = usageState.cooldownUntilByRule.toMutableMap()
                        updatedCd[evalResult.ruleId] = adjustedNow + evalResult.cooldownSec * 1000L
                        usageState = usageState.copy(cooldownUntilByRule = updatedCd)
                    }
                    if (evalResult.decision == Decision.HARD_BLOCK) {
                        enqueueEventLocked(
                            TelemetryEnvelope(
                                eventId = "evt_${UUID.randomUUID()}",
                                deviceId = credentials.deviceId,
                                moduleId = MODULE_ID_APP_USAGE,
                                eventType = "hard_block_triggered",
                                schemaVersion = 1,
                                occurredAt = formatInstantUtc(nowUtcMs),
                                monotonicMs = nowMonoMs,
                                payload = buildJsonObject {
                                    put("package_id", pkg)
                                    put("category", resolvedCat)
                                    put("rule_id", evalResult.ruleId)
                                    put("rule_type", evalResult.ruleType)
                                    put("reason", evalResult.reason)
                                },
                            )
                        )
                        urgentFlushNeeded = true
                    }
                    blockCallbackPayload = Triple(pkg, resolvedName, evalResult)
                }
            }

            localStore.saveUsageState(usageState)
            batchThresholdHit = outbox.size >= protocolConfig.batchMaxEvents
            flushJobToStart = armBatchFlushTimerIfNeededLocked()
        }

        flushJobToStart?.start()
        publishSnapshot()

        warnCallbackPayload?.let { (p, n, r) -> onWarnEnforced(p, n, r) }
        blockCallbackPayload?.let { (p, n, r) ->
            onBlockEnforced(p, n, r)
            if (!YueGuardAccessibilityService.triggerBlockForCurrentApp(p, n, r)) {
                onBlockFallback(p, n, r)
            }
        }

        if ((urgentFlushNeeded || batchThresholdHit) && networkGate.state == GateState.ACTIVE_ONLINE) {
            launchBackgroundFlush()
        }

        return evalResult
    }

    private fun armQuotaDeadlineLocked(nextDeadlineSec: Long) {
        quotaJob?.cancel()
        quotaJob = null
        if (nextDeadlineSec <= 0L ||
            networkGate.state != GateState.ACTIVE_ONLINE ||
            !credentials.paired ||
            presenceState == PresenceStates.PAUSED
        ) {
            return
        }
        val gen = quotaGeneration.incrementAndGet()
        val delayMs = nextDeadlineSec * 1000L + 25L
        quotaJob = scope.launch {
            delay(delayMs)
            onQuotaDeadlineFired(gen)
        }
    }

    private fun onQuotaDeadlineFired(expectedGen: Long) {
        if (quotaGeneration.get() != expectedGen || networkGate.state != GateState.ACTIVE_ONLINE) return
        val nowUtcMs = clock.nowUtcMs()
        val nowMonoMs = clock.monotonicElapsedMs()
        val tzMin = clock.timezoneOffsetMin()

        var blockCallbackPayload: Triple<String, String, EvalResult>? = null
        var warnCallbackPayload: Triple<String, String, EvalResult>? = null
        var urgentFlushNeeded = false

        synchronized(stateLock) {
            if (quotaGeneration.get() != expectedGen ||
                networkGate.state != GateState.ACTIVE_ONLINE ||
                !credentials.paired ||
                presenceState == PresenceStates.PAUSED
            ) {
                return
            }
            val active = usageState.activeSession ?: return
            rollLocalMidnightLocked(nowUtcMs, tzMin)

            val eval = evaluatePackageLocked(active.packageId, active.category, nowUtcMs, nowMonoMs, tzMin)
            val effectiveEval = if (eval.decision == Decision.SOFT_BLOCK && softBlockBypassedPackage == active.packageId) {
                eval.copy(decision = Decision.ALLOW, reason = "soft_block_bypassed")
            } else {
                eval
            }
            lastDecision = effectiveEval

            when (effectiveEval.decision) {
                Decision.HARD_BLOCK, Decision.SOFT_BLOCK -> {
                    finalizeActiveSessionLocked(nowUtcMs, nowMonoMs, "policy_blocked")
                    if (effectiveEval.reason == "session_limit_exhausted" &&
                        effectiveEval.cooldownSec > 0L &&
                        effectiveEval.ruleId.isNotEmpty()
                    ) {
                        val adjustedNow = nowUtcMs - serverSkewMs
                        val updatedCd = usageState.cooldownUntilByRule.toMutableMap()
                        updatedCd[effectiveEval.ruleId] = adjustedNow + effectiveEval.cooldownSec * 1000L
                        usageState = usageState.copy(cooldownUntilByRule = updatedCd)
                    }
                    if (effectiveEval.decision == Decision.HARD_BLOCK) {
                        enqueueEventLocked(
                            TelemetryEnvelope(
                                eventId = "evt_${UUID.randomUUID()}",
                                deviceId = credentials.deviceId,
                                moduleId = MODULE_ID_APP_USAGE,
                                eventType = "hard_block_triggered",
                                schemaVersion = 1,
                                occurredAt = formatInstantUtc(nowUtcMs),
                                monotonicMs = nowMonoMs,
                                payload = buildJsonObject {
                                    put("package_id", active.packageId)
                                    put("category", active.category)
                                    put("rule_id", effectiveEval.ruleId)
                                    put("rule_type", effectiveEval.ruleType)
                                    put("reason", effectiveEval.reason)
                                },
                            )
                        )
                        urgentFlushNeeded = true
                    }
                    blockCallbackPayload = Triple(active.packageId, active.displayName, effectiveEval)
                }
                Decision.WARN -> {
                    if (effectiveEval.warnKey.isNotEmpty()) {
                        recordWarningFiredLocked(active.packageId, active.category, effectiveEval, nowUtcMs, nowMonoMs)
                        warnCallbackPayload = Triple(active.packageId, active.displayName, effectiveEval)
                    }
                    // Re-evaluate immediately after recording fired warning to get next tightest deadline
                    val nextEval = evaluatePackageLocked(active.packageId, active.category, nowUtcMs, nowMonoMs, tzMin)
                    armQuotaDeadlineLocked(nextEval.nextDeadlineSec)
                }
                Decision.ALLOW -> {
                    armQuotaDeadlineLocked(effectiveEval.nextDeadlineSec)
                }
            }
            localStore.saveUsageState(usageState)
        }

        publishSnapshot()

        warnCallbackPayload?.let { (p, n, r) -> onWarnEnforced(p, n, r) }
        blockCallbackPayload?.let { (p, n, r) ->
            onBlockEnforced(p, n, r)
            if (!YueGuardAccessibilityService.triggerBlockForCurrentApp(p, n, r)) {
                onBlockFallback(p, n, r)
            }
        }

        if (urgentFlushNeeded && networkGate.state == GateState.ACTIVE_ONLINE) {
            launchBackgroundFlush()
        }
    }

    private fun recordWarningFiredLocked(
        packageId: String,
        category: String,
        eval: EvalResult,
        nowUtcMs: Long,
        nowMonoMs: Long,
    ) {
        if (eval.warnKey.isEmpty() || eval.warnKey in usageState.firedWarnThresholds) return
        usageState = usageState.copy(firedWarnThresholds = usageState.firedWarnThresholds + eval.warnKey)
        enqueueEventLocked(
            TelemetryEnvelope(
                eventId = "evt_${UUID.randomUUID()}",
                deviceId = credentials.deviceId,
                moduleId = MODULE_ID_APP_USAGE,
                eventType = "quota_warning",
                schemaVersion = 1,
                occurredAt = formatInstantUtc(nowUtcMs),
                monotonicMs = nowMonoMs,
                payload = buildJsonObject {
                    put("package_id", packageId)
                    put("category", category)
                    put("rule_id", eval.ruleId)
                    put("remaining_sec", eval.remainingSec)
                    put("warn_threshold_sec", eval.warnThresholdSec)
                    put("reason", eval.reason)
                },
            )
        )
    }

    private fun evaluatePackageLocked(
        packageId: String,
        @Suppress("UNUSED_PARAMETER") category: String,
        nowUtcMs: Long,
        nowMonoMs: Long,
        tzMin: Int,
    ): EvalResult {
        val active = usageState.activeSession
        val activeTotalElapsedMs = if (active != null) {
            maxOf(0L, nowMonoMs - active.startedMonoMs) + active.accumulatedMs
        } else {
            0L
        }
        val activeElapsedMs = if (active != null && active.packageId == packageId) {
            activeTotalElapsedMs
        } else {
            0L
        }
        val pkgUsedMs = (usageState.dailyAppUsedMs[packageId] ?: 0L) + activeElapsedMs
        val globalUsedMs = usageState.dailyGlobalUsedMs + activeTotalElapsedMs

        val pkgUsedTodayMsMap = usageState.dailyAppUsedMs.toMutableMap()
        if (active != null) {
            pkgUsedTodayMsMap[active.packageId] = (usageState.dailyAppUsedMs[active.packageId] ?: 0L) + activeTotalElapsedMs
        }
        pkgUsedTodayMsMap[packageId] = pkgUsedMs
        val pkgUsedTodayMap = pkgUsedTodayMsMap.mapValues { it.value / 1000L }

        val groupUsedSec = mutableMapOf<String, Long>()
        for ((groupKey, pkgs) in usageState.appGroups) {
            var sumMs = 0L
            for (p in pkgs) {
                sumMs += usageState.dailyAppUsedMs[p] ?: 0L
                if (active != null && active.packageId == p) {
                    sumMs += maxOf(0L, nowMonoMs - active.startedMonoMs) + active.accumulatedMs
                }
            }
            groupUsedSec[groupKey] = sumMs / 1000L
        }

        val mergedGrants = policyBundle.activeGrants + usageState.localGrants
        val effectiveBundle = policyBundle.copy(activeGrants = mergedGrants)

        val input = EvalInput(
            packageId = packageId,
            nowUtcMs = nowUtcMs,
            serverSkewMs = serverSkewMs,
            timezoneOffsetMin = tzMin,
            packageUsedTodaySec = pkgUsedMs / 1000L,
            packageUsedTodayMap = pkgUsedTodayMap,
            packageUsedTodayMsMap = pkgUsedTodayMsMap,
            groupUsedTodaySec = groupUsedSec,
            globalUsedTodaySec = globalUsedMs / 1000L,
            continuousSessionSec = activeElapsedMs / 1000L,
            cooldownUntilByRuleMs = usageState.cooldownUntilByRule,
            appGroups = usageState.appGroups,
            firedWarnings = usageState.firedWarnThresholds.toSet(),
        )
        return PolicyEvaluator.evaluate(effectiveBundle, input)
    }

    private fun rollLocalMidnightLocked(nowUtcMs: Long, tzMin: Int) {
        val adjustedMs = nowUtcMs - serverSkewMs
        val today = currentLocalDateStr(adjustedMs, tzMin)
        if (usageState.localDate.isEmpty()) {
            usageState = usageState.copy(localDate = today, timezoneOffsetMin = tzMin)
            return
        }
        if (usageState.localDate != today) {
            usageState = usageState.copy(
                localDate = today,
                timezoneOffsetMin = tzMin,
                dailyAppUsedMs = emptyMap(),
                dailyCategoryUsedMs = emptyMap(),
                dailyGlobalUsedMs = 0L,
                firedWarnThresholds = emptyList(),
            )
        }
    }

    private fun finalizeActiveSessionLocked(nowUtcMs: Long, nowMonoMs: Long, terminationReason: String) {
        val active = usageState.activeSession ?: return
        val durMs = maxOf(0L, nowMonoMs - active.startedMonoMs) + active.accumulatedMs
        usageState = usageState.copy(activeSession = null)
        if (durMs > 0L) {
            appendUsageSessionLocked(active, nowUtcMs, durMs, terminationReason, nowMonoMs)
        }
    }

    private fun appendUsageSessionLocked(
        session: ActiveSessionRecord,
        endedAtUtcMs: Long,
        durationMs: Long,
        terminationReason: String,
        monoMs: Long,
    ) {
        val slices = MidnightSplitter.splitSessionByLocalMidnight(
            startedAtUtcMs = session.startedAtUtcMs,
            durationMs = durationMs,
            timezoneOffsetMin = session.timezoneOffsetMin,
        )
        val today = usageState.localDate
        val todayMs = slices.filter { it.localDate == today }.sumOf { it.durationMs }
            .let { if (today.isEmpty()) durationMs else it }

        if (todayMs > 0L) {
            val appMap = usageState.dailyAppUsedMs.toMutableMap()
            appMap[session.packageId] = (appMap[session.packageId] ?: 0L) + todayMs
            val catMap = usageState.dailyCategoryUsedMs.toMutableMap()
            catMap[session.category] = (catMap[session.category] ?: 0L) + todayMs
            usageState = usageState.copy(
                dailyAppUsedMs = appMap,
                dailyCategoryUsedMs = catMap,
                dailyGlobalUsedMs = usageState.dailyGlobalUsedMs + todayMs,
            )
        }

        if (credentials.paired && credentials.deviceId.isNotBlank()) {
            enqueueEventLocked(
                TelemetryEnvelope(
                    eventId = "evt_${UUID.randomUUID()}",
                    deviceId = credentials.deviceId,
                    moduleId = MODULE_ID_APP_USAGE,
                    eventType = "usage_session_recorded",
                    schemaVersion = 1,
                    occurredAt = formatInstantUtc(endedAtUtcMs),
                    monotonicMs = monoMs,
                    payload = buildJsonObject {
                        put("session_id", session.sessionId)
                        put("package_id", session.packageId)
                        put("display_name", session.displayName)
                        put("category", session.category)
                        put("started_at", formatInstantUtc(session.startedAtUtcMs))
                        put("ended_at", formatInstantUtc(endedAtUtcMs))
                        put("duration_ms", durationMs.coerceIn(1L, 604_800_000L))
                        put("timezone_offset_min", session.timezoneOffsetMin.coerceIn(-720, 840))
                        put("termination_reason", terminationReason)
                        put("source", "realtime_event")
                    },
                )
            )
        }
    }

    private fun enqueueEventLocked(event: TelemetryEnvelope) {
        outbox.add(event)
        localStore.saveOutbox(OutboxFile(outbox.toList()))
    }

    private fun armBatchFlushTimerIfNeededLocked(): Job? {
        if (outbox.isEmpty() ||
            networkGate.state != GateState.ACTIVE_ONLINE ||
            !credentials.paired ||
            presenceState == PresenceStates.PAUSED
        ) {
            return null
        }
        if (flushJob?.let { !it.isCompleted && !it.isCancelled } == true) return null
        val intervalMs = (protocolConfig.batchFlushIntervalSec.coerceAtLeast(1) * 1000L)
        lateinit var myJob: Job
        myJob = scope.launch(start = CoroutineStart.LAZY) {
            delay(intervalMs)
            val shouldFlush = synchronized(stateLock) {
                if (flushJob !== myJob) return@synchronized false
                flushJob = null
                outbox.isNotEmpty() &&
                    networkGate.state == GateState.ACTIVE_ONLINE &&
                    credentials.paired &&
                    presenceState != PresenceStates.PAUSED
            }
            if (shouldFlush) {
                try {
                    flushOutbox()
                } catch (ce: CancellationException) {
                    throw ce
                } catch (_: Exception) {
                }
                val nextFlushJob = synchronized(stateLock) {
                    if (outbox.isNotEmpty() &&
                        networkGate.state == GateState.ACTIVE_ONLINE &&
                        credentials.paired &&
                        presenceState != PresenceStates.PAUSED
                    ) {
                        armBatchFlushTimerIfNeededLocked()
                    } else {
                        null
                    }
                }
                nextFlushJob?.start()
            }
        }
        flushJob = myJob
        return myJob
    }

    private fun cancelAllTimersLocked() {
        quotaGeneration.incrementAndGet()
        quotaJob?.cancel()
        quotaJob = null
        flushJob?.cancel()
        flushJob = null
        reconnectJob?.cancel()
        reconnectJob = null
        pauseResumeJob?.cancel()
        pauseResumeJob = null
        wakeSyncJob?.cancel()
        wakeSyncJob = null
        policyUpdateJob?.cancel()
        policyUpdateJob = null
        pendingPolicyUpdate = null
        activeWsSession?.stopHeartbeat()
    }

    private fun cancelAllTimersLockedSafe() = synchronized(stateLock) {
        cancelAllTimersLocked()
    }

    // --- Standby Lifecycle (Zero-Standby-Network Guarantee) ---

    suspend fun enterStandby(reason: String = "screen_off"): StandbyEnterResult = standbyMutex.withLock {
        if (networkGate.state == GateState.STANDBY_SILENT) {
            return StandbyEnterResult(GateState.STANDBY_SILENT, standbyAckReceived = false)
        }

        networkGate.beginPreStandbyFlush()

        val ws: DeviceWsSession?
        val batchToFlush: List<TelemetryEnvelope>
        val stateSeq: Long
        val nowUtcMs = clock.nowUtcMs()
        val nowMonoMs = clock.monotonicElapsedMs()

        synchronized(stateLock) {
            cancelAllTimersLocked()
            finalizeActiveSessionLocked(nowUtcMs, nowMonoMs, "screen_off_standby")
            stateSeq = usageState.stateSeq + 1L
            usageState = usageState.copy(stateSeq = stateSeq)
            localStore.saveUsageState(usageState)
            ws = activeWsSession
            batchToFlush = outbox.take(500)
        }

        val totalBudgetMs = protocolConfig.standbyFlushTimeoutMs.coerceAtLeast(100L)
        val deadlineMs = System.currentTimeMillis() + totalBudgetMs
        var standbyAckReceived = false

        if (ws != null && ws.isOpen) {
            // Step 1: Bounded single pre-standby telemetry batch flush
            if (batchToFlush.isNotEmpty()) {
                val halfBudget = maxOf(50L, totalBudgetMs / 2)
                try {
                    val batchId = "b_${UUID.randomUUID()}"
                    ws.sendTelemetryBatchAndAwaitAck(
                        batchId = batchId,
                        deviceWallTime = formatInstantUtc(clock.nowUtcMs()),
                        events = batchToFlush,
                        timeoutMs = halfBudget,
                        allowPreStandby = true,
                    )
                    pruneAckedOutbox(batchToFlush.map { it.eventId }.toSet())
                } catch (_: Exception) {
                    // Keep events safely in durable outbox.json for wake flush.
                }
            }

            // Step 2: Send state_transition(to_state="STANDBY") & await bounded standby_ack
            val remaining = (deadlineMs - System.currentTimeMillis()).coerceAtLeast(50L)
            try {
                val ack = ws.sendStandbyTransitionAndAwaitAck(
                    stateSeq = stateSeq,
                    reason = reason,
                    clientTs = formatInstantUtc(clock.nowUtcMs()),
                    timeoutMs = remaining,
                )
                standbyAckReceived = ack != null
            } catch (_: Exception) {
            }
        }

        // Step 3: ALWAYS tear down any active/handshaking WS session with code 4001!
        val sessionToClose = synchronized(stateLock) {
            val s = activeWsSession
            activeWsSession = null
            pauseCommandSession = null
            pausedForegroundPackage = null
            s
        }
        val closeWait = if (standbyAckReceived) 250L else 50L
        sessionToClose?.closeForStandby(closeWaitMs = closeWait)
        if (ws != null && ws !== sessionToClose) {
            ws.closeForStandby(closeWaitMs = closeWait)
        }

        // Step 4: Enter hard STANDBY_SILENT & publish STANDBY snapshot before disk fsync
        synchronized(stateLock) {
            presenceState = PresenceStates.STANDBY
            pauseCommandSession = null
            pausedForegroundPackage = null
        }
        networkGate.enterStandbySilent()
        YueGuardAccessibilityService.resetLastObservedPackage()
        publishSnapshot()

        synchronized(stateLock) {
            localStore.saveRuntimeMarker(
                RuntimeMarkerFile(
                    cleanExit = false,
                    startedAt = formatInstantUtc(nowUtcMs),
                    lastSeenAt = formatInstantUtc(nowUtcMs),
                    wasStandby = true,
                )
            )
        }

        StandbyEnterResult(networkGate.state, standbyAckReceived)
    }

    suspend fun wakeFromStandby() {
        val wakeOnlineJob: Job
        val shouldConnect: Boolean
        var shouldReevaluateActiveApp = false
        standbyMutex.withLock {
            networkGate.wakeToActive()
            YueGuardAccessibilityService.resetLastObservedPackage()
            wakeOnlineJob = networkGate.snapshotStateAndJobs().onlineJob
            synchronized(stateLock) {
                reconnectAttempt = 0
                pauseRetryAttempt = 0
                if (activeWsSession == null || pauseCommandSession !== activeWsSession) {
                    pauseCommandSession = null
                }
                if (credentials.paired && presenceState == PresenceStates.STANDBY) {
                    val perms = effectivePermissions()
                    presenceState = if (perms.allGranted()) PresenceStates.ACTIVE else PresenceStates.PERMISSION_REVOKED
                }
                localStore.saveRuntimeMarker(
                    RuntimeMarkerFile(
                        cleanExit = false,
                        startedAt = formatInstantUtc(clock.nowUtcMs()),
                        lastSeenAt = formatInstantUtc(clock.nowUtcMs()),
                        wasStandby = false,
                    )
                )
                val active = usageState.activeSession
                if (active != null && credentials.paired && presenceState != PresenceStates.PAUSED) {
                    val eval = evaluatePackageLocked(
                        active.packageId,
                        active.category,
                        clock.nowUtcMs(),
                        clock.monotonicElapsedMs(),
                        clock.timezoneOffsetMin(),
                    )
                    when (eval.decision) {
                        Decision.ALLOW, Decision.WARN -> {
                            if (eval.nextDeadlineSec > 0L) {
                                armQuotaDeadlineLocked(eval.nextDeadlineSec)
                            }
                        }
                        Decision.HARD_BLOCK, Decision.SOFT_BLOCK -> {
                            shouldReevaluateActiveApp = true
                        }
                    }
                }
                shouldConnect = credentials.paired &&
                    credentials.deviceToken.isNotBlank() &&
                    (activeWsSession?.isOpen != true || outbox.isNotEmpty())
            }
            publishSnapshot()
        }

        if (shouldReevaluateActiveApp) {
            reevaluateActiveAppAfterPolicyChange()
        }
        if (shouldConnect) {
            launchWakeSync(wakeOnlineJob)
        }
    }

    // --- Device WebSocket Connection & Lifecycle ---

    suspend fun connectDeviceWs(): Boolean {
        if (networkGate.state != GateState.ACTIVE_ONLINE) return false
        val creds: CredentialsFile
        val hello: HelloMessage
        synchronized(stateLock) {
            if (!credentials.paired || credentials.deviceToken.isBlank()) return false
            if (activeWsSession?.isOpen == true) return true
            creds = credentials
            hello = HelloMessage(
                connectionId = "conn_${UUID.randomUUID()}",
                appVersion = APP_VERSION_NAME,
                platform = APP_PLATFORM_ANDROID,
                capabilities = DEFAULT_CAPABILITIES,
                policyVersion = policyBundle.policyVersion,
                timezoneOffsetMin = clock.timezoneOffsetMin(),
                deviceWallTime = formatInstantUtc(clock.nowUtcMs()),
                monotonicUptimeMs = clock.monotonicElapsedMs(),
                permissions = effectivePermissions(),
                lastExitInfo = usageState.pendingLastExitInfo,
            )
        }

        val session = wsSessionFactory(
            serverUrlProvider(),
            creds.deviceToken,
            networkGate,
            scope,
            createWsCallbacks(creds.deviceId),
        )
        val fencedHello = hello.copy(connectionId = session.connectionId)

        val previousSession = synchronized(stateLock) {
            if (networkGate.state != GateState.ACTIVE_ONLINE ||
                !credentials.paired ||
                credentials.deviceId != creds.deviceId ||
                credentials.deviceToken != creds.deviceToken
            ) {
                return false
            }
            val prev = activeWsSession
            activeWsSession = session
            pauseCommandSession = null
            if (prev !== session) {
                policyUpdateJob?.cancel()
                policyUpdateJob = null
                pendingPolicyUpdate = null
            }
            prev
        }
        previousSession?.cancelImmediately()

        val ack = try {
            session.connectAndHello(fencedHello, timeoutMs = 5_000L)
        } catch (t: Throwable) {
            var pauseJobToStart: Job? = null
            var unpairOnClose = false
            var pausedOnClose = false
            val isCurrent = synchronized(stateLock) {
                if (activeWsSession === session) {
                    activeWsSession = null
                    pauseCommandSession = null
                    policyUpdateJob?.cancel()
                    policyUpdateJob = null
                    pendingPolicyUpdate = null
                    val code = session.closeCode
                    val httpStatus = session.lastHttpStatus
                    when {
                        httpStatus == 401 || code == WsCloseCodes.DEVICE_UNPAIRED -> {
                            unpairOnClose = true
                        }
                        code == WsCloseCodes.MONITORING_PAUSED -> {
                            pausedOnClose = true
                            pauseJobToStart = handleMonitoringPausedCloseLocked()
                        }
                    }
                    true
                } else {
                    false
                }
            }
            // Defense-in-depth: strictly outside stateLock, ensure any aborted/cancelled
            // handshaking session cannot leak a socket.
            session.cancelImmediately()
            pauseJobToStart?.start()
            if (isCurrent) {
                if (unpairOnClose) {
                    handlePermanentUnpair(
                        reason = "ws_dial_closed_${session.lastHttpStatus ?: session.closeCode}",
                        expectedDeviceId = creds.deviceId,
                    )
                } else if (pausedOnClose) {
                    publishSnapshot()
                } else if ((t !is CancellationException || t is TimeoutCancellationException) &&
                    t !is StandbyNetworkBlockedException &&
                    networkGate.state == GateState.ACTIVE_ONLINE &&
                    !DeviceWsSession.shouldSuppressReconnect(session.closeCode, session.lastHttpStatus)
                ) {
                    scheduleReconnect()
                }
            }
            if (t is CancellationException && t !is TimeoutCancellationException) throw t
            return false
        }
        // Run handleHelloAck strictly AFTER connectAndHello succeeds (matching Go ws_client.go:254-275)
        // so cancelling wakeSyncJob during GET /apps NEVER detaches an already-open activeWsSession
        // out from under enterStandby() (R2-IT5-B1).
        handleHelloAck(session, ack)
        return true
    }

    private suspend fun handleHelloAck(session: DeviceWsSession, ack: com.yueguard.android.net.HelloAckMessage) {
        val nowMs = clock.nowUtcMs()
        val serverMs = parseInstantUtcMs(ack.serverTime)
        val incomingBundle = if (!ack.policyUpToDate && ack.policyBundle != null) ack.policyBundle else null

        // Pre-check session fencing & monotonic policyVersion BEFORE any AppGroups HTTP fetch.
        val (sessionStillActive, needGroupSync, deviceId) = synchronized(stateLock) {
            if (!credentials.paired || activeWsSession !== session || networkGate.state != GateState.ACTIVE_ONLINE) {
                return@synchronized Triple(false, false, "")
            }
            val bundleFresh = incomingBundle != null && incomingBundle.policyVersion >= policyBundle.policyVersion
            val syncGroups = bundleFresh &&
                (usageState.appGroups.isNotEmpty() || PolicyEvaluator.bundleReferencesAppGroups(incomingBundle!!))
            Triple(true, syncGroups, credentials.deviceId)
        }
        if (!sessionStillActive) return

        // Sync AppGroups BEFORE persisting bundle & sending policy_ack if needed!
        if (needGroupSync && incomingBundle != null) {
            syncAppGroupsBestEffort(
                expectedDeviceId = deviceId,
                expectedSession = session,
                forPolicyVersion = incomingBundle.policyVersion,
            )
        }

        var shouldSendPolicyAckVersion: Long? = null
        var shouldReevaluateActiveApp = false
        var hasPendingOutbox = false
        var flushJobToStart: Job? = null
        synchronized(stateLock) {
            // Connection-ID / session pointer & deviceId fencing!
            if (!credentials.paired ||
                credentials.deviceId != deviceId ||
                activeWsSession !== session ||
                networkGate.state != GateState.ACTIVE_ONLINE
            ) {
                return
            }
            reconnectAttempt = 0
            protocolConfig = ack.config
            if (serverMs != null) {
                serverTimeOffsetMs = serverMs - nowMs
            }
            serverSkewMs = ack.clockSkewMs
            if (usageState.pendingLastExitInfo != null) {
                usageState = usageState.copy(pendingLastExitInfo = null)
            }
            val perms = effectivePermissions()
            // Server rejects hello with 4005 whenever paused, so an authoritative hello_ack on a
            // session that has NOT received control_command("pause") proves monitoring is active
            // (R2-IT6-B1/C2-IT6-D1), while preserving PAUSED on same-session split-TCP pause (C2-IT4-N1).
            if (pauseCommandSession !== session) {
                val wasPaused = (presenceState == PresenceStates.PAUSED)
                presenceState = if (perms.allGranted()) PresenceStates.ACTIVE else PresenceStates.PERMISSION_REVOKED
                pausedUntilUtcMs = null
                pauseRetryAttempt = 0
                pauseCommandSession = null
                pauseResumeJob?.cancel()
                pauseResumeJob = null
                if (wasPaused || pausedForegroundPackage != null || usageState.activeSession != null) {
                    shouldReevaluateActiveApp = true
                }
            }
            // Strict monotonic policyVersion fence (C1-IT3-D1): reject strictly stale bundles.
            if (incomingBundle != null && incomingBundle.policyVersion >= policyBundle.policyVersion) {
                policyBundle = incomingBundle
                localStore.savePolicyBundle(incomingBundle)
                shouldSendPolicyAckVersion = incomingBundle.policyVersion
                if (presenceState != PresenceStates.PAUSED) {
                    shouldReevaluateActiveApp = true
                }
            }
            localStore.saveUsageState(usageState)
            hasPendingOutbox = credentials.paired && outbox.isNotEmpty() && presenceState != PresenceStates.PAUSED
            if (hasPendingOutbox) {
                flushJobToStart = armBatchFlushTimerIfNeededLocked()
            }
        }

        flushJobToStart?.start()
        if (shouldSendPolicyAckVersion != null) {
            try {
                session.sendPolicyAck(shouldSendPolicyAckVersion!!)
            } catch (_: Exception) {
            }
        }
        if (shouldReevaluateActiveApp) {
            reevaluateActiveAppAfterPolicyChange()
        }

        publishSnapshot()

        // Drain non-empty durable outbox immediately on automatic WS reconnect / hello_ack (C1-IT3-D2),
        // matching Go agent `ws_client.go:438-440` while preserving 0-byte silence in STANDBY_SILENT & PAUSED.
        if (hasPendingOutbox && networkGate.state == GateState.ACTIVE_ONLINE) {
            val stillEligible = synchronized(stateLock) {
                activeWsSession === session &&
                    credentials.paired &&
                    presenceState != PresenceStates.PAUSED &&
                    outbox.isNotEmpty()
            }
            if (stillEligible) {
                launchBackgroundFlush()
            }
        }
    }

    private suspend fun syncAppGroupsBestEffort(
        expectedDeviceId: String? = null,
        expectedSession: DeviceWsSession? = null,
        forPolicyVersion: Long? = null,
    ) {
        val creds = synchronized(stateLock) {
            if (!credentials.paired || credentials.deviceToken.isBlank() || networkGate.state != GateState.ACTIVE_ONLINE) {
                return@synchronized null
            }
            if (expectedDeviceId != null && credentials.deviceId != expectedDeviceId) return@synchronized null
            if (expectedSession != null && activeWsSession !== expectedSession) return@synchronized null
            if (forPolicyVersion != null && forPolicyVersion < policyBundle.policyVersion) return@synchronized null
            credentials
        } ?: return
        try {
            val resp = client.getDeviceApps(creds.deviceToken, creds.deviceId, isDeviceToken = true)
            val groupsMap = buildMap<String, List<String>> {
                for (g in resp.appGroups) {
                    if (g.id.isNotBlank()) put(g.id, g.packages)
                    if (g.name.isNotBlank()) put(g.name, g.packages)
                }
            }
            synchronized(stateLock) {
                if (!credentials.paired || credentials.deviceId != creds.deviceId) return@synchronized
                if (networkGate.state != GateState.ACTIVE_ONLINE) return@synchronized
                if (expectedSession != null && activeWsSession !== expectedSession) return@synchronized
                if (forPolicyVersion != null) {
                    if (forPolicyVersion < policyBundle.policyVersion) return@synchronized
                    val newer = pendingPolicyUpdate
                    if (newer != null && newer.first === activeWsSession && newer.second.policyVersion > forPolicyVersion) {
                        return@synchronized
                    }
                }
                usageState = usageState.copy(appGroups = groupsMap)
                localStore.saveUsageState(usageState)
            }
        } catch (ce: CancellationException) {
            throw ce
        } catch (_: Exception) {
        }
    }

    suspend fun syncInstalledAppsBestEffort() {
        val collector = usageStatsCollector ?: return
        val creds = synchronized(stateLock) { credentials }
        if (!creds.paired || creds.deviceToken.isBlank() || networkGate.state != GateState.ACTIVE_ONLINE) return
        val apps = collector.collectInstalledApps(includeSystemApps = false).map { it.toDto() }
        val stillCurrent = synchronized(stateLock) {
            if (!credentials.paired || credentials.deviceId != creds.deviceId) return@synchronized false
            usageState = usageState.copy(installedApps = apps)
            localStore.saveUsageState(usageState)
            true
        }
        if (stillCurrent && apps.isNotEmpty()) {
            try {
                client.syncInstalledApps(creds.deviceToken, creds.deviceId, apps)
            } catch (_: Exception) {
            }
        }
    }

    suspend fun refreshPolicyConditional(): PolicyFetchResult {
        val (creds, cachedHash) = synchronized(stateLock) { credentials to policyBundle.policyHash }
        if (!creds.paired || creds.deviceToken.isBlank()) {
            return PolicyFetchResult.NotModified
        }
        val res = client.getPolicy(
            token = creds.deviceToken,
            deviceId = creds.deviceId,
            isDeviceToken = true,
            ifNoneMatchHashOrEtag = cachedHash.takeIf { it.isNotBlank() },
        )
        if (res is PolicyFetchResult.Updated) {
            // Pre-check monotonic policyVersion fence BEFORE calling syncAppGroupsBestEffort (C1-IT3-D1).
            val (eligible, needGroupSync) = synchronized(stateLock) {
                if (!credentials.paired || credentials.deviceId != creds.deviceId) {
                    return@synchronized false to false
                }
                if (res.bundle.policyVersion < policyBundle.policyVersion) {
                    return@synchronized false to false
                }
                true to (usageState.appGroups.isNotEmpty() || PolicyEvaluator.bundleReferencesAppGroups(res.bundle))
            }
            if (!eligible) {
                return res
            }
            if (needGroupSync) {
                syncAppGroupsBestEffort(
                    expectedDeviceId = creds.deviceId,
                    forPolicyVersion = res.bundle.policyVersion,
                )
            }
            val committed = synchronized(stateLock) {
                if (!credentials.paired || credentials.deviceId != creds.deviceId) {
                    return@synchronized false
                }
                if (res.bundle.policyVersion < policyBundle.policyVersion) {
                    return@synchronized false
                }
                policyBundle = res.bundle
                localStore.savePolicyBundle(res.bundle)
                true
            }
            if (committed) {
                reevaluateActiveAppAfterPolicyChange()
                publishSnapshot()
            }
        }
        return res
    }

    private fun reevaluateActiveAppAfterPolicyChange() {
        val target = synchronized(stateLock) {
            if (!credentials.paired || presenceState == PresenceStates.PAUSED) {
                return@synchronized null
            }
            val active = usageState.activeSession
            val pkg = active?.packageId ?: pausedForegroundPackage
            pausedForegroundPackage = null
            if (pkg == null) null else Triple(pkg, active?.displayName, active?.category)
        } ?: return
        onForegroundAppChanged(target.first, target.second, target.third)
    }

    private fun enqueuePolicyUpdate(session: DeviceWsSession, bundle: PolicyBundle) {
        var jobToStart: Job? = null
        synchronized(stateLock) {
            if (!credentials.paired || activeWsSession !== session || networkGate.state != GateState.ACTIVE_ONLINE) return
            if (bundle.policyVersion < policyBundle.policyVersion) return
            val existing = pendingPolicyUpdate
            if (existing != null &&
                existing.first === session &&
                bundle.policyVersion < existing.second.policyVersion
            ) {
                return
            }
            pendingPolicyUpdate = session to bundle
            val hasLiveWorker = policyUpdateJob?.let { !it.isCompleted && !it.isCancelled } == true
            if (!hasLiveWorker) {
                val job = scope.launch(start = CoroutineStart.LAZY) {
                    drainPendingPolicyUpdates()
                }
                policyUpdateJob = job
                jobToStart = job
            }
        }
        jobToStart?.start()
    }

    private suspend fun drainPendingPolicyUpdates() {
        val myJob = coroutineContext[Job]
        try {
            policyUpdateMutex.withLock {
                while (true) {
                    val work: PendingPolicyWork? = synchronized(stateLock) {
                        val next = pendingPolicyUpdate
                        if (next == null) {
                            if (policyUpdateJob === myJob) {
                                policyUpdateJob = null
                            }
                            return@withLock
                        }
                        pendingPolicyUpdate = null
                        val (session, bundle) = next
                        if (!credentials.paired ||
                            credentials.deviceId.isBlank() ||
                            activeWsSession !== session ||
                            networkGate.state != GateState.ACTIVE_ONLINE ||
                            bundle.policyVersion < policyBundle.policyVersion
                        ) {
                            return@synchronized null
                        }
                        PendingPolicyWork(
                            session = session,
                            bundle = bundle,
                            needGroupSync = usageState.appGroups.isNotEmpty() ||
                                PolicyEvaluator.bundleReferencesAppGroups(bundle),
                            deviceId = credentials.deviceId,
                        )
                    }
                    if (work == null) continue

                    if (work.needGroupSync) {
                        syncAppGroupsBestEffort(
                            expectedDeviceId = work.deviceId,
                            expectedSession = work.session,
                            forPolicyVersion = work.bundle.policyVersion,
                        )
                    }

                    val committed = synchronized(stateLock) {
                        if (!credentials.paired ||
                            credentials.deviceId != work.deviceId ||
                            activeWsSession !== work.session ||
                            networkGate.state != GateState.ACTIVE_ONLINE
                        ) {
                            return@synchronized false
                        }
                        if (work.bundle.policyVersion < policyBundle.policyVersion) {
                            return@synchronized false
                        }
                        val newer = pendingPolicyUpdate
                        if (newer != null &&
                            newer.first === work.session &&
                            newer.second.policyVersion > work.bundle.policyVersion
                        ) {
                            return@synchronized false
                        }
                        policyBundle = work.bundle
                        localStore.savePolicyBundle(work.bundle)
                        true
                    }
                    if (!committed) continue

                    try {
                        work.session.sendPolicyAck(work.bundle.policyVersion)
                    } catch (_: Exception) {
                    }
                    reevaluateActiveAppAfterPolicyChange()
                    publishSnapshot()
                }
            }
        } finally {
            var restartJob: Job? = null
            synchronized(stateLock) {
                if (policyUpdateJob === myJob) {
                    policyUpdateJob = null
                }
                val remaining = pendingPolicyUpdate
                val hasLiveWorker = policyUpdateJob?.let { !it.isCompleted && !it.isCancelled } == true
                if (remaining != null &&
                    !hasLiveWorker &&
                    credentials.paired &&
                    activeWsSession === remaining.first &&
                    networkGate.state == GateState.ACTIVE_ONLINE
                ) {
                    val job = scope.launch(start = CoroutineStart.LAZY) {
                        drainPendingPolicyUpdates()
                    }
                    policyUpdateJob = job
                    restartJob = job
                }
            }
            restartJob?.start()
        }
    }

    private fun createWsCallbacks(sessionDeviceId: String): DeviceWsCallbacks = object : DeviceWsCallbacks {
        override fun onPolicyUpdate(session: DeviceWsSession, bundle: PolicyBundle) {
            enqueuePolicyUpdate(session, bundle)
        }

        override fun onControlCommand(session: DeviceWsSession, command: ControlCommandMessage) {
            // Apply pause/resume state transitions SYNCHRONOUSLY under stateLock before returning
            // to OkHttp's reader thread so an immediately-following WS Close 4005 can NEVER race
            // ahead, clear activeWsSession, and drop pausedUntilUtcMs / pauseResumeJob!
            when (command.commandType) {
                "pause" -> {
                    val resumeAtStr = (command.payload["resume_at"] as? JsonPrimitive)?.contentOrNull
                    val durationSec = (command.payload["duration_sec"] as? JsonPrimitive)?.longOrNull ?: 0L
                    val parsedResumeMs = parseInstantUtcMs(resumeAtStr)
                    var pauseJobToStart: Job? = null
                    val applied = synchronized(stateLock) {
                        if (activeWsSession !== session) return@synchronized false
                        val maxSaneResumeMs = if (durationSec > 0L) serverNowMsLocked() + durationSec * 1000L else null
                        val resumeMs = when {
                            parsedResumeMs != null && maxSaneResumeMs != null && parsedResumeMs > maxSaneResumeMs + 500L ->
                                maxSaneResumeMs
                            parsedResumeMs != null -> parsedResumeMs
                            else -> maxSaneResumeMs
                        }
                        presenceState = PresenceStates.PAUSED
                        pausedUntilUtcMs = resumeMs
                        pauseCommandSession = session
                        pauseRetryAttempt = 0
                        quotaGeneration.incrementAndGet()
                        quotaJob?.cancel()
                        quotaJob = null
                        flushJob?.cancel()
                        flushJob = null
                        reconnectJob?.cancel()
                        reconnectJob = null
                        if (resumeMs != null) {
                            pauseJobToStart = armPauseResumeTimerLocked(resumeMs)
                        }
                        true
                    }
                    pauseJobToStart?.start()
                    if (applied) {
                        publishSnapshot()
                    }
                }
                "resume" -> {
                    var hasPendingOutbox = false
                    var flushJobToStart: Job? = null
                    val applied = synchronized(stateLock) {
                        if (activeWsSession !== session) return@synchronized false
                        val perms = effectivePermissions()
                        presenceState = if (perms.allGranted()) PresenceStates.ACTIVE else PresenceStates.PERMISSION_REVOKED
                        pausedUntilUtcMs = null
                        pauseRetryAttempt = 0
                        pauseCommandSession = null
                        pauseResumeJob?.cancel()
                        pauseResumeJob = null
                        hasPendingOutbox = credentials.paired && outbox.isNotEmpty()
                        if (hasPendingOutbox) {
                            flushJobToStart = armBatchFlushTimerIfNeededLocked()
                        }
                        true
                    }
                    flushJobToStart?.start()
                    if (applied) {
                        publishSnapshot()
                        scope.launch {
                            reevaluateActiveAppAfterPolicyChange()
                            if (hasPendingOutbox && networkGate.state == GateState.ACTIVE_ONLINE) {
                                val stillEligible = synchronized(stateLock) {
                                    activeWsSession === session &&
                                        credentials.paired &&
                                        presenceState != PresenceStates.PAUSED &&
                                        outbox.isNotEmpty()
                                }
                                if (stillEligible) {
                                    launchBackgroundFlush()
                                }
                            }
                        }
                    }
                }
                "unpair" -> {
                    val isCurrent = synchronized(stateLock) {
                        activeWsSession === session && credentials.deviceId == sessionDeviceId
                    }
                    if (isCurrent) {
                        scope.launch {
                            handlePermanentUnpair(
                                reason = "control_command_unpair",
                                expectedDeviceId = sessionDeviceId,
                            )
                        }
                    }
                }
                "sync_inventory" -> {
                    val isCurrent = synchronized(stateLock) {
                        activeWsSession === session && credentials.deviceId == sessionDeviceId
                    }
                    if (isCurrent) {
                        scope.launch {
                            syncInstalledAppsBestEffort()
                        }
                    }
                }
            }
        }

        override fun onSessionClosed(session: DeviceWsSession, closeCode: Int, httpStatus: Int?, cause: Throwable?) {
            var pauseJobToStart: Job? = null
            val action: String = synchronized(stateLock) {
                if (activeWsSession !== session) return
                activeWsSession = null
                pauseCommandSession = null
                policyUpdateJob?.cancel()
                policyUpdateJob = null
                pendingPolicyUpdate = null
                when {
                    httpStatus == 401 || closeCode == WsCloseCodes.DEVICE_UNPAIRED -> "unpair"
                    closeCode == WsCloseCodes.MONITORING_PAUSED -> {
                        pauseJobToStart = handleMonitoringPausedCloseLocked()
                        "paused"
                    }
                    DeviceWsSession.shouldSuppressReconnect(closeCode, httpStatus) -> "suppressed"
                    else -> "reconnect"
                }
            }
            pauseJobToStart?.start()

            when (action) {
                "unpair" -> {
                    scope.launch {
                        handlePermanentUnpair(
                            reason = "ws_closed_$closeCode",
                            expectedDeviceId = sessionDeviceId,
                        )
                    }
                }
                "paused", "suppressed" -> {
                    publishSnapshot()
                }
                "reconnect" -> {
                    publishSnapshot()
                    scheduleReconnect()
                }
            }
        }
    }

    private fun serverNowMsLocked(): Long = clock.nowUtcMs() + serverTimeOffsetMs

    private fun handleMonitoringPausedCloseLocked(): Job? {
        presenceState = PresenceStates.PAUSED
        quotaGeneration.incrementAndGet()
        quotaJob?.cancel()
        quotaJob = null
        flushJob?.cancel()
        flushJob = null
        reconnectJob?.cancel()
        reconnectJob = null
        val hasLivePauseTimer = pauseResumeJob?.let { !it.isCompleted && !it.isCancelled } == true
        if (hasLivePauseTimer || !credentials.paired || networkGate.state != GateState.ACTIVE_ONLINE) {
            return null
        }
        val serverNowMs = serverNowMsLocked()
        val resumeMs = pausedUntilUtcMs
        return if (resumeMs != null && resumeMs > serverNowMs) {
            armPauseResumeTimerLocked(resumeMs)
        } else {
            val attempt = pauseRetryAttempt++
            val backoffMs = (500L shl attempt.coerceAtMost(6)).coerceAtMost(30_000L)
            armPauseResumeAfterDelayLocked(backoffMs)
        }
    }

    private fun armPauseResumeTimerLocked(resumeMs: Long): Job? {
        val delayMs = (resumeMs - serverNowMsLocked() + 150L).coerceAtLeast(50L)
        return armPauseResumeAfterDelayLocked(delayMs)
    }

    private fun armPauseResumeAfterDelayLocked(delayMs: Long): Job? {
        if (!credentials.paired || networkGate.state != GateState.ACTIVE_ONLINE) return null
        pauseResumeJob?.cancel()
        pauseResumeJob = null
        val safeDelayMs = delayMs.coerceAtLeast(50L)
        lateinit var myJob: Job
        myJob = scope.launch(start = CoroutineStart.LAZY) {
            delay(safeDelayMs)
            var alreadyOpen = false
            var hasPendingOutbox = false
            var openFlushJobToStart: Job? = null
            val (wasCurrent, shouldDial) = synchronized(stateLock) {
                if (pauseResumeJob !== myJob) return@synchronized false to false
                pauseResumeJob = null
                if (!credentials.paired || networkGate.state != GateState.ACTIVE_ONLINE) {
                    return@synchronized true to false
                }
                val perms = effectivePermissions()
                presenceState = if (perms.allGranted()) PresenceStates.ACTIVE else PresenceStates.PERMISSION_REVOKED
                alreadyOpen = activeWsSession?.isOpen == true
                if (alreadyOpen) {
                    pausedUntilUtcMs = null
                    pauseRetryAttempt = 0
                    pauseCommandSession = null
                    hasPendingOutbox = outbox.isNotEmpty()
                    if (hasPendingOutbox) {
                        openFlushJobToStart = armBatchFlushTimerIfNeededLocked()
                    }
                    true to false
                } else {
                    true to true
                }
            }
            openFlushJobToStart?.start()
            if (!wasCurrent) return@launch
            publishSnapshot()
            if (alreadyOpen) {
                reevaluateActiveAppAfterPolicyChange()
                if (hasPendingOutbox && networkGate.state == GateState.ACTIVE_ONLINE) {
                    launchBackgroundFlush()
                }
            } else if (shouldDial) {
                val connected = connectDeviceWs()
                if (!connected) {
                    var flushJobToStart: Job? = null
                    val shouldReevaluateOffline = synchronized(stateLock) {
                        val activeOnline = credentials.paired &&
                            networkGate.state == GateState.ACTIVE_ONLINE &&
                            presenceState != PresenceStates.PAUSED &&
                            presenceState != PresenceStates.STANDBY &&
                            presenceState != PresenceStates.UNPAIRED
                        if (activeOnline && outbox.isNotEmpty()) {
                            flushJobToStart = armBatchFlushTimerIfNeededLocked()
                        }
                        activeOnline && (usageState.activeSession != null || pausedForegroundPackage != null)
                    }
                    flushJobToStart?.start()
                    if (shouldReevaluateOffline) {
                        reevaluateActiveAppAfterPolicyChange()
                    }
                }
            }
        }
        pauseResumeJob = myJob
        return myJob
    }

    private fun scheduleReconnect() {
        var jobToStart: Job? = null
        synchronized(stateLock) {
            if (!credentials.paired ||
                networkGate.state != GateState.ACTIVE_ONLINE ||
                presenceState == PresenceStates.PAUSED
            ) {
                return
            }
            if (reconnectJob?.let { !it.isCompleted && !it.isCancelled } == true) return
            val delayMs = DeviceWsSession.computeReconnectDelayMs(
                attempt = reconnectAttempt,
                graceWindowSec = protocolConfig.graceWindowSec,
            )
            reconnectAttempt++
            lateinit var myJob: Job
            myJob = scope.launch(start = CoroutineStart.LAZY) {
                delay(delayMs)
                val shouldConnect = synchronized(stateLock) {
                    if (reconnectJob !== myJob) return@synchronized false
                    reconnectJob = null
                    credentials.paired &&
                        networkGate.state == GateState.ACTIVE_ONLINE &&
                        presenceState != PresenceStates.PAUSED &&
                        activeWsSession?.isOpen != true
                }
                if (shouldConnect) {
                    connectDeviceWs()
                }
            }
            reconnectJob = myJob
            jobToStart = myJob
        }
        jobToStart?.start()
    }

    // --- Outbox Flushing ---

    fun outboxSize(): Int = synchronized(stateLock) { outbox.size }

    @Throws(StandbyNetworkBlockedException::class)
    suspend fun flushOutbox(): Int = flushMutex.withLock {
        if (networkGate.state == GateState.STANDBY_SILENT) {
            networkGate.recordStandbyBlock()
            throw StandbyNetworkBlockedException()
        }
        val (creds, snapshotEvents, ws) = synchronized(stateLock) {
            Triple(credentials, outbox.toList(), activeWsSession)
        }
        if (!creds.paired || creds.deviceToken.isBlank() || snapshotEvents.isEmpty()) {
            return 0
        }

        var totalFlushed = 0
        var offset = 0
        while (offset < snapshotEvents.size) {
            if (networkGate.state != GateState.ACTIVE_ONLINE) {
                if (networkGate.state == GateState.STANDBY_SILENT) {
                    networkGate.recordStandbyBlock()
                    throw StandbyNetworkBlockedException()
                }
                break
            }
            val end = minOf(offset + 500, snapshotEvents.size)
            val chunk = snapshotEvents.subList(offset, end)
            val batchId = "b_${UUID.randomUUID()}"
            val wallTime = formatInstantUtc(clock.nowUtcMs())

            var sentOk = false
            if (ws != null && ws.isOpen) {
                try {
                    ws.sendTelemetryBatchAndAwaitAck(
                        batchId = batchId,
                        deviceWallTime = wallTime,
                        events = chunk,
                        timeoutMs = 4_000L,
                        allowPreStandby = false,
                    )
                    sentOk = true
                } catch (e: StandbyNetworkBlockedException) {
                    throw e
                } catch (_: Exception) {
                    sentOk = false
                }
            }

            if (!sentOk && networkGate.state == GateState.ACTIVE_ONLINE) {
                client.sendTelemetryBatch(
                    deviceToken = creds.deviceToken,
                    deviceId = creds.deviceId,
                    batch = TelemetryBatchRequest(
                        batchId = batchId,
                        deviceWallTime = wallTime,
                        events = chunk,
                    ),
                )
                sentOk = true
            }

            if (sentOk) {
                pruneAckedOutbox(chunk.map { it.eventId }.toSet())
                totalFlushed += chunk.size
                offset = end
            } else {
                break
            }
        }
        publishSnapshot()
        totalFlushed
    }

    private fun pruneAckedOutbox(ackedIds: Set<String>) {
        synchronized(stateLock) {
            outbox.removeAll { it.eventId in ackedIds }
            localStore.saveOutbox(OutboxFile(outbox.toList()))
            if (outbox.isEmpty()) {
                flushJob?.cancel()
                flushJob = null
            }
        }
    }

    // --- Offline 8-Digit HMAC Unlock, Soft-Block Bypass, Extra-Time Request, PIN Verify ---

    fun redeemOfflineUnlockCode(code: String, packageId: String): OfflineUnlockResult {
        val nowUtcMs = clock.nowUtcMs()
        val nowMonoMs = clock.monotonicElapsedMs()
        val cleanCode = code.trim()
        val pkgOrWildcard = packageId.trim().ifEmpty { "*" }

        var flushJobToStart: Job? = null
        val result = synchronized(stateLock) {
            if (!credentials.paired || credentials.offlineUnlockSecret.isBlank()) {
                return@synchronized OfflineUnlockResult.Invalid("设备尚未配对")
            }
            val verifyNowMs = nowUtcMs + serverTimeOffsetMs
            val verified = OfflineUnlockVerifier.verifyCode(
                secret = credentials.offlineUnlockSecret,
                deviceId = credentials.deviceId,
                rawCode = cleanCode,
                nowUtcMs = verifyNowMs,
            )
            if (!verified.valid) {
                return@synchronized OfflineUnlockResult.Invalid("解锁码无效或已过期")
            }

            val replayKey = OfflineUnlockVerifier.replayKey(verified.matchedSlot, cleanCode)
            if (replayKey in redeemedCodes.codes) {
                return@synchronized OfflineUnlockResult.AlreadyUsed()
            }

            val durSec = verified.durationBucketMin * 60L
            val adjustedNowMs = nowUtcMs - serverSkewMs
            val grantId = "grt_off_${UUID.randomUUID()}"
            val localGrant = TemporaryGrant(
                id = grantId,
                grantId = grantId,
                deviceId = credentials.deviceId,
                moduleId = MODULE_ID_APP_USAGE,
                grantType = "offline_unlock",
                durationSec = durSec,
                overrideHardBlock = true,
                expiresAt = formatInstantUtc(adjustedNowMs + durSec * 1000L),
                createdAt = formatInstantUtc(nowUtcMs),
                payload = buildJsonObject {
                    put("package_id", pkgOrWildcard)
                    put("extra_sec", durSec)
                    put("offline", true)
                },
            )

            val updatedRedeemed = redeemedCodes.codes.toMutableMap()
            updatedRedeemed[replayKey] = RedeemedOfflineCodeRecord(
                slot = verified.matchedSlot,
                code = cleanCode,
                bucketMin = verified.durationBucketMin,
                packageId = pkgOrWildcard,
                redeemedAt = formatInstantUtc(nowUtcMs),
            )
            redeemedCodes = redeemedCodes.copy(codes = updatedRedeemed)
            localStore.saveRedeemedCodes(redeemedCodes)

            usageState = usageState.copy(localGrants = usageState.localGrants + localGrant)
            localStore.saveUsageState(usageState)

            enqueueEventLocked(
                TelemetryEnvelope(
                    eventId = "evt_${UUID.randomUUID()}",
                    deviceId = credentials.deviceId,
                    moduleId = MODULE_ID_APP_USAGE,
                    eventType = "offline_unlock_redeemed",
                    schemaVersion = 1,
                    occurredAt = formatInstantUtc(nowUtcMs),
                    monotonicMs = nowMonoMs,
                    payload = buildJsonObject {
                        put("package_id", pkgOrWildcard)
                        put("duration_bucket_min", verified.durationBucketMin)
                        put("duration_sec", durSec)
                        put("slot", verified.matchedSlot)
                        put("grant_id", grantId)
                    },
                )
            )
            // Arm coalesced flush timer when ACTIVE_ONLINE (and not PAUSED) so wildcard "*"
            // unlocks flush on schedule while preserving 0-byte silence in STANDBY_SILENT & PAUSED.
            if (networkGate.state == GateState.ACTIVE_ONLINE &&
                credentials.paired &&
                presenceState != PresenceStates.PAUSED
            ) {
                flushJobToStart = armBatchFlushTimerIfNeededLocked()
            }
            OfflineUnlockResult.Success(verified.durationBucketMin, localGrant)
        }

        flushJobToStart?.start()
        publishSnapshot()
        if (result is OfflineUnlockResult.Success && pkgOrWildcard != "*") {
            onForegroundAppChanged(pkgOrWildcard)
        }
        return result
    }

    fun recordSoftBlockBypass(packageId: String, ruleId: String, reason: String) {
        val nowUtcMs = clock.nowUtcMs()
        val nowMonoMs = clock.monotonicElapsedMs()
        val pkg = packageId.trim()
        if (pkg.isEmpty()) return
        val cat = categoryForPackage(pkg)

        synchronized(stateLock) {
            if (!credentials.paired) return
            softBlockBypassedPackage = pkg
            enqueueEventLocked(
                TelemetryEnvelope(
                    eventId = "evt_${UUID.randomUUID()}",
                    deviceId = credentials.deviceId,
                    moduleId = MODULE_ID_APP_USAGE,
                    eventType = "soft_block_bypassed",
                    schemaVersion = 1,
                    occurredAt = formatInstantUtc(nowUtcMs),
                    monotonicMs = nowMonoMs,
                    payload = buildJsonObject {
                        put("package_id", pkg)
                        put("category", cat)
                        put("rule_id", ruleId)
                        put("reason", reason)
                    },
                )
            )
        }
        // Reset AccessibilityService dedup cache and immediately resume foreground session
        // tracking for the bypassed app so post-bypass usage continues to be timed & recorded.
        YueGuardAccessibilityService.resetLastObservedPackage()
        onForegroundAppChanged(pkg)
        publishSnapshot()
        if (networkGate.state == GateState.ACTIVE_ONLINE) {
            launchBackgroundFlush()
        }
    }

    suspend fun requestExtraTime(packageId: String, requestedSec: Long, reason: String): UnlockRequestDto {
        val creds = synchronized(stateLock) { credentials }
        if (!creds.paired || creds.deviceToken.isBlank()) {
            throw IllegalStateException("Device is not paired")
        }
        return client.createUnlockRequest(
            deviceToken = creds.deviceToken,
            deviceId = creds.deviceId,
            packageId = packageId,
            requestedSec = requestedSec,
            reason = reason,
        )
    }

    /**
     * Verifies Guardian Protection PIN:
     * - Online-first ONLY when `ACTIVE_ONLINE && paired`
     * - In `STANDBY_SILENT` (or on transport error): NEVER touches `NetworkGate` (0 requests,
     *   0 `standbyBlockedAttempts` increment), verifying offline via pure-Java Argon2id PHC
     *   with exact 3-strike exponential lockout (`30s -> 120s -> 600s`) + `tamper.auth_failed`!
     */
    suspend fun verifyGuardianPin(pin: String): PinVerifyUiResult {
        val creds = synchronized(stateLock) { credentials }

        if (networkGate.state == GateState.ACTIVE_ONLINE && creds.paired && creds.deviceToken.isNotBlank()) {
            try {
                val resp = client.verifyPin(
                    token = creds.deviceToken,
                    deviceId = creds.deviceId,
                    pin = pin,
                    isDeviceToken = true,
                )
                if (resp.valid) {
                    synchronized(stateLock) {
                        usageState = usageState.copy(
                            pinFailedAttempts = 0,
                            pinLockoutLevel = 0,
                            pinLockedUntilUtcMs = null,
                        )
                        localStore.saveUsageState(usageState)
                    }
                    return PinVerifyUiResult.Valid
                }
            } catch (api: ApiException) {
                mirrorOnlinePinApiError(api)
                return when (api.errorCode) {
                    "INVALID_PIN" -> PinVerifyUiResult.Invalid(api.attemptsRemaining ?: 0)
                    "PIN_LOCKED" -> PinVerifyUiResult.Locked(api.retryAfterSec ?: 30L)
                    "PIN_NOT_CONFIGURED" -> PinVerifyUiResult.NotConfigured(api.message)
                    else -> PinVerifyUiResult.Error(api.message)
                }
            } catch (_: IOException) {
                // Network unreachable while ACTIVE_ONLINE -> seamlessly fall back to offline Argon2id!
            }
        }

        // Offline Argon2id PHC verification with 3-strike exponential lockout
        val nowUtcMs = clock.nowUtcMs()
        val nowMonoMs = clock.monotonicElapsedMs()
        var urgentFlush = false

        val uiResult = synchronized(stateLock) {
            val currentState = PinLockoutState(
                failedAttempts = usageState.pinFailedAttempts,
                lockoutLevel = usageState.pinLockoutLevel,
                lockedUntilUtcMs = usageState.pinLockedUntilUtcMs,
            )
            when (val outcome = GuardianPinVerifier.verifyOfflineWithLockout(
                pin = pin,
                phcHash = policyBundle.guardianPinHash,
                state = currentState,
                nowUtcMs = nowUtcMs,
            )) {
                is PinVerifyOutcome.NotConfigured -> PinVerifyUiResult.NotConfigured(outcome.reason)
                is PinVerifyOutcome.Valid -> {
                    usageState = usageState.copy(
                        pinFailedAttempts = outcome.newState.failedAttempts,
                        pinLockoutLevel = outcome.newState.lockoutLevel,
                        pinLockedUntilUtcMs = outcome.newState.lockedUntilUtcMs,
                    )
                    localStore.saveUsageState(usageState)
                    PinVerifyUiResult.Valid
                }
                is PinVerifyOutcome.Invalid -> {
                    usageState = usageState.copy(
                        pinFailedAttempts = outcome.newState.failedAttempts,
                        pinLockoutLevel = outcome.newState.lockoutLevel,
                        pinLockedUntilUtcMs = outcome.newState.lockedUntilUtcMs,
                    )
                    localStore.saveUsageState(usageState)
                    PinVerifyUiResult.Invalid(outcome.attemptsRemaining)
                }
                is PinVerifyOutcome.Locked -> {
                    usageState = usageState.copy(
                        pinFailedAttempts = outcome.newState.failedAttempts,
                        pinLockoutLevel = outcome.newState.lockoutLevel,
                        pinLockedUntilUtcMs = outcome.newState.lockedUntilUtcMs,
                    )
                    localStore.saveUsageState(usageState)
                    if (outcome.triggeredTamper && credentials.paired) {
                        enqueueEventLocked(
                            GuardianPinVerifier.buildTamperAuthFailedEvent(
                                deviceId = credentials.deviceId,
                                deviceName = credentials.deviceName,
                                lockoutLevel = outcome.lockoutLevel,
                                retryAfterSec = outcome.retryAfterSec,
                                occurredAtUtcMs = nowUtcMs,
                                monotonicMs = nowMonoMs,
                            )
                        )
                        urgentFlush = true
                    }
                    PinVerifyUiResult.Locked(outcome.retryAfterSec, outcome.triggeredTamper)
                }
            }
        }

        publishSnapshot()
        if (urgentFlush && networkGate.state == GateState.ACTIVE_ONLINE && creds.paired) {
            launchBackgroundFlush()
        }
        return uiResult
    }

    /**
     * Mirrors authoritative online 401 INVALID_PIN and 429 PIN_LOCKED outcomes into persisted local
     * lockout state so entering STANDBY_SILENT / going offline cannot reset or bypass the 3-strike lockout (BE-03 parity).
     */
    private fun mirrorOnlinePinApiError(api: ApiException) {
        val nowUtcMs = clock.nowUtcMs()
        when (api.errorCode) {
            "INVALID_PIN" -> {
                val rem = api.attemptsRemaining ?: return
                val failed = (3 - rem).coerceIn(1, 2)
                synchronized(stateLock) {
                    usageState = usageState.copy(
                        pinFailedAttempts = failed,
                        pinLockedUntilUtcMs = null,
                    )
                    localStore.saveUsageState(usageState)
                }
            }
            "PIN_LOCKED" -> {
                val retrySec = (api.retryAfterSec ?: 30L).coerceAtLeast(1L)
                val inferredLevel = when {
                    retrySec > 120L -> 3
                    retrySec > 30L -> 2
                    else -> 1
                }
                synchronized(stateLock) {
                    usageState = usageState.copy(
                        pinFailedAttempts = 0,
                        pinLockoutLevel = maxOf(1, usageState.pinLockoutLevel, inferredLevel),
                        pinLockedUntilUtcMs = nowUtcMs + retrySec * 1000L,
                    )
                    localStore.saveUsageState(usageState)
                }
            }
        }
    }

    // --- Permission Monitoring & Clean Termination ---

    fun onAccessibilityConnected(connected: Boolean) {
        accessibilityConnectedOverride = connected
        refreshPermissions()
    }

    fun refreshPermissions() {
        val perms = effectivePermissions()
        val transitionPayload: Triple<DeviceWsSession, Long, Pair<String, List<String>>>?
        synchronized(stateLock) {
            val changed = perms != usageState.permissions
            usageState = usageState.copy(permissions = perms)
            localStore.saveUsageState(usageState)

            if (!credentials.paired || networkGate.state != GateState.ACTIVE_ONLINE) {
                transitionPayload = null
            } else {
                val missing = perms.missingList()
                val toState = if (missing.isEmpty()) PresenceStates.ACTIVE else PresenceStates.PERMISSION_REVOKED
                val stateChanged = presenceState != PresenceStates.PAUSED &&
                    presenceState != PresenceStates.STANDBY &&
                    presenceState != toState
                if (presenceState != PresenceStates.PAUSED && presenceState != PresenceStates.STANDBY) {
                    presenceState = toState
                }
                val ws = activeWsSession
                if ((changed || stateChanged) && ws != null && ws.isOpen && presenceState != PresenceStates.PAUSED) {
                    val seq = usageState.stateSeq + 1L
                    usageState = usageState.copy(stateSeq = seq)
                    localStore.saveUsageState(usageState)
                    transitionPayload = Triple(ws, seq, toState to missing)
                } else {
                    transitionPayload = null
                }
            }
        }
        publishSnapshot()

        if (transitionPayload != null) {
            val (ws, seq, stateAndMissing) = transitionPayload
            val (toState, missing) = stateAndMissing
            try {
                ws.sendStateTransition(
                    stateSeq = seq,
                    toState = toState,
                    reason = if (missing.isEmpty()) "permissions_restored" else "permissions_revoked",
                    missingPermissions = missing.takeIf { it.isNotEmpty() },
                    clientTs = formatInstantUtc(clock.nowUtcMs()),
                    allowPreStandby = false,
                )
            } catch (_: Exception) {
            }
        }
    }

    /**
     * Checkpoints the active usage session durably without shutting down WebSocket or quota timers.
     * Used when the UI task is removed from recents while AccessibilityService remains active.
     */
    fun checkpointActiveSession(@Suppress("UNUSED_PARAMETER") reason: String = "task_removed") {
        val nowUtcMs = clock.nowUtcMs()
        val nowMonoMs = clock.monotonicElapsedMs()
        val tzMin = clock.timezoneOffsetMin()
        var shouldFlush = false
        synchronized(stateLock) {
            if (!credentials.paired) return
            rollLocalMidnightLocked(nowUtcMs, tzMin)
            val active = usageState.activeSession
            if (active != null) {
                val elapsedMs = maxOf(0L, nowMonoMs - active.startedMonoMs) + active.accumulatedMs
                if (elapsedMs > 0L) {
                    appendUsageSessionLocked(
                        session = active,
                        endedAtUtcMs = nowUtcMs,
                        durationMs = elapsedMs,
                        terminationReason = "checkpoint_flush",
                        monoMs = nowMonoMs,
                    )
                    // Rotate sessionId from now so subsequent finalization/checkpoints never double-count.
                    usageState = usageState.copy(
                        activeSession = active.copy(
                            sessionId = "ses_${UUID.randomUUID()}",
                            startedAtUtcMs = nowUtcMs,
                            startedMonoMs = nowMonoMs,
                            accumulatedMs = 0L,
                            timezoneOffsetMin = tzMin,
                        )
                    )
                }
                localStore.saveUsageState(usageState)
            }
            shouldFlush = outbox.isNotEmpty() &&
                networkGate.state == GateState.ACTIVE_ONLINE &&
                presenceState != PresenceStates.PAUSED
        }
        publishSnapshot()
        if (shouldFlush) {
            launchBackgroundFlush()
        }
    }

    fun onClientTerminating(reason: String = "task_removed") {
        val nowUtcMs = clock.nowUtcMs()
        val nowMonoMs = clock.monotonicElapsedMs()
        val ws: DeviceWsSession?
        synchronized(stateLock) {
            cancelAllTimersLocked()
            finalizeActiveSessionLocked(nowUtcMs, nowMonoMs, "checkpoint_flush")
            localStore.saveUsageState(usageState)
            localStore.saveRuntimeMarker(
                RuntimeMarkerFile(
                    cleanExit = true,
                    startedAt = formatInstantUtc(nowUtcMs),
                    lastSeenAt = formatInstantUtc(nowUtcMs),
                    wasStandby = networkGate.state == GateState.STANDBY_SILENT,
                    exitReason = reason,
                )
            )
            ws = activeWsSession
            activeWsSession = null
            pauseCommandSession = null
            pausedForegroundPackage = null
        }
        YueGuardAccessibilityService.resetLastObservedPackage()
        if (ws != null && ws.isOpen && networkGate.state != GateState.STANDBY_SILENT) {
            try {
                ws.sendClientTerminating(reason, formatInstantUtc(nowUtcMs))
            } catch (_: Exception) {
            }
            ws.closeNormal(reason, drainTimeoutMs = 300L)
        }
        publishSnapshot()
    }

    fun shutdown() {
        cancelAllTimersLockedSafe()
        val ws = synchronized(stateLock) {
            val s = activeWsSession
            activeWsSession = null
            pauseCommandSession = null
            s
        }
        ws?.cancelImmediately()
    }

    private fun buildSnapshotLocked(): GuardUiSnapshot = GuardUiSnapshot(
        paired = credentials.paired,
        deviceId = credentials.deviceId,
        deviceName = credentials.deviceName,
        presenceState = presenceState,
        gateState = networkGate.state,
        wsConnected = activeWsSession?.isOpen == true,
        policyVersion = policyBundle.policyVersion,
        activeApp = usageState.activeSession?.packageId,
        permissions = usageState.permissions,
        networkRequestsSent = networkGate.networkRequestsSent,
        wsFramesSent = networkGate.wsFramesSent,
        standbyBlockedAttempts = networkGate.standbyBlockedAttempts,
        outboxLen = outbox.size,
        dailyAppUsedMs = usageState.dailyAppUsedMs,
        activeGrants = policyBundle.activeGrants + usageState.localGrants,
        policyBundle = policyBundle,
        appGroups = usageState.appGroups,
        lastDecision = lastDecision,
        protocolConfig = protocolConfig,
    )

    private fun publishSnapshotLocked() {
        _uiState.value = buildSnapshotLocked()
    }

    private fun publishSnapshot() {
        _uiState.value = synchronized(stateLock) { buildSnapshotLocked() }
    }

    companion object {
        fun checkAndroidPermissions(context: Context): DevicePermissions {
            val usageOk = AndroidUsageSource(context).hasPermission()
            val overlayOk = try {
                Settings.canDrawOverlays(context)
            } catch (_: Throwable) {
                false
            }
            // Do NOT OR with isAccessibilityEnabledInSettings(): ColorOS and other OEMs keep the
            // Settings toggle ON even after killing/unbinding the AccessibilityService process.
            val a11yOk = YueGuardAccessibilityService.isServiceActive()
            return DevicePermissions(
                usageStats = usageOk,
                overlay = overlayOk,
                accessibility = a11yOk,
            )
        }

        fun isAccessibilityEnabledInSettings(context: Context): Boolean {
            return try {
                val enabled = Settings.Secure.getString(
                    context.contentResolver,
                    Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES,
                ).orEmpty()
                enabled.contains(context.packageName) && enabled.contains("YueGuardAccessibilityService")
            } catch (_: Throwable) {
                false
            }
        }
    }
}
