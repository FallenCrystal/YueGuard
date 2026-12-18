package com.yueguard.android.ui

import com.yueguard.android.engine.AppSettingsFile
import com.yueguard.android.engine.GuardianSessionFile
import com.yueguard.android.engine.LocalStore
import com.yueguard.android.guard.GuardCoordinator
import com.yueguard.android.guard.GuardUiSnapshot
import com.yueguard.android.guard.OfflineUnlockResult
import com.yueguard.android.guard.PinVerifyUiResult
import com.yueguard.android.net.AlertAcknowledgedPayload
import com.yueguard.android.net.AlertEnvelope
import com.yueguard.android.net.ApiException
import com.yueguard.android.net.CreatePolicyRuleRequest
import com.yueguard.android.net.DeviceSummary
import com.yueguard.android.net.GroupDto
import com.yueguard.android.net.GuardianWsSession
import com.yueguard.android.net.HealthResponse
import com.yueguard.android.net.InterruptionLog
import com.yueguard.android.net.OfflineUnlockCodeResponse
import com.yueguard.android.net.PairingTokenResponse
import com.yueguard.android.net.PolicyBundle
import com.yueguard.android.net.PolicyFetchResult
import com.yueguard.android.net.PolicySyncedPayload
import com.yueguard.android.net.PresenceChangedPayload
import com.yueguard.android.net.PresenceStates
import com.yueguard.android.net.RealtimeEvent
import com.yueguard.android.net.SnapshotPayload
import com.yueguard.android.net.UnlockRequestCreatedPayload
import com.yueguard.android.net.UnlockRequestDto
import com.yueguard.android.net.UnlockRequestResolvedPayload
import com.yueguard.android.net.UsageSummaryResponse
import com.yueguard.android.net.UsageUpdatedPayload
import com.yueguard.android.net.UserDto
import com.yueguard.android.net.YueGuardClient
import com.yueguard.android.net.YueGuardJson
import java.io.Closeable
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

enum class AppMode {
    ONBOARDING,
    GUARDIAN,
    GUARDED,
}

data class AppUiState(
    val serverUrl: String = "http://10.0.2.2:8080",
    val healthInfo: HealthResponse? = null,
    val appMode: AppMode = AppMode.ONBOARDING,
    val themeMode: ThemeMode = ThemeMode.SYSTEM,
    val dynamicColor: Boolean = false,
    val isLoading: Boolean = false,
    val statusMessage: String? = null,
    val errorMessage: String? = null,
    // Guardian session & live fleet
    val guardianUser: UserDto? = null,
    val guardianGroup: GroupDto? = null,
    val guardianWsConnected: Boolean = false,
    val devices: List<DeviceSummary> = emptyList(),
    val selectedDeviceId: String? = null,
    val interruptionsByDevice: Map<String, List<InterruptionLog>> = emptyMap(),
    val alerts: List<AlertEnvelope> = emptyList(),
    val unacknowledgedAlertCount: Int = 0,
    val unlockRequests: List<UnlockRequestDto> = emptyList(),
    val selectedPeriod: String = "daily",
    val usageSummary: UsageSummaryResponse? = null,
    val selectedDevicePolicy: PolicyBundle? = null,
    val latestPairingToken: PairingTokenResponse? = null,
    val latestOfflineCode: OfflineUnlockCodeResponse? = null,
    // Guarded live snapshot
    val guardSnapshot: GuardUiSnapshot = GuardUiSnapshot(),
)

/**
 * Unified state coordinator driving both Guardian Mode (管控端) and Guarded Mode (被控端)
 * within the single YueGuard Android app.
 */
class AppViewModel(
    private val localStore: LocalStore,
    private val client: YueGuardClient,
    val guardCoordinator: GuardCoordinator,
    parentScope: CoroutineScope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate),
) : Closeable {
    private val vmJob = SupervisorJob(parentScope.coroutineContext[Job])
    private val scope = CoroutineScope(parentScope.coroutineContext + vmJob)
    private val refreshMutex = Mutex()
    private val sessionLock = Any()

    @Volatile
    private var disposed: Boolean = false

    private var sessionGeneration: Long = 0L

    private val _state = MutableStateFlow(AppUiState())
    val state: StateFlow<AppUiState> = _state.asStateFlow()

    @Volatile
    private var guardianAccessToken: String = ""

    @Volatile
    private var guardianRefreshToken: String = ""

    @Volatile
    private var guardianWs: GuardianWsSession? = null

    init {
        val settings = localStore.loadAppSettings()
        val gSession = localStore.loadGuardianSession()
        val creds = localStore.loadCredentials()

        val initialTheme = runCatching { ThemeMode.valueOf(settings.themeMode) }.getOrDefault(ThemeMode.SYSTEM)
        val persistedMode = runCatching { AppMode.valueOf(settings.appMode) }.getOrDefault(AppMode.ONBOARDING)
        val initialMode = when {
            persistedMode == AppMode.GUARDIAN && gSession.isAuthenticated -> AppMode.GUARDIAN
            creds.paired -> AppMode.GUARDED
            gSession.isAuthenticated -> AppMode.GUARDIAN
            else -> persistedMode
        }

        if (initialMode == AppMode.GUARDIAN && gSession.isAuthenticated) {
            guardianAccessToken = gSession.accessToken
            guardianRefreshToken = gSession.refreshToken
        } else if (initialMode == AppMode.GUARDED) {
            // Security invariant (F12): entering or booting into Guarded mode ALWAYS purges
            // any persisted or in-memory Guardian JWTs so zero Guardian auth/WS survives!
            guardianAccessToken = ""
            guardianRefreshToken = ""
            if (gSession.accessToken.isNotBlank() || gSession.refreshToken.isNotBlank() || gSession.user != null) {
                localStore.clearGuardianSession()
            }
        }

        _state.update {
            it.copy(
                serverUrl = settings.serverUrl,
                appMode = initialMode,
                themeMode = initialTheme,
                dynamicColor = settings.dynamicColor,
                guardianUser = if (initialMode == AppMode.GUARDIAN) gSession.user else null,
                guardianGroup = if (initialMode == AppMode.GUARDIAN) gSession.group else null,
                guardSnapshot = guardCoordinator.uiState.value,
            )
        }

        scope.launch {
            guardCoordinator.uiState.collect { snap ->
                _state.update { it.copy(guardSnapshot = snap) }
            }
        }

        if (initialMode == AppMode.GUARDIAN && guardianAccessToken.isNotBlank()) {
            val initGen = synchronized(sessionLock) { sessionGeneration }
            startGuardianLiveSync(expectedGen = initGen)
        } else if (initialMode == AppMode.GUARDED && creds.paired) {
            guardCoordinator.startIfPaired()
        }
    }

    /**
     * Releases Guardian WebSocket resources, clears in-memory tokens, and cancels this ViewModel's
     * coroutine scope so no background collectors or sockets can leak.
     */
    fun dispose() {
        val wsToStop: GuardianWsSession? = synchronized(sessionLock) {
            disposed = true
            sessionGeneration++
            guardianAccessToken = ""
            guardianRefreshToken = ""
            val existing = guardianWs
            guardianWs = null
            existing
        }
        wsToStop?.stop()
        _state.update { it.copy(guardianWsConnected = false) }
        vmJob.cancel()
    }

    override fun close() = dispose()

    fun hasActiveGuardianWs(): Boolean = synchronized(sessionLock) {
        !disposed && guardianWs != null
    }

    fun clearBannerMessages() {
        _state.update { it.copy(statusMessage = null, errorMessage = null) }
    }

    fun updateServerUrl(url: String) {
        val cleaned = url.trim()
        _state.update { it.copy(serverUrl = cleaned) }
        persistSettings()
    }

    fun setThemeMode(mode: ThemeMode) {
        _state.update { it.copy(themeMode = mode) }
        persistSettings()
    }

    fun setDynamicColor(enabled: Boolean) {
        _state.update { it.copy(dynamicColor = enabled) }
        persistSettings()
    }

    private fun persistSettings() {
        val cur = _state.value
        localStore.saveAppSettings(
            AppSettingsFile(
                serverUrl = cur.serverUrl,
                appMode = cur.appMode.name,
                themeMode = cur.themeMode.name,
                dynamicColor = cur.dynamicColor,
            )
        )
    }

    private sealed class RefreshOutcome {
        data class Refreshed(val accessToken: String) : RefreshOutcome()
        data object TerminalAuthFailure : RefreshOutcome()
        data object TransientFailure : RefreshOutcome()
    }

    private fun expireGuardianSession(
        expectedGen: Long,
        message: String = "Guardian session expired. Please sign in again.",
    ) {
        val wsToStop = synchronized(sessionLock) {
            if (disposed || sessionGeneration != expectedGen || _state.value.appMode != AppMode.GUARDIAN) {
                return
            }
            sessionGeneration++
            guardianAccessToken = ""
            guardianRefreshToken = ""
            val existingWs = guardianWs
            guardianWs = null
            localStore.clearGuardianSession()
            _state.update {
                it.copy(
                    isLoading = false,
                    appMode = AppMode.ONBOARDING,
                    guardianUser = null,
                    guardianGroup = null,
                    guardianWsConnected = false,
                    devices = emptyList(),
                    alerts = emptyList(),
                    unlockRequests = emptyList(),
                    usageSummary = null,
                    selectedDevicePolicy = null,
                    latestPairingToken = null,
                    latestOfflineCode = null,
                    errorMessage = message,
                    statusMessage = null,
                )
            }
            persistSettings()
            existingWs
        }
        wsToStop?.stop()
    }

    private suspend fun <T> withGuardianAuth(block: suspend (accessToken: String) -> T): T {
        val (gen, token, hasRefresh) = synchronized(sessionLock) {
            if (disposed || _state.value.appMode != AppMode.GUARDIAN) {
                Triple(-1L, "", false)
            } else {
                Triple(sessionGeneration, guardianAccessToken, guardianRefreshToken.isNotBlank())
            }
        }
        if (token.isBlank()) throw IllegalStateException("Guardian not authenticated")
        return try {
            block(token)
        } catch (api: ApiException) {
            val isUnauthorized = api.statusCode == 401 && api.errorCode == "UNAUTHORIZED"
            if (!isUnauthorized) {
                throw api
            }
            if (!hasRefresh) {
                expireGuardianSession(expectedGen = gen)
                throw api
            }
            when (val outcome = refreshGuardianTokensLocked(failedAccessToken = token, expectedGen = gen)) {
                is RefreshOutcome.Refreshed -> {
                    try {
                        block(outcome.accessToken)
                    } catch (retryApi: ApiException) {
                        if (retryApi.statusCode == 401 && retryApi.errorCode == "UNAUTHORIZED") {
                            expireGuardianSession(expectedGen = gen)
                        }
                        throw retryApi
                    }
                }
                is RefreshOutcome.TerminalAuthFailure -> {
                    expireGuardianSession(expectedGen = gen)
                    throw api
                }
                is RefreshOutcome.TransientFailure -> {
                    throw api
                }
            }
        }
    }

    private suspend fun refreshGuardianTokensLocked(
        failedAccessToken: String,
        expectedGen: Long? = null,
    ): RefreshOutcome = refreshMutex.withLock {
        val (gen, refreshTok, alreadyRotatedToken) = synchronized(sessionLock) {
            if (disposed || _state.value.appMode != AppMode.GUARDIAN) {
                return@withLock RefreshOutcome.TransientFailure
            }
            if (expectedGen != null && sessionGeneration != expectedGen) {
                return@withLock RefreshOutcome.TransientFailure
            }
            if (guardianAccessToken.isNotBlank() && guardianAccessToken != failedAccessToken) {
                Triple(sessionGeneration, "", guardianAccessToken as String?)
            } else {
                Triple(sessionGeneration, guardianRefreshToken, null as String?)
            }
        }
        if (alreadyRotatedToken != null) return@withLock RefreshOutcome.Refreshed(alreadyRotatedToken)
        if (refreshTok.isBlank()) return@withLock RefreshOutcome.TerminalAuthFailure
        return@withLock try {
            val resp = client.refresh(refreshTok)
            val stored = synchronized(sessionLock) {
                if (disposed || _state.value.appMode != AppMode.GUARDIAN || sessionGeneration != gen) {
                    return@synchronized null
                }
                guardianAccessToken = resp.accessToken
                guardianRefreshToken = resp.refreshToken
                val cur = _state.value
                localStore.saveGuardianSession(
                    GuardianSessionFile(
                        accessToken = resp.accessToken,
                        refreshToken = resp.refreshToken,
                        user = cur.guardianUser,
                        group = cur.guardianGroup,
                    )
                )
                resp.accessToken
            }
            if (stored != null) RefreshOutcome.Refreshed(stored) else RefreshOutcome.TransientFailure
        } catch (api: ApiException) {
            if (api.statusCode == 401 || api.statusCode == 403) {
                RefreshOutcome.TerminalAuthFailure
            } else {
                RefreshOutcome.TransientFailure
            }
        } catch (_: Exception) {
            RefreshOutcome.TransientFailure
        }
    }

    fun checkServerHealth() {
        scope.launch {
            _state.update { it.copy(isLoading = true, errorMessage = null, statusMessage = null) }
            runCatching { client.health() }
                .onSuccess { h ->
                    _state.update {
                        it.copy(
                            isLoading = false,
                            healthInfo = h,
                            statusMessage = "Connected to YueGuard v${h.version} (modules: ${h.registeredModules.joinToString()})",
                        )
                    }
                }
                .onFailure { err ->
                    _state.update {
                        it.copy(isLoading = false, healthInfo = null, errorMessage = "Server check failed: ${err.message}")
                    }
                }
        }
    }

    // --- Guardian Auth ---

    fun guardianLogin(email: String, password: String) {
        val startGen = synchronized(sessionLock) {
            if (disposed) return
            sessionGeneration
        }
        scope.launch {
            val stillCurrent = synchronized(sessionLock) {
                if (disposed || sessionGeneration != startGen) return@synchronized false
                _state.update { it.copy(isLoading = true, errorMessage = null, statusMessage = null) }
                true
            }
            if (!stillCurrent) return@launch
            runCatching { client.login(email.trim(), password) }
                .onSuccess { resp ->
                    applyGuardianSession(resp.accessToken, resp.refreshToken, resp.user, resp.group, expectedPreGen = startGen)
                }
                .onFailure { err ->
                    synchronized(sessionLock) {
                        if (disposed || sessionGeneration != startGen) return@onFailure
                        _state.update { it.copy(isLoading = false, errorMessage = err.message ?: "Login failed") }
                    }
                }
        }
    }

    fun guardianRegister(email: String, password: String, displayName: String, groupName: String) {
        val cleanEmail = email.trim()
        if (cleanEmail.isBlank()) {
            _state.update { it.copy(errorMessage = "Email is required") }
            return
        }
        if (password.length < 8) {
            _state.update { it.copy(errorMessage = "Password must be at least 8 characters") }
            return
        }
        val effectiveDisplayName = displayName.trim().ifBlank {
            cleanEmail.substringBefore('@').ifBlank { "Guardian" }
        }
        val startGen = synchronized(sessionLock) {
            if (disposed) return
            sessionGeneration
        }
        scope.launch {
            val stillCurrent = synchronized(sessionLock) {
                if (disposed || sessionGeneration != startGen) return@synchronized false
                _state.update { it.copy(isLoading = true, errorMessage = null, statusMessage = null) }
                true
            }
            if (!stillCurrent) return@launch
            runCatching {
                client.register(
                    email = cleanEmail,
                    password = password,
                    displayName = effectiveDisplayName,
                    groupName = groupName.trim().ifBlank { null },
                )
            }.onSuccess { resp ->
                applyGuardianSession(resp.accessToken, resp.refreshToken, resp.user, resp.group, expectedPreGen = startGen)
            }.onFailure { err ->
                synchronized(sessionLock) {
                    if (disposed || sessionGeneration != startGen) return@onFailure
                    _state.update { it.copy(isLoading = false, errorMessage = err.message ?: "Registration failed") }
                }
            }
        }
    }

    private fun applyGuardianSession(
        access: String,
        refresh: String,
        user: UserDto,
        group: GroupDto,
        expectedPreGen: Long? = null,
    ) {
        val targetGen: Long = synchronized(sessionLock) {
            if (disposed) return
            if (expectedPreGen != null && sessionGeneration != expectedPreGen) return
            sessionGeneration++
            guardianAccessToken = access
            guardianRefreshToken = refresh
            localStore.saveGuardianSession(GuardianSessionFile(access, refresh, user, group))
            _state.update {
                it.copy(
                    isLoading = false,
                    appMode = AppMode.GUARDIAN,
                    guardianUser = user,
                    guardianGroup = group,
                    statusMessage = "Signed in as ${user.displayName.ifBlank { user.email }}",
                )
            }
            persistSettings()
            sessionGeneration
        }
        startGuardianLiveSync(expectedGen = targetGen)
    }

    fun signOutGuardian() {
        val (access, refresh, wsToStop) = synchronized(sessionLock) {
            sessionGeneration++
            val acc = guardianAccessToken
            val ref = guardianRefreshToken
            guardianAccessToken = ""
            guardianRefreshToken = ""
            val existingWs = guardianWs
            guardianWs = null
            localStore.clearGuardianSession()
            _state.update {
                it.copy(
                    isLoading = false,
                    appMode = AppMode.ONBOARDING,
                    guardianUser = null,
                    guardianGroup = null,
                    guardianWsConnected = false,
                    devices = emptyList(),
                    alerts = emptyList(),
                    unlockRequests = emptyList(),
                    usageSummary = null,
                    selectedDevicePolicy = null,
                    latestPairingToken = null,
                    latestOfflineCode = null,
                    statusMessage = "Signed out",
                )
            }
            persistSettings()
            Triple(acc, ref, existingWs)
        }
        wsToStop?.stop()
        if (access.isNotBlank() && !disposed) {
            scope.launch {
                runCatching { client.logout(access, refresh.ifBlank { null }) }
            }
        }
    }

    /**
     * Switches to Guarded Mode and strictly purges all local Guardian JWTs (F12 invariant).
     */
    fun switchToGuardedMode() {
        val wsToStop = synchronized(sessionLock) {
            sessionGeneration++
            guardianAccessToken = ""
            guardianRefreshToken = ""
            val existingWs = guardianWs
            guardianWs = null
            localStore.clearGuardianSession()
            _state.update {
                it.copy(
                    isLoading = false,
                    appMode = AppMode.GUARDED,
                    guardianUser = null,
                    guardianGroup = null,
                    guardianWsConnected = false,
                    statusMessage = "Switched to Guarded Mode (Guardian tokens purged)",
                    errorMessage = null,
                )
            }
            persistSettings()
            existingWs
        }
        wsToStop?.stop()
        if (!disposed) {
            guardCoordinator.startIfPaired()
        }
    }

    fun switchToOnboardingAfterPinVerified() {
        synchronized(sessionLock) {
            if (disposed) return
            sessionGeneration++
            _state.update {
                it.copy(
                    isLoading = false,
                    appMode = AppMode.ONBOARDING,
                    statusMessage = "Guardian PIN verified — choose role",
                    errorMessage = null,
                )
            }
            persistSettings()
        }
    }

    // --- Guarded Mode Actions ---

    fun pairGuardedDevice(code: String, deviceName: String) {
        val startGen = synchronized(sessionLock) {
            if (disposed) return
            sessionGeneration
        }
        scope.launch {
            val stillCurrent = synchronized(sessionLock) {
                if (disposed || sessionGeneration != startGen) return@synchronized false
                _state.update { it.copy(isLoading = true, errorMessage = null, statusMessage = null) }
                true
            }
            if (!stillCurrent) return@launch
            runCatching { guardCoordinator.pairWithCode(code.trim(), deviceName.trim()) }
                .onSuccess { creds ->
                    val wsToStop = synchronized(sessionLock) {
                        if (disposed || sessionGeneration != startGen) return@synchronized null
                        sessionGeneration++
                        guardianAccessToken = ""
                        guardianRefreshToken = ""
                        val existingWs = guardianWs
                        guardianWs = null
                        localStore.clearGuardianSession()
                        _state.update {
                            it.copy(
                                isLoading = false,
                                appMode = AppMode.GUARDED,
                                guardianUser = null,
                                guardianGroup = null,
                                guardianWsConnected = false,
                                statusMessage = "Paired as ${creds.deviceName}",
                            )
                        }
                        persistSettings()
                        existingWs
                    }
                    wsToStop?.stop()
                }
                .onFailure { err ->
                    synchronized(sessionLock) {
                        if (disposed || sessionGeneration != startGen) return@onFailure
                        _state.update { it.copy(isLoading = false, errorMessage = "Pairing failed: ${err.message}") }
                    }
                }
        }
    }

    suspend fun verifyGuardedPin(pin: String): PinVerifyUiResult = guardCoordinator.verifyGuardianPin(pin)

    fun unpairGuardedDevice(pin: String) {
        val startGen = synchronized(sessionLock) {
            if (disposed) return
            sessionGeneration
        }
        scope.launch {
            val stillCurrent = synchronized(sessionLock) {
                if (disposed || sessionGeneration != startGen) return@synchronized false
                _state.update { it.copy(isLoading = true, errorMessage = null, statusMessage = null) }
                true
            }
            if (!stillCurrent) return@launch
            runCatching { guardCoordinator.unpairWithPin(pin) }
                .onSuccess {
                    synchronized(sessionLock) {
                        if (disposed || sessionGeneration != startGen) return@onSuccess
                        sessionGeneration++
                        _state.update {
                            it.copy(
                                isLoading = false,
                                appMode = AppMode.ONBOARDING,
                                statusMessage = "Device unpaired cleanly",
                            )
                        }
                        persistSettings()
                    }
                }
                .onFailure { err ->
                    synchronized(sessionLock) {
                        if (disposed || sessionGeneration != startGen) return@onFailure
                        _state.update { it.copy(isLoading = false, errorMessage = "Unpair failed: ${err.message}") }
                    }
                }
        }
    }

    fun redeemOfflineCodeInGuarded(code: String): OfflineUnlockResult =
        guardCoordinator.redeemOfflineUnlockCode(code, "*")

    fun refreshGuardedPermissions() {
        guardCoordinator.refreshPermissions()
    }

    // --- Guardian Real-Time Stream & Fleet / Alerts / Analytics / Policy / Settings ---

    private fun startGuardianLiveSync(expectedGen: Long? = null) {
        val displacedWs: GuardianWsSession?
        val newWs: GuardianWsSession
        val targetGen: Long

        synchronized(sessionLock) {
            if (disposed || _state.value.appMode != AppMode.GUARDIAN) return
            if (expectedGen != null && sessionGeneration != expectedGen) return
            val token = guardianAccessToken
            if (token.isBlank()) return

            targetGen = sessionGeneration
            displacedWs = guardianWs
            var sessionRef: GuardianWsSession? = null
            val created = GuardianWsSession(
                serverUrl = _state.value.serverUrl,
                accessToken = token,
                httpClient = client.guardianHttpClient,
                scope = scope,
                onEvent = { ev ->
                    scope.launch {
                        val stillValid = synchronized(sessionLock) {
                            !disposed && sessionGeneration == targetGen && guardianWs === sessionRef
                        }
                        if (stillValid) {
                            handleGuardianEvent(ev)
                        }
                    }
                },
                onConnectionStateChanged = { connected ->
                    val shouldUpdate = synchronized(sessionLock) {
                        !disposed && sessionGeneration == targetGen && guardianWs === sessionRef
                    }
                    if (shouldUpdate) {
                        _state.update { it.copy(guardianWsConnected = connected) }
                    }
                },
                onAuthFailure = {
                    scope.launch {
                        when (
                            refreshGuardianTokensLocked(
                                failedAccessToken = token,
                                expectedGen = targetGen,
                            )
                        ) {
                            is RefreshOutcome.Refreshed -> startGuardianLiveSync(expectedGen = targetGen)
                            is RefreshOutcome.TerminalAuthFailure -> expireGuardianSession(expectedGen = targetGen)
                            is RefreshOutcome.TransientFailure -> {
                                // Preserve persisted Guardian session on transient 5xx / offline errors.
                            }
                        }
                    }
                },
            )
            sessionRef = created
            newWs = created
            guardianWs = created
        }

        displacedWs?.stop()

        val shouldStart = synchronized(sessionLock) {
            !disposed &&
                _state.value.appMode == AppMode.GUARDIAN &&
                sessionGeneration == targetGen &&
                guardianWs === newWs
        }
        if (shouldStart) {
            newWs.start()
            val stillCurrent = synchronized(sessionLock) {
                !disposed &&
                    _state.value.appMode == AppMode.GUARDIAN &&
                    sessionGeneration == targetGen &&
                    guardianWs === newWs
            }
            if (!stillCurrent) {
                newWs.stop()
            } else {
                refreshGuardianData()
            }
        } else {
            newWs.stop()
        }
    }

    private fun stopGuardianLiveSync() {
        val wsToStop = synchronized(sessionLock) {
            val existing = guardianWs
            guardianWs = null
            existing
        }
        wsToStop?.stop()
        _state.update { it.copy(guardianWsConnected = false) }
    }

    internal fun handleGuardianEvent(event: RealtimeEvent) {
        when (event.type) {
            "snapshot" -> {
                runCatching {
                    YueGuardJson.decodeFromString(SnapshotPayload.serializer(), event.payload.toString())
                }.onSuccess { snap ->
                    _state.update { cur ->
                        val selId = cur.selectedDeviceId ?: snap.devices.firstOrNull()?.id
                        cur.copy(
                            devices = snap.devices,
                            selectedDeviceId = selId,
                            unacknowledgedAlertCount = snap.unacknowledgedAlerts,
                        )
                    }
                }
            }
            "device.presence_changed" -> {
                runCatching {
                    YueGuardJson.decodeFromString(PresenceChangedPayload.serializer(), event.payload.toString())
                }.onSuccess { p ->
                    _state.update { cur ->
                        cur.copy(
                            devices = cur.devices.map { d ->
                                if (d.id == p.deviceId) {
                                    d.copy(
                                        presenceState = p.toState,
                                        standbySince = if (p.toState == PresenceStates.STANDBY) {
                                            p.standbySince ?: d.standbySince
                                        } else {
                                            null
                                        },
                                        lastSeenAt = p.changedAt.ifBlank { d.lastSeenAt },
                                    )
                                } else d
                            }
                        )
                    }
                }
            }
            "alert.created" -> {
                runCatching {
                    YueGuardJson.decodeFromString(AlertEnvelope.serializer(), event.payload.toString())
                }.onSuccess { alert ->
                    _state.update { cur ->
                        val alreadyPresent = cur.alerts.any { it.canonicalId == alert.canonicalId }
                        val deduped = listOf(alert) + cur.alerts.filterNot { it.canonicalId == alert.canonicalId }
                        val nextCount = if (!alreadyPresent && alert.acknowledgedAt == null) {
                            cur.unacknowledgedAlertCount + 1
                        } else {
                            cur.unacknowledgedAlertCount
                        }
                        cur.copy(
                            alerts = deduped.take(100),
                            unacknowledgedAlertCount = nextCount,
                        )
                    }
                }
            }
            "alert.acknowledged" -> {
                runCatching {
                    YueGuardJson.decodeFromString(AlertAcknowledgedPayload.serializer(), event.payload.toString())
                }.onSuccess { ack ->
                    _state.update { cur ->
                        if (ack.isAckAll) {
                            cur.copy(
                                alerts = cur.alerts.map { it.copy(acknowledgedAt = ack.acknowledgedAt) },
                                unacknowledgedAlertCount = 0,
                            )
                        } else {
                            val updated = cur.alerts.map {
                                if (it.canonicalId == ack.alertId) it.copy(acknowledgedAt = ack.acknowledgedAt) else it
                            }
                            cur.copy(
                                alerts = updated,
                                unacknowledgedAlertCount = updated.count { it.acknowledgedAt == null },
                            )
                        }
                    }
                }
            }
            "unlock_request.created" -> {
                runCatching {
                    YueGuardJson.decodeFromString(UnlockRequestCreatedPayload.serializer(), event.payload.toString())
                }.onSuccess { p ->
                    _state.update { cur ->
                        val merged = listOf(p.unlockRequest) + cur.unlockRequests.filterNot { it.id == p.unlockRequest.id }
                        cur.copy(unlockRequests = merged)
                    }
                }
            }
            "unlock_request.resolved" -> {
                runCatching {
                    YueGuardJson.decodeFromString(UnlockRequestResolvedPayload.serializer(), event.payload.toString())
                }.onSuccess { p ->
                    _state.update { cur ->
                        cur.copy(
                            unlockRequests = cur.unlockRequests.map {
                                if (it.id == p.unlockRequest.id) p.unlockRequest else it
                            }
                        )
                    }
                }
            }
            "policy.synced" -> {
                runCatching {
                    YueGuardJson.decodeFromString(PolicySyncedPayload.serializer(), event.payload.toString())
                }.onSuccess { p ->
                    _state.update { cur ->
                        cur.copy(
                            devices = cur.devices.map { d ->
                                if (d.id == p.deviceId) d.copy(policyVersion = p.policyVersion) else d
                            }
                        )
                    }
                    if (_state.value.selectedDeviceId == p.deviceId) {
                        loadDeviceAnalyticsAndPolicy(p.deviceId, _state.value.selectedPeriod)
                    }
                }
            }
            "usage.updated" -> {
                runCatching {
                    YueGuardJson.decodeFromString(UsageUpdatedPayload.serializer(), event.payload.toString())
                }.onSuccess { p ->
                    if (_state.value.selectedDeviceId == p.deviceId) {
                        loadDeviceAnalyticsAndPolicy(p.deviceId, _state.value.selectedPeriod)
                    }
                }
            }
        }
    }

    fun refreshGuardianData() {
        val (startGen, gid) = synchronized(sessionLock) {
            if (disposed || _state.value.appMode != AppMode.GUARDIAN || guardianAccessToken.isBlank()) {
                return
            }
            val groupId = _state.value.guardianGroup?.id ?: return
            sessionGeneration to groupId
        }

        scope.launch {
            val stillCurrent = synchronized(sessionLock) {
                if (disposed || sessionGeneration != startGen || _state.value.appMode != AppMode.GUARDIAN) {
                    return@synchronized false
                }
                _state.update { it.copy(isLoading = true, errorMessage = null) }
                true
            }
            if (!stillCurrent) return@launch
            runCatching {
                val devices = withGuardianAuth { tok -> client.listDevices(tok, gid) }
                val alertsResp = withGuardianAuth { tok -> client.listAlerts(tok, gid, limit = 50) }
                val unlocks = withGuardianAuth { tok -> client.listUnlockRequests(tok, gid, limit = 50) }
                Triple(devices, alertsResp, unlocks)
            }.onSuccess { (devices, alertsResp, unlocks) ->
                val selId: String? = synchronized(sessionLock) {
                    if (disposed || sessionGeneration != startGen || _state.value.appMode != AppMode.GUARDIAN) {
                        return@onSuccess
                    }
                    val chosen = _state.value.selectedDeviceId?.takeIf { id -> devices.any { it.id == id } }
                        ?: devices.firstOrNull()?.id
                    _state.update {
                        it.copy(
                            isLoading = false,
                            devices = devices,
                            selectedDeviceId = chosen,
                            alerts = alertsResp.alerts,
                            unacknowledgedAlertCount = alertsResp.unacknowledgedCount,
                            unlockRequests = unlocks,
                        )
                    }
                    chosen
                }
                if (selId != null) {
                    loadDeviceAnalyticsAndPolicy(selId, _state.value.selectedPeriod)
                }
            }.onFailure { err ->
                synchronized(sessionLock) {
                    if (disposed || sessionGeneration != startGen || _state.value.appMode != AppMode.GUARDIAN) {
                        return@onFailure
                    }
                    _state.update { it.copy(isLoading = false, errorMessage = err.message) }
                }
            }
        }
    }

    fun selectDevice(deviceId: String) {
        _state.update { it.copy(selectedDeviceId = deviceId) }
        loadDeviceAnalyticsAndPolicy(deviceId, _state.value.selectedPeriod)
    }

    fun selectSummaryPeriod(period: String) {
        _state.update { it.copy(selectedPeriod = period) }
        val devId = _state.value.selectedDeviceId ?: return
        loadDeviceAnalyticsAndPolicy(devId, period)
    }

    fun loadDeviceAnalyticsAndPolicy(deviceId: String, period: String = _state.value.selectedPeriod) {
        if (guardianAccessToken.isBlank()) return
        scope.launch {
            runCatching {
                val summary = withGuardianAuth { tok -> client.getUsageSummary(tok, deviceId, period = period) }
                val policyRes = withGuardianAuth { tok -> client.getPolicy(tok, deviceId, isDeviceToken = false) }
                summary to (policyRes as? PolicyFetchResult.Updated)?.bundle
            }.onSuccess { (summary, policy) ->
                _state.update {
                    it.copy(
                        usageSummary = summary,
                        selectedDevicePolicy = policy ?: it.selectedDevicePolicy,
                    )
                }
            }.onFailure { err ->
                _state.update { it.copy(errorMessage = err.message) }
            }
        }
    }

    fun loadDeviceInterruptions(deviceId: String) {
        if (guardianAccessToken.isBlank()) return
        scope.launch {
            runCatching { withGuardianAuth { tok -> client.listInterruptions(tok, deviceId) } }
                .onSuccess { list ->
                    _state.update { cur ->
                        cur.copy(interruptionsByDevice = cur.interruptionsByDevice + (deviceId to list))
                    }
                }
        }
    }

    fun pauseDevice(deviceId: String, durationSec: Long = 1800) {
        if (guardianAccessToken.isBlank()) return
        scope.launch {
            runCatching { withGuardianAuth { tok -> client.pauseDevice(tok, deviceId, durationSec, "guardian_pause") } }
                .onSuccess {
                    _state.update { it.copy(statusMessage = "Device monitoring paused") }
                    refreshGuardianData()
                }
                .onFailure { err -> _state.update { it.copy(errorMessage = err.message) } }
        }
    }

    fun resumeDevice(deviceId: String) {
        if (guardianAccessToken.isBlank()) return
        scope.launch {
            runCatching { withGuardianAuth { tok -> client.resumeDevice(tok, deviceId) } }
                .onSuccess {
                    _state.update { it.copy(statusMessage = "Device monitoring resumed") }
                    refreshGuardianData()
                }
                .onFailure { err -> _state.update { it.copy(errorMessage = err.message) } }
        }
    }

    fun unpairDeviceFromGuardian(deviceId: String) {
        if (guardianAccessToken.isBlank()) return
        scope.launch {
            runCatching { withGuardianAuth { tok -> client.unpairDevice(tok, deviceId, pin = null, isDeviceToken = false) } }
                .onSuccess {
                    _state.update { it.copy(statusMessage = "Device unpaired") }
                    refreshGuardianData()
                }
                .onFailure { err -> _state.update { it.copy(errorMessage = err.message) } }
        }
    }

    fun acknowledgeAlert(alertId: String) {
        if (guardianAccessToken.isBlank()) return
        scope.launch {
            runCatching { withGuardianAuth { tok -> client.ackAlert(tok, alertId) } }
                .onSuccess { updated ->
                    _state.update { cur ->
                        val next = cur.alerts.map { if (it.canonicalId == updated.canonicalId) updated else it }
                        cur.copy(alerts = next, unacknowledgedAlertCount = next.count { it.acknowledgedAt == null })
                    }
                }
        }
    }

    fun acknowledgeAllAlerts() {
        val gid = _state.value.guardianGroup?.id ?: return
        if (guardianAccessToken.isBlank()) return
        scope.launch {
            runCatching { withGuardianAuth { tok -> client.ackAllAlerts(tok, gid) } }
                .onSuccess {
                    refreshGuardianData()
                    _state.update { it.copy(statusMessage = "All alerts acknowledged") }
                }
        }
    }

    fun decideUnlockRequest(
        requestId: String,
        approve: Boolean,
        grantedSec: Long = 900,
        overrideHardBlock: Boolean = false,
    ) {
        if (guardianAccessToken.isBlank()) return
        scope.launch {
            runCatching {
                withGuardianAuth { tok ->
                    client.decideUnlockRequest(
                        accessToken = tok,
                        requestId = requestId,
                        decision = if (approve) "approve" else "deny",
                        grantedSec = if (approve) grantedSec else null,
                        overrideHardBlock = overrideHardBlock,
                    )
                }
            }.onSuccess {
                _state.update { it.copy(statusMessage = if (approve) "Extra time approved" else "Request denied") }
                refreshGuardianData()
            }.onFailure { err ->
                _state.update { it.copy(errorMessage = err.message) }
            }
        }
    }

    fun generateOfflineUnlockCode(deviceId: String, bucketMin: Int) {
        if (guardianAccessToken.isBlank()) return
        scope.launch {
            runCatching { withGuardianAuth { tok -> client.generateOfflineUnlockCode(tok, deviceId, bucketMin) } }
                .onSuccess { resp ->
                    _state.update { it.copy(latestOfflineCode = resp, errorMessage = null) }
                }
                .onFailure { err ->
                    _state.update { it.copy(errorMessage = err.message) }
                }
        }
    }

    fun createPolicyRule(deviceId: String, request: CreatePolicyRuleRequest) {
        if (guardianAccessToken.isBlank()) return
        scope.launch {
            runCatching { withGuardianAuth { tok -> client.createPolicyRule(tok, deviceId, request) } }
                .onSuccess { resp ->
                    _state.update { it.copy(statusMessage = "Rule saved (policy v${resp.policyVersion})", errorMessage = null) }
                    loadDeviceAnalyticsAndPolicy(deviceId)
                }
                .onFailure { err ->
                    _state.update { it.copy(errorMessage = err.message) }
                }
        }
    }

    fun deletePolicyRule(deviceId: String, ruleId: String) {
        if (guardianAccessToken.isBlank()) return
        scope.launch {
            runCatching { withGuardianAuth { tok -> client.deletePolicyRule(tok, deviceId, ruleId) } }
                .onSuccess { resp ->
                    _state.update { it.copy(statusMessage = "Rule removed (policy v${resp.policyVersion})", errorMessage = null) }
                    loadDeviceAnalyticsAndPolicy(deviceId)
                }
                .onFailure { err ->
                    _state.update { it.copy(errorMessage = err.message) }
                }
        }
    }

    fun createPairingCode(label: String = "") {
        val gid = _state.value.guardianGroup?.id ?: return
        if (guardianAccessToken.isBlank()) return
        scope.launch {
            runCatching {
                withGuardianAuth { tok ->
                    client.createPairingToken(tok, gid, ttlSec = 600, label = label.ifBlank { null })
                }
            }.onSuccess { tok ->
                _state.update { it.copy(latestPairingToken = tok, statusMessage = "Pairing code created", errorMessage = null) }
            }.onFailure { err ->
                _state.update { it.copy(errorMessage = err.message) }
            }
        }
    }

    fun updateProtectionPin(pin: String) {
        if (pin.length !in 4..12 || pin.trim() != pin || !pin.all { it in '0'..'9' }) {
            _state.update { it.copy(errorMessage = "Guardian Protection PIN must be 4–12 digits (0–9)") }
            return
        }
        val gid = _state.value.guardianGroup?.id ?: return
        if (guardianAccessToken.isBlank()) return
        scope.launch {
            runCatching { withGuardianAuth { tok -> client.setProtectionPin(tok, gid, pin) } }
                .onSuccess { resp ->
                    _state.update { cur ->
                        cur.copy(
                            guardianGroup = cur.guardianGroup?.copy(
                                hasProtectionPin = resp.hasProtectionPin,
                                pinUpdatedAt = resp.pinUpdatedAt,
                            ),
                            statusMessage = "Guardian Protection PIN updated & synced to policy",
                            errorMessage = null,
                        )
                    }
                }
                .onFailure { err ->
                    _state.update { it.copy(errorMessage = err.message) }
                }
        }
    }
}
