package com.yueguard.android.ui

import com.yueguard.android.engine.AppSettingsFile
import com.yueguard.android.engine.CredentialsFile
import com.yueguard.android.engine.GuardianSessionFile
import com.yueguard.android.engine.LocalStore
import com.yueguard.android.engine.NetworkGate
import com.yueguard.android.guard.GuardClock
import com.yueguard.android.guard.GuardCoordinator
import com.yueguard.android.guard.GuardServiceLocator
import com.yueguard.android.net.AlertEnvelope
import com.yueguard.android.net.DeviceSummary
import com.yueguard.android.net.GroupDto
import com.yueguard.android.net.PolicyBundle
import com.yueguard.android.net.PresenceStates
import com.yueguard.android.net.RealtimeEvent
import com.yueguard.android.net.UserDto
import com.yueguard.android.net.YueGuardClient
import com.yueguard.android.net.YueGuardJson
import java.io.File
import java.nio.file.Files
import java.time.Instant
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import okhttp3.WebSocket
import okhttp3.WebSocketListener
import okhttp3.mockwebserver.Dispatcher
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import okhttp3.mockwebserver.RecordedRequest
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

class AppViewModelTest {

    private lateinit var tempDir: File
    private lateinit var server: MockWebServer
    private lateinit var gate: NetworkGate
    private lateinit var store: LocalStore
    private lateinit var client: YueGuardClient
    private lateinit var coordinator: GuardCoordinator
    private lateinit var scope: CoroutineScope

    private val sampleUser = UserDto(id = "usr_1", email = "parent@example.com", displayName = "Parent", role = "OWNER")
    private val sampleGroup = GroupDto(id = "grp_1", name = "Family", hasProtectionPin = true)

    @Before
    fun setUp() {
        tempDir = Files.createTempDirectory("yg_vm_test").toFile()
        server = MockWebServer()
        server.start()
        gate = NetworkGate()
        store = LocalStore(tempDir)
        store.saveAppSettings(AppSettingsFile(serverUrl = server.url("/").toString().trimEnd('/')))
        client = YueGuardClient({ store.loadAppSettings().serverUrl }, gate)
        scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        coordinator = GuardCoordinator(
            localStore = store,
            networkGate = gate,
            client = client,
            serverUrlProvider = { store.loadAppSettings().serverUrl },
            scope = scope,
            clock = object : GuardClock {
                override fun nowUtcMs(): Long = Instant.parse("2026-06-15T12:00:00Z").toEpochMilli()
                override fun monotonicElapsedMs(): Long = 1000L
                override fun timezoneOffsetMin(): Int = 0
            },
        )
        GuardServiceLocator.disposeAppViewModel()
    }

    @After
    fun tearDown() {
        GuardServiceLocator.disposeAppViewModel()
        coordinator.shutdown()
        scope.coroutineContext[Job]?.cancel()
        gate.close()
        client.guardianHttpClient.connectionPool.evictAll()
        server.shutdown()
        tempDir.deleteRecursively()
    }

    private fun closingWsListener(): WebSocketListener = object : WebSocketListener() {
        override fun onClosing(webSocket: WebSocket, code: Int, reason: String) {
            webSocket.close(1000, null)
        }
    }

    private fun installSimpleGuardianDispatcher() {
        server.dispatcher = object : Dispatcher() {
            override fun dispatch(request: RecordedRequest): MockResponse {
                val path = request.path.orEmpty()
                return when {
                    path.startsWith("/api/v1/ws/guardian") ->
                        MockResponse().withWebSocketUpgrade(closingWsListener())
                    path.contains("/devices") && !path.contains("/policy") && !path.contains("/summary") ->
                        MockResponse().setResponseCode(200).setBody("""{"devices":[]}""")
                    path.contains("/alerts") ->
                        MockResponse().setResponseCode(200).setBody("""{"alerts":[],"unacknowledged_count":0}""")
                    path.contains("/unlock-requests") ->
                        MockResponse().setResponseCode(200).setBody("""{"unlock_requests":[]}""")
                    else ->
                        MockResponse().setResponseCode(200).setBody("{}")
                }
            }
        }
    }

    @Test
    fun pinSwitchedGuardianModePreservedAcrossRecreationAndSwitchToGuardedPurgesJwtAndStopsWs() = runBlocking {
        installSimpleGuardianDispatcher()

        // Simulate paired Guarded device whose user verified PIN and signed in as Guardian
        store.saveCredentials(
            CredentialsFile(
                paired = true,
                deviceId = "dev_1",
                groupId = "grp_1",
                deviceName = "Child Pixel",
                deviceToken = "ygd_tok_1",
                offlineUnlockSecret = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            )
        )
        store.saveGuardianSession(
            GuardianSessionFile(
                accessToken = "jwt.access.old",
                refreshToken = "jwt.refresh.old",
                user = sampleUser,
                group = sampleGroup,
            )
        )
        store.saveAppSettings(
            AppSettingsFile(
                serverUrl = server.url("/").toString().trimEnd('/'),
                appMode = AppMode.GUARDIAN.name,
            )
        )

        // GuardServiceLocator retains ONE instance across Activity recreations!
        val vm1 = AppViewModel(store, client, coordinator, scope)
        assertEquals(AppMode.GUARDIAN, vm1.state.value.appMode)
        assertTrue(vm1.hasActiveGuardianWs())

        // Verify GuardServiceLocator singleton retention & disposal
        GuardServiceLocator.appViewModel = vm1
        val vmSame = GuardServiceLocator.getOrCreateAppViewModel(store, client, coordinator)
        assertSame(vm1, vmSame)

        // Switching to Guarded Mode MUST purge persisted Guardian JWTs and stop GuardianWsSession!
        vm1.switchToGuardedMode()
        assertEquals(AppMode.GUARDED, vm1.state.value.appMode)
        assertFalse(vm1.hasActiveGuardianWs())
        assertNull(vm1.state.value.guardianUser)
        assertFalse(store.loadGuardianSession().isAuthenticated)
        assertEquals("", store.loadGuardianSession().accessToken)

        vm1.dispose()
        assertFalse(vm1.hasActiveGuardianWs())
    }

    @Test
    fun bootingIntoGuardedModePurgesStaleGuardianSessionFromDisk() {
        // Guarded device paired with appMode = GUARDED, yet stale guardian_session.json exists on disk
        store.saveCredentials(
            CredentialsFile(
                paired = true,
                deviceId = "dev_1",
                groupId = "grp_1",
                deviceName = "Child Pixel",
                deviceToken = "ygd_tok_1",
            )
        )
        store.saveGuardianSession(
            GuardianSessionFile(
                accessToken = "jwt.stale.token",
                refreshToken = "jwt.stale.refresh",
                user = sampleUser,
                group = sampleGroup,
            )
        )
        store.saveAppSettings(
            AppSettingsFile(
                serverUrl = server.url("/").toString().trimEnd('/'),
                appMode = AppMode.GUARDED.name,
            )
        )
        gate.enterStandbySilent()

        val vm = AppViewModel(store, client, coordinator, scope)
        try {
            assertEquals(AppMode.GUARDED, vm.state.value.appMode)
            assertFalse(vm.hasActiveGuardianWs())
            assertFalse(store.loadGuardianSession().isAuthenticated)
            assertEquals("", store.loadGuardianSession().accessToken)
            assertEquals(0, server.requestCount)
        } finally {
            vm.dispose()
        }
    }

    @Test
    fun handleGuardianEventDeduplicatesAlertsClearsStandbySinceAndUpdatesPolicyVersion() {
        val vm = AppViewModel(store, client, coordinator, scope)
        try {
            // Seed snapshot with 1 device in STANDBY
            val snapPayload = buildJsonObject {
                put(
                    "devices",
                    YueGuardJson.parseToJsonElement(
                        """[{"id":"dev_1","group_id":"grp_1","name":"Pixel","presence_state":"STANDBY","standby_since":"2026-06-15T11:00:00Z","policy_version":2}]"""
                    )
                )
                put("unacknowledged_alerts", 1)
            }
            vm.handleGuardianEvent(RealtimeEvent(type = "snapshot", payload = snapPayload))
            assertEquals("2026-06-15T11:00:00Z", vm.state.value.devices.first().standbySince)
            assertEquals(1, vm.state.value.unacknowledgedAlertCount)

            // Transition STANDBY -> ACTIVE MUST clear standbySince!
            vm.handleGuardianEvent(
                RealtimeEvent(
                    type = "device.presence_changed",
                    payload = buildJsonObject {
                        put("device_id", "dev_1")
                        put("from_state", PresenceStates.STANDBY)
                        put("to_state", PresenceStates.ACTIVE)
                        put("changed_at", "2026-06-15T12:00:00Z")
                    },
                )
            )
            assertEquals(PresenceStates.ACTIVE, vm.state.value.devices.first().presenceState)
            assertNull(vm.state.value.devices.first().standbySince)

            // Duplicate alert.created MUST NOT double-increment unacknowledgedAlertCount!
            val alertObj = YueGuardJson.parseToJsonElement(
                """{"id":"alt_1","module_id":"core","alert_type":"device.interrupted_killed","severity":"critical","title":"Killed","message":"m"}"""
            ) as JsonObject
            vm.handleGuardianEvent(RealtimeEvent(type = "alert.created", payload = alertObj))
            assertEquals(2, vm.state.value.unacknowledgedAlertCount)
            vm.handleGuardianEvent(RealtimeEvent(type = "alert.created", payload = alertObj))
            assertEquals(2, vm.state.value.unacknowledgedAlertCount)

            // Already-acknowledged alert.created MUST NOT increment unacknowledgedAlertCount!
            val ackedAlertObj = YueGuardJson.parseToJsonElement(
                """{"id":"alt_2","module_id":"core","alert_type":"info","severity":"info","title":"Done","message":"m","acknowledged_at":"2026-06-15T12:01:00Z"}"""
            ) as JsonObject
            vm.handleGuardianEvent(RealtimeEvent(type = "alert.created", payload = ackedAlertObj))
            assertEquals(2, vm.state.value.unacknowledgedAlertCount)

            // policy.synced updates device policyVersion live!
            vm.handleGuardianEvent(
                RealtimeEvent(
                    type = "policy.synced",
                    payload = buildJsonObject {
                        put("device_id", "dev_1")
                        put("policy_version", 7)
                        put("synced_at", "2026-06-15T12:02:00Z")
                    },
                )
            )
            assertEquals(7L, vm.state.value.devices.first().policyVersion)
        } finally {
            vm.dispose()
        }
    }

    @Test
    fun automatic401RefreshTokenRetryRotatesTokensAndCompletesGuardianRestCall() = runBlocking {
        server.dispatcher = object : Dispatcher() {
            override fun dispatch(request: RecordedRequest): MockResponse {
                val path = request.path.orEmpty()
                val auth = request.getHeader("Authorization").orEmpty()
                return when {
                    path.startsWith("/api/v1/ws/guardian") ->
                        MockResponse().withWebSocketUpgrade(closingWsListener())
                    path == "/api/v1/auth/refresh" ->
                        MockResponse().setResponseCode(200).setBody(
                            """{"access_token":"jwt.fresh.access","refresh_token":"jwt.fresh.refresh"}"""
                        )
                    auth == "Bearer jwt.expired.access" ->
                        MockResponse().setResponseCode(401).setBody(
                            """{"error":{"code":"UNAUTHORIZED","message":"token expired"}}"""
                        )
                    path.contains("/groups/grp_1/devices") ->
                        MockResponse().setResponseCode(200).setBody(
                            """{"devices":[{"id":"dev_9","group_id":"grp_1","name":"Refreshed Phone","presence_state":"ACTIVE","policy_version":3}]}"""
                        )
                    path.contains("/alerts") ->
                        MockResponse().setResponseCode(200).setBody("""{"alerts":[],"unacknowledged_count":0}""")
                    path.contains("/unlock-requests") ->
                        MockResponse().setResponseCode(200).setBody("""{"unlock_requests":[]}""")
                    path.contains("/summary") ->
                        MockResponse().setResponseCode(200).setBody(
                            """{"period":"daily","date":"2026-06-15","start_date":"2026-06-15","end_date":"2026-06-15","total_duration_ms":0,"prior_period_duration_ms":0,"delta_ms":0,"daily_average_ms":0,"hourly_ms":[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0],"daily_breakdown":[],"by_app":[],"by_category":[]}"""
                        )
                    path.contains("/policy") ->
                        MockResponse().setResponseCode(200).setBody(
                            """{"device_id":"dev_9","policy_version":3,"policy_hash":"sha256:1234","rules":[],"active_grants":[],"extension_configs":{}}"""
                        )
                    else -> MockResponse().setResponseCode(200).setBody("{}")
                }
            }
        }

        store.saveGuardianSession(
            GuardianSessionFile(
                accessToken = "jwt.expired.access",
                refreshToken = "jwt.valid.refresh",
                user = sampleUser,
                group = sampleGroup,
            )
        )
        store.saveAppSettings(
            AppSettingsFile(
                serverUrl = server.url("/").toString().trimEnd('/'),
                appMode = AppMode.GUARDIAN.name,
            )
        )

        val vm = AppViewModel(store, client, coordinator, scope)
        try {
            // Wait for initial refreshGuardianData() to hit 401 -> refresh -> retry -> populate devices!
            val deadline = System.currentTimeMillis() + 3000L
            while (System.currentTimeMillis() < deadline && vm.state.value.devices.isEmpty()) {
                delay(25L)
            }
            assertEquals(1, vm.state.value.devices.size)
            assertEquals("dev_9", vm.state.value.devices.first().id)
            assertEquals("jwt.fresh.access", store.loadGuardianSession().accessToken)
            assertEquals("jwt.fresh.refresh", store.loadGuardianSession().refreshToken)
        } finally {
            vm.dispose()
        }
    }

    @Test
    fun concurrent401RefreshAndWsAuthFailureVsSwitchToGuardedAndDisposeNeverResurrectsJwtOrLeaksWs120Rounds() = runBlocking {
        val rounds = 120
        var jwtResurrected = 0
        var wsLeakedGuarded = 0
        var wsLeakedDisposed = 0
        val currentRound = java.util.concurrent.atomic.AtomicInteger(0)
        val refreshGate = java.util.concurrent.atomic.AtomicReference<java.util.concurrent.CountDownLatch?>(null)
        val refreshEntered = java.util.concurrent.atomic.AtomicReference<java.util.concurrent.CountDownLatch?>(null)
        val disposedFreshWsCount = java.util.concurrent.atomic.AtomicInteger(0)
        val disposedPhase = java.util.concurrent.atomic.AtomicBoolean(false)

        server.dispatcher = object : Dispatcher() {
            override fun dispatch(request: RecordedRequest): MockResponse {
                val r = currentRound.get()
                val path = request.path.orEmpty()
                val auth = request.getHeader("Authorization").orEmpty()
                return when {
                    path.startsWith("/api/v1/ws/guardian") -> {
                        if (auth == "Bearer jwt.expired.r$r") {
                            MockResponse().setResponseCode(401).setBody("""{"error":{"code":"UNAUTHORIZED","message":"expired"}}""")
                        } else {
                            if (disposedPhase.get() && auth == "Bearer jwt.fresh.r$r") {
                                disposedFreshWsCount.incrementAndGet()
                            }
                            MockResponse().withWebSocketUpgrade(closingWsListener())
                        }
                    }
                    path == "/api/v1/auth/refresh" -> {
                        refreshEntered.get()?.countDown()
                        refreshGate.get()?.await(500, java.util.concurrent.TimeUnit.MILLISECONDS)
                        MockResponse().setResponseCode(200).setBody(
                            """{"access_token":"jwt.fresh.r$r","refresh_token":"jwt.ref.r$r"}"""
                        )
                    }
                    auth == "Bearer jwt.expired.r$r" ->
                        MockResponse().setResponseCode(401).setBody("""{"error":{"code":"UNAUTHORIZED","message":"expired"}}""")
                    path.contains("/devices") ->
                        MockResponse().setResponseCode(200).setBody("""{"devices":[]}""")
                    path.contains("/alerts") ->
                        MockResponse().setResponseCode(200).setBody("""{"alerts":[],"unacknowledged_count":0}""")
                    path.contains("/unlock-requests") ->
                        MockResponse().setResponseCode(200).setBody("""{"unlock_requests":[]}""")
                    else ->
                        MockResponse().setResponseCode(200).setBody("{}")
                }
            }
        }

        val baseUrl = server.url("/").toString().trimEnd('/')
        for (round in 1..rounds) {
            currentRound.set(round)
            disposedPhase.set(false)
            val enteredLatch = java.util.concurrent.CountDownLatch(1)
            val releaseLatch = java.util.concurrent.CountDownLatch(1)
            refreshEntered.set(enteredLatch)
            refreshGate.set(releaseLatch)

            val roundDir = Files.createTempDirectory("yg_n1_r$round").toFile()
            val roundGate = NetworkGate()
            val roundScope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
            try {
                val roundStore = LocalStore(roundDir).apply {
                    saveAppSettings(AppSettingsFile(serverUrl = baseUrl, appMode = AppMode.GUARDIAN.name))
                    saveGuardianSession(
                        GuardianSessionFile(
                            accessToken = "jwt.expired.r$round",
                            refreshToken = "jwt.oldref.r$round",
                            user = sampleUser,
                            group = sampleGroup,
                        )
                    )
                }
                val roundClient = YueGuardClient({ baseUrl }, roundGate)
                val roundCoord = GuardCoordinator(
                    localStore = roundStore,
                    networkGate = roundGate,
                    client = roundClient,
                    serverUrlProvider = { baseUrl },
                    scope = roundScope,
                    clock = object : GuardClock {
                        override fun nowUtcMs(): Long = Instant.parse("2026-06-15T12:00:00Z").toEpochMilli()
                        override fun monotonicElapsedMs(): Long = 1000L
                        override fun timezoneOffsetMin(): Int = 0
                    },
                )

                val vm = AppViewModel(roundStore, roundClient, roundCoord, roundScope)
                try {
                    // Wait until /api/v1/auth/refresh is actively in-flight from 401 refresh + WS onAuthFailure
                    enteredLatch.await(1500, java.util.concurrent.TimeUnit.MILLISECONDS)

                    when (round % 4) {
                        0 -> {
                            // Concurrent micro-race: release /auth/refresh while racing switchToGuardedMode()
                            releaseLatch.countDown()
                            vm.switchToGuardedMode()
                            delay(20L)
                            val persisted = roundStore.loadGuardianSession()
                            if (vm.state.value.appMode != AppMode.GUARDED ||
                                persisted.isAuthenticated ||
                                persisted.accessToken.isNotBlank() ||
                                persisted.refreshToken.isNotBlank()
                            ) {
                                jwtResurrected++
                            }
                            if (vm.hasActiveGuardianWs()) {
                                wsLeakedGuarded++
                            }
                        }
                        2 -> {
                            // Deterministic in-flight barrier: switchToGuardedMode() runs strictly while /auth/refresh is in-flight!
                            vm.switchToGuardedMode()
                            releaseLatch.countDown()
                            delay(20L)
                            val persisted = roundStore.loadGuardianSession()
                            if (vm.state.value.appMode != AppMode.GUARDED ||
                                persisted.isAuthenticated ||
                                persisted.accessToken.isNotBlank() ||
                                persisted.refreshToken.isNotBlank()
                            ) {
                                jwtResurrected++
                            }
                            if (vm.hasActiveGuardianWs()) {
                                wsLeakedGuarded++
                            }
                        }
                        1 -> {
                            // Concurrent micro-race: release /auth/refresh while racing dispose()
                            releaseLatch.countDown()
                            vm.dispose()
                            delay(20L)
                            if (vm.hasActiveGuardianWs()) {
                                wsLeakedDisposed++
                            }
                        }
                        else -> {
                            // Deterministic in-flight barrier: dispose() runs strictly while /auth/refresh is in-flight!
                            vm.dispose()
                            disposedPhase.set(true)
                            releaseLatch.countDown()
                            delay(20L)
                            if (vm.hasActiveGuardianWs()) {
                                wsLeakedDisposed++
                            }
                            val persisted = roundStore.loadGuardianSession()
                            if (persisted.accessToken == "jwt.fresh.r$round") {
                                jwtResurrected++
                            }
                        }
                    }
                } finally {
                    releaseLatch.countDown()
                    vm.dispose()
                    roundCoord.shutdown()
                    roundClient.guardianHttpClient.connectionPool.evictAll()
                }
            } finally {
                roundScope.coroutineContext[Job]?.cancel()
                roundGate.close()
                roundDir.deleteRecursively()
            }
        }

        assertEquals("Guardian JWT resurrected in GUARDED/disposed state!", 0, jwtResurrected)
        assertEquals("GuardianWsSession leaked while in GUARDED mode!", 0, wsLeakedGuarded)
        assertEquals("GuardianWsSession leaked after dispose()!", 0, wsLeakedDisposed)
        assertEquals("Fresh-token WS opened after dispose()!", 0, disposedFreshWsCount.get())
    }

    @Test
    fun guardianLoginAndRegisterImmediatelyFollowedBySwitchToGuardedOrDisposeNeverResurrectsJwtOrHijacksMode() = runBlocking {
        val currentRound = java.util.concurrent.atomic.AtomicInteger(0)
        val allowPositiveControl = java.util.concurrent.atomic.AtomicBoolean(false)
        val leakedServerWsOpened = java.util.concurrent.atomic.AtomicInteger(0)

        server.dispatcher = object : Dispatcher() {
            override fun dispatch(request: RecordedRequest): MockResponse {
                val r = currentRound.get()
                val path = request.path.orEmpty()
                return when {
                    path == "/api/v1/auth/login" ->
                        MockResponse().setResponseCode(200).setBody(
                            """{"user":{"id":"usr_1","email":"parent@example.com","display_name":"Parent","role":"OWNER"},"group":{"id":"grp_1","name":"Family","has_protection_pin":true},"access_token":"jwt.login.r$r","refresh_token":"jwt.lref.r$r"}"""
                        )
                    path == "/api/v1/auth/register" ->
                        MockResponse().setResponseCode(201).setBody(
                            """{"user":{"id":"usr_2","email":"parent2@example.com","display_name":"Parent 2","role":"OWNER"},"group":{"id":"grp_2","name":"Family 2","has_protection_pin":false},"access_token":"jwt.reg.r$r","refresh_token":"jwt.rref.r$r"}"""
                        )
                    path.startsWith("/api/v1/ws/guardian") -> {
                        if (!allowPositiveControl.get()) {
                            leakedServerWsOpened.incrementAndGet()
                        }
                        MockResponse().withWebSocketUpgrade(closingWsListener())
                    }
                    path.contains("/devices") ->
                        MockResponse().setResponseCode(200).setBody("""{"devices":[]}""")
                    path.contains("/alerts") ->
                        MockResponse().setResponseCode(200).setBody("""{"alerts":[],"unacknowledged_count":0}""")
                    path.contains("/unlock-requests") ->
                        MockResponse().setResponseCode(200).setBody("""{"unlock_requests":[]}""")
                    else ->
                        MockResponse().setResponseCode(200).setBody("{}")
                }
            }
        }

        val baseUrl = server.url("/").toString().trimEnd('/')
        var jwtResurrected = 0
        var diskSessionResurrected = 0
        var wsLeaked = 0
        var modeHijacked = 0

        // Reflection accessors to directly verify private in-memory JWT fields stay strictly blank!
        val accessField = AppViewModel::class.java.getDeclaredField("guardianAccessToken").apply { isAccessible = true }
        val refreshField = AppViewModel::class.java.getDeclaredField("guardianRefreshToken").apply { isAccessible = true }

        // 50 consecutive rounds: 25 guardianLogin + 25 guardianRegister, ALL with delay=0 immediate switchToGuardedMode()/dispose()
        for (round in 1..50) {
            currentRound.set(round)
            val isLogin = round <= 25
            val callSwitchToGuarded = (round % 5) != 0 // 20 switchToGuardedMode + 5 dispose per operation

            val roundDir = Files.createTempDirectory("yg_d1_r$round").toFile()
            val roundGate = NetworkGate()
            val roundScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
            try {
                val roundStore = LocalStore(roundDir).apply {
                    saveAppSettings(AppSettingsFile(serverUrl = baseUrl, appMode = AppMode.ONBOARDING.name))
                }
                val roundClient = YueGuardClient({ baseUrl }, roundGate)
                val roundCoord = GuardCoordinator(
                    localStore = roundStore,
                    networkGate = roundGate,
                    client = roundClient,
                    serverUrlProvider = { baseUrl },
                    scope = roundScope,
                    clock = object : GuardClock {
                        override fun nowUtcMs(): Long = Instant.parse("2026-06-15T12:00:00Z").toEpochMilli()
                        override fun monotonicElapsedMs(): Long = 1000L
                        override fun timezoneOffsetMin(): Int = 0
                    },
                )
                val vm = AppViewModel(roundStore, roundClient, roundCoord, roundScope)
                try {
                    if (isLogin) {
                        vm.guardianLogin("parent@example.com", "Password123!")
                    } else {
                        vm.guardianRegister("parent2@example.com", "Password123!", "Parent 2", "Family 2")
                    }
                    // Strictly delay = 0: immediately switch to GUARDED mode or dispose!
                    if (callSwitchToGuarded) {
                        vm.switchToGuardedMode()
                    } else {
                        vm.dispose()
                    }

                    // Allow any leaked coroutine enough time to complete HTTP auth & open WS if the bug existed
                    delay(25L)

                    val memAccess = accessField.get(vm) as String
                    val memRefresh = refreshField.get(vm) as String
                    if (memAccess.isNotBlank() || memRefresh.isNotBlank()) {
                        jwtResurrected++
                    }
                    val diskSession = roundStore.loadGuardianSession()
                    if (diskSession.isAuthenticated ||
                        diskSession.accessToken.isNotBlank() ||
                        diskSession.refreshToken.isNotBlank()
                    ) {
                        diskSessionResurrected++
                    }
                    if (vm.hasActiveGuardianWs() || vm.state.value.guardianWsConnected) {
                        wsLeaked++
                    }
                    if (callSwitchToGuarded && vm.state.value.appMode != AppMode.GUARDED) {
                        modeHijacked++
                    }
                } finally {
                    vm.dispose()
                    roundCoord.shutdown()
                    roundClient.guardianHttpClient.connectionPool.evictAll()
                }
            } finally {
                roundScope.coroutineContext[Job]?.cancel()
                roundGate.close()
                roundDir.deleteRecursively()
            }
        }

        assertEquals("Guardian JWT resurrected in memory across 50 delay=0 rounds!", 0, jwtResurrected)
        assertEquals("Guardian session resurrected on disk across 50 delay=0 rounds!", 0, diskSessionResurrected)
        assertEquals("GuardianWsSession leaked across 50 delay=0 rounds!", 0, wsLeaked)
        assertEquals("AppMode hijacked away from GUARDED across 50 delay=0 rounds!", 0, modeHijacked)
        assertEquals("MockWebServer observed leaked Guardian WS connection!", 0, leakedServerWsOpened.get())

        // Non-vacuous positive control: normal guardianLogin & guardianRegister succeed and open GuardianWsSession!
        allowPositiveControl.set(true)
        currentRound.set(999)
        val posScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val posVm = AppViewModel(store, client, coordinator, posScope)
        try {
            posVm.guardianLogin("parent@example.com", "Password123!")
            val deadline = System.currentTimeMillis() + 3000L
            while (System.currentTimeMillis() < deadline && posVm.state.value.appMode != AppMode.GUARDIAN) {
                delay(15L)
            }
            assertEquals(AppMode.GUARDIAN, posVm.state.value.appMode)
            assertEquals("jwt.login.r999", store.loadGuardianSession().accessToken)
            assertTrue(posVm.hasActiveGuardianWs())
        } finally {
            posVm.dispose()
            posScope.coroutineContext[Job]?.cancel()
        }
    }

    @Test
    fun guardianRegisterAndUpdateProtectionPinEnforceBackendValidationParity() = runBlocking {
        val vm = AppViewModel(store, client, coordinator, scope)
        try {
            // 1. Password < 8 chars rejected client-side with 0 HTTP requests!
            vm.guardianRegister("new@example.com", "short7!", "Parent", "Fam")
            delay(50L)
            assertEquals(0, server.requestCount)
            assertTrue(vm.state.value.errorMessage?.contains("8 位") == true)

            // 2. Valid registration with blank displayName auto-derives non-blank display_name matching backend contract!
            server.enqueue(
                MockResponse()
                    .setResponseCode(201)
                    .setHeader("Content-Type", "application/json")
                    .setBody(
                        """{
                            "user":{"id":"usr_reg","email":"parent2@example.com","display_name":"parent2","role":"OWNER"},
                            "group":{"id":"grp_reg","name":"Family","has_protection_pin":false},
                            "access_token":"jwt.reg.1",
                            "refresh_token":"ref.reg.1"
                        }"""
                    )
            )
            // Stub follow-up guardian WS/data endpoints so background sync settles cleanly.
            server.dispatcher = object : Dispatcher() {
                override fun dispatch(request: RecordedRequest): MockResponse {
                    val path = request.path ?: ""
                    if (path == "/api/v1/auth/register") {
                        val reqBody = request.body.readUtf8()
                        assertTrue("RegisterRequest MUST carry non-blank display_name: $reqBody", reqBody.contains("\"display_name\":\"parent2\""))
                        return MockResponse()
                            .setResponseCode(201)
                            .setHeader("Content-Type", "application/json")
                            .setBody(
                                """{
                                    "user":{"id":"usr_reg","email":"parent2@example.com","display_name":"parent2","role":"OWNER"},
                                    "group":{"id":"grp_reg","name":"Family","has_protection_pin":false},
                                    "access_token":"jwt.reg.1",
                                    "refresh_token":"ref.reg.1"
                                }"""
                            )
                    }
                    if (path.startsWith("/api/v1/ws/guardian")) {
                        return MockResponse().withWebSocketUpgrade(closingWsListener())
                    }
                    return MockResponse().setResponseCode(200).setBody("""{"devices":[],"alerts":[],"unlock_requests":[],"modules":[]}""")
                }
            }

            vm.guardianRegister("parent2@example.com", "Password123!", "   ", "")
            val deadline = System.currentTimeMillis() + 3000L
            while (System.currentTimeMillis() < deadline && vm.state.value.appMode != AppMode.GUARDIAN) {
                delay(15L)
            }
            assertEquals(AppMode.GUARDIAN, vm.state.value.appMode)

            // 3. Invalid Protection PINs (non-digits, whitespace, too short) rejected client-side with clear error!
            for (badPin in listOf("123", "12a4", " 1234", "1234 ", "1234567890123")) {
                vm.updateProtectionPin(badPin)
                assertTrue(
                    "Expected validation error for badPin='$badPin', got ${vm.state.value.errorMessage}",
                    vm.state.value.errorMessage?.contains("4–12 位数字") == true,
                )
            }
        } finally {
            vm.dispose()
        }
    }

    @Test
    fun guardianWsAuthFailureTerminalRefreshExpiresSessionWhileTransient503PreservesIt() = runBlocking {
        // Subcase A: Guardian WS 401 -> /auth/refresh returns 401 -> clears guardian_session.json,
        // stops Guardian WS, transitions to ONBOARDING with session expired error!
        val refreshMode = java.util.concurrent.atomic.AtomicInteger(401)
        val refreshCalls = java.util.concurrent.atomic.AtomicInteger(0)
        server.dispatcher = object : Dispatcher() {
            override fun dispatch(request: RecordedRequest): MockResponse {
                val path = request.path ?: ""
                return when {
                    path.startsWith("/api/v1/ws/guardian") -> MockResponse()
                        .setResponseCode(401)
                        .setHeader("Content-Type", "application/json")
                        .setBody("""{"error":{"code":"UNAUTHORIZED","message":"expired token"}}""")
                    path == "/api/v1/auth/refresh" -> {
                        refreshCalls.incrementAndGet()
                        val code = refreshMode.get()
                        MockResponse()
                            .setResponseCode(code)
                            .setHeader("Content-Type", "application/json")
                            .setBody(
                                if (code == 401) """{"error":{"code":"UNAUTHORIZED","message":"refresh revoked"}}"""
                                else """{"error":{"code":"INTERNAL_ERROR","message":"upstream unavailable"}}"""
                            )
                    }
                    else -> MockResponse()
                        .setResponseCode(401)
                        .setHeader("Content-Type", "application/json")
                        .setBody("""{"error":{"code":"UNAUTHORIZED","message":"expired token"}}""")
                }
            }
        }

        // Seed persisted GUARDIAN session
        store.saveAppSettings(
            AppSettingsFile(
                serverUrl = server.url("/").toString().trimEnd('/'),
                appMode = AppMode.GUARDIAN.name,
            )
        )
        store.saveGuardianSession(
            GuardianSessionFile(
                accessToken = "jwt.expired.1",
                refreshToken = "ref.revoked.1",
                user = sampleUser,
                group = sampleGroup,
            )
        )

        val vmTerminal = AppViewModel(store, client, coordinator, scope)
        try {
            val deadline = System.currentTimeMillis() + 4000L
            while (System.currentTimeMillis() < deadline && vmTerminal.state.value.appMode != AppMode.ONBOARDING) {
                delay(20L)
            }
            assertEquals(AppMode.ONBOARDING, vmTerminal.state.value.appMode)
            assertEquals("", store.loadGuardianSession().accessToken)
            assertEquals("", store.loadGuardianSession().refreshToken)
            assertFalse(vmTerminal.hasActiveGuardianWs())
            assertTrue(vmTerminal.state.value.errorMessage?.contains("过期") == true)
        } finally {
            vmTerminal.dispose()
        }

        // Subcase B: Guardian WS 401 -> /auth/refresh returns transient 503 -> MUST preserve Guardian session & mode!
        refreshMode.set(503)
        refreshCalls.set(0)
        store.saveAppSettings(
            AppSettingsFile(
                serverUrl = server.url("/").toString().trimEnd('/'),
                appMode = AppMode.GUARDIAN.name,
            )
        )
        store.saveGuardianSession(
            GuardianSessionFile(
                accessToken = "jwt.expired.2",
                refreshToken = "ref.valid.2",
                user = sampleUser,
                group = sampleGroup,
            )
        )

        val vmTransient = AppViewModel(store, client, coordinator, scope)
        try {
            val deadline = System.currentTimeMillis() + 3000L
            while (System.currentTimeMillis() < deadline && refreshCalls.get() == 0) {
                delay(20L)
            }
            delay(200L)
            assertTrue("Expected /auth/refresh to be attempted", refreshCalls.get() >= 1)
            assertEquals(AppMode.GUARDIAN, vmTransient.state.value.appMode)
            assertEquals("jwt.expired.2", store.loadGuardianSession().accessToken)
            assertEquals("ref.valid.2", store.loadGuardianSession().refreshToken)
        } finally {
            vmTransient.dispose()
        }
    }

    @Test
    fun clearAllAlertsAndInstalledAppPickerResolutionWork() = runBlocking {
        val deletedCalled = java.util.concurrent.atomic.AtomicBoolean(false)
        server.dispatcher = object : Dispatcher() {
            override fun dispatch(request: RecordedRequest): MockResponse {
                val path = request.path.orEmpty()
                return when {
                    path.startsWith("/api/v1/ws/guardian") ->
                        MockResponse().withWebSocketUpgrade(closingWsListener())
                    request.method == "DELETE" && path == "/api/v1/groups/grp_1/alerts" -> {
                        deletedCalled.set(true)
                        MockResponse().setResponseCode(200).setBody("""{"deleted":2}""")
                    }
                    path == "/api/v1/modules/app_usage/devices/dev_1/apps" ->
                        MockResponse().setResponseCode(200).setBody(
                            """{"apps":[{"package_id":"com.tencent.tmgp.sgame","display_name":"王者荣耀","category":"games","is_system_app":false}],"app_groups":[]}"""
                        )
                    path.contains("/modules/app_usage/devices/dev_1/summary") ->
                        MockResponse().setResponseCode(200).setBody(
                            """{"device_id":"dev_1","period":"daily","start_date":"2026-12-19","end_date":"2026-12-19","total_duration_ms":600000,"previous_total_ms":0,"delta_ms":600000,"hourly_ms":[],"by_app":[],"by_category":[]}"""
                        )
                    path.contains("/devices/dev_1/policy") ->
                        MockResponse().setResponseCode(200).setBody(
                            """{"device_id":"dev_1","policy_version":1,"policy_hash":"h1","rules":[],"active_grants":[]}"""
                        )
                    path.contains("/devices") ->
                        MockResponse().setResponseCode(200).setBody(
                            """{"devices":[{"id":"dev_1","group_id":"grp_1","device_name":"Kids Phone","platform":"android","presence_state":"ACTIVE"}]}"""
                        )
                    path.contains("/alerts") ->
                        MockResponse().setResponseCode(200).setBody(
                            """{"alerts":[{"alert_id":"alt_1","group_id":"grp_1","device_id":"dev_1","module_id":"core","alert_type":"device.interrupted_killed","severity":"critical","title":"Interrupted","occurred_at":"2026-12-19T02:00:00Z"}],"unacknowledged_count":1}"""
                        )
                    path.contains("/unlock-requests") ->
                        MockResponse().setResponseCode(200).setBody("""{"unlock_requests":[]}""")
                    else ->
                        MockResponse().setResponseCode(200).setBody("{}")
                }
            }
        }

        store.saveAppSettings(AppSettingsFile(serverUrl = server.url("/").toString().trimEnd('/'), appMode = AppMode.GUARDIAN.name))
        store.saveGuardianSession(GuardianSessionFile("jwt.ok", "ref.ok", sampleUser, sampleGroup))

        val vm = AppViewModel(store, client, coordinator, scope)
        try {
            val deadline = System.currentTimeMillis() + 3000L
            while (System.currentTimeMillis() < deadline && (vm.state.value.alerts.isEmpty() || vm.state.value.deviceAppsByDevice["dev_1"].isNullOrEmpty())) {
                delay(20L)
            }
            assertEquals("王者荣耀", vm.state.value.resolveAppDisplayName("com.tencent.tmgp.sgame", "dev_1"))

            // Clear alerts via API
            vm.clearAllAlerts()
            val clearDeadline = System.currentTimeMillis() + 3000L
            while (System.currentTimeMillis() < clearDeadline && (!deletedCalled.get() || vm.state.value.alerts.isNotEmpty())) {
                delay(20L)
            }
            assertTrue("Expected DELETE /api/v1/groups/grp_1/alerts", deletedCalled.get())
            assertTrue(vm.state.value.alerts.isEmpty())
            assertEquals(0, vm.state.value.unacknowledgedAlertCount)

            // Also verify alert.cleared realtime event empties alert list
            vm.handleGuardianEvent(
                RealtimeEvent(
                    type = "alert.created",
                    payload = buildJsonObject {
                        put("alert_id", "alt_2")
                        put("group_id", "grp_1")
                        put("severity", "warning")
                        put("title", "Test")
                    },
                )
            )
            assertEquals(1, vm.state.value.alerts.size)
            vm.handleGuardianEvent(
                RealtimeEvent(
                    type = "alert.cleared",
                    payload = buildJsonObject {
                        put("group_id", "grp_1")
                        put("deleted", 1)
                    },
                )
            )
            assertTrue(vm.state.value.alerts.isEmpty())
            assertEquals(0, vm.state.value.unacknowledgedAlertCount)

            // Friendly time formatting never dumps raw ISO 'T...Z'
            val nowMs = Instant.parse("2026-12-19T02:02:00Z").toEpochMilli()
            assertEquals("2分钟前", formatFriendlyTime("2026-12-19T02:00:00Z", nowMs))
            assertEquals("刚刚", formatFriendlyTime("2026-12-19T02:01:40Z", nowMs))
        } finally {
            vm.dispose()
        }
    }

    @Test
    fun guardedVisibilityTogglesPersistAcrossViewModelRecreation() {
        store.saveCredentials(
            CredentialsFile(
                paired = true,
                deviceId = "dev_vis",
                groupId = "grp_1",
                deviceName = "Guarded Phone",
                deviceToken = "ygd_vis",
            )
        )
        val vm1 = AppViewModel(store, client, coordinator, scope)
        try {
            assertEquals(AppMode.GUARDED, vm1.state.value.appMode)
            assertFalse(vm1.state.value.persistentNotification)
            assertFalse(vm1.state.value.hideFromRecents)

            vm1.setPersistentNotification(true)
            vm1.setHideFromRecents(true)

            assertTrue(vm1.state.value.persistentNotification)
            assertTrue(vm1.state.value.hideFromRecents)
            assertTrue(store.loadAppSettings().persistentNotification)
            assertTrue(store.loadAppSettings().hideFromRecents)
        } finally {
            vm1.dispose()
        }

        val vm2 = AppViewModel(store, client, coordinator, scope)
        try {
            assertTrue(vm2.state.value.persistentNotification)
            assertTrue(vm2.state.value.hideFromRecents)

            vm2.setPersistentNotification(false)
            assertFalse(vm2.state.value.persistentNotification)
            assertFalse(store.loadAppSettings().persistentNotification)
            assertTrue(store.loadAppSettings().hideFromRecents)
        } finally {
            vm2.dispose()
        }
    }

    @Test
    fun computeDescendingPrioritiesReturnsStrictlyDescendingPositiveValues() {
        assertEquals(emptyList<Int>(), computeDescendingPriorities(0))
        assertEquals(listOf(10), computeDescendingPriorities(1))
        assertEquals(listOf(30, 20, 10), computeDescendingPriorities(3))

        val many = computeDescendingPriorities(105)
        assertEquals(105, many.size)
        assertEquals(105, many.first())
        assertEquals(1, many.last())
        assertTrue(many.zipWithNext().all { (a, b) -> a > b })
    }
}

