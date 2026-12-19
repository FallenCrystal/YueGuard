package com.yueguard.android.engine

import com.yueguard.android.net.GroupDto
import com.yueguard.android.net.PolicyBundle
import com.yueguard.android.net.TelemetryEnvelope
import com.yueguard.android.net.UserDto
import java.io.File
import java.nio.file.Files
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

class LocalStoreTest {

    private lateinit var tempDir: File
    private lateinit var store: LocalStore

    @Before
    fun setUp() {
        tempDir = Files.createTempDirectory("yueguard_store_test").toFile()
        store = LocalStore(tempDir)
    }

    @After
    fun tearDown() {
        tempDir.deleteRecursively()
    }

    @Test
    fun missingFilesReturnCleanNonNullDefaults() {
        assertFalse(store.loadCredentials().paired)
        assertEquals(0L, store.loadPolicyBundle().policyVersion)
        assertTrue(store.loadOutbox().events.isEmpty())
        assertTrue(store.loadRedeemedCodes().codes.isEmpty())
        assertTrue(store.loadUsageState().dailyAppUsedMs.isEmpty())
        assertNull(store.loadRuntimeMarker())
        assertFalse(store.loadGuardianSession().isAuthenticated)
    }

    @Test
    fun atomicRoundTripPersistsAllStateFilesCleanly() {
        val creds = CredentialsFile(
            paired = true,
            deviceId = "dev_123",
            groupId = "grp_456",
            deviceName = "Pixel 9",
            deviceToken = "ygd_secret_tok",
            offlineUnlockSecret = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        )
        store.saveCredentials(creds)

        val bundle = PolicyBundle(
            deviceId = "dev_123",
            policyVersion = 7,
            policyHash = "sha256:abcdef",
            guardianPinHash = "\$argon2id\$v=19\$m=4096,t=2,p=1\$salt\$hash",
        )
        store.savePolicyBundle(bundle)

        val event = TelemetryEnvelope(
            eventId = "evt_1",
            deviceId = "dev_123",
            moduleId = "app_usage",
            eventType = "quota_warning",
            occurredAt = "2026-06-15T10:00:00Z",
            monotonicMs = 1000L,
        )
        store.saveOutbox(OutboxFile(listOf(event)))

        val usage = UsageStateFile(
            localDate = "2026-06-15",
            stateSeq = 4,
            dailyAppUsedMs = mapOf("com.game.a" to 60_000L),
            pinFailedAttempts = 2,
        )
        store.saveUsageState(usage)

        val marker = RuntimeMarkerFile(
            cleanExit = false,
            pid = 4242,
            startedAt = "2026-06-15T09:00:00Z",
            lastSeenAt = "2026-06-15T10:00:00Z",
            wasStandby = false,
        )
        store.saveRuntimeMarker(marker)

        // Verify via fresh LocalStore instance & confirm zero stray .tmp files
        val reloaded = LocalStore(tempDir)
        assertEquals(creds, reloaded.loadCredentials())
        assertEquals(bundle, reloaded.loadPolicyBundle())
        assertEquals(1, reloaded.loadOutbox().events.size)
        assertEquals("evt_1", reloaded.loadOutbox().events.first().eventId)
        assertEquals(usage, reloaded.loadUsageState())
        val loadedMarker = reloaded.loadRuntimeMarker()
        assertNotNull(loadedMarker)
        assertFalse(loadedMarker!!.cleanExit)
        assertFalse(loadedMarker.wasStandby)

        val strayTemps = tempDir.listFiles()?.filter { it.name.startsWith(".tmp-") }.orEmpty()
        assertTrue("Expected zero stray temp files, found: $strayTemps", strayTemps.isEmpty())
    }

    @Test
    fun clearGuardianSessionPurgesJwtsWithoutTouchingGuardedCredentials() {
        val creds = CredentialsFile(paired = true, deviceId = "dev_1", deviceToken = "ygd_token")
        store.saveCredentials(creds)
        store.saveGuardianSession(
            GuardianSessionFile(
                accessToken = "jwt.access.token",
                refreshToken = "ygr_refresh",
                user = UserDto(id = "u1", email = "parent@example.com"),
                group = GroupDto(id = "g1", name = "Family"),
            )
        )
        assertTrue(store.loadGuardianSession().isAuthenticated)

        store.clearGuardianSession()

        assertFalse(store.loadGuardianSession().isAuthenticated)
        assertEquals("", store.loadGuardianSession().accessToken)
        assertTrue(store.loadCredentials().paired)
        assertEquals("ygd_token", store.loadCredentials().deviceToken)
    }

    @Test
    fun appSettingsDefaultsAndPersistsGuardedVisibilityToggles() {
        // Legacy JSON missing the new fields must deserialize cleanly with false defaults.
        File(tempDir, "app_settings.json").writeText(
            """{"server_url":"http://example.com","app_mode":"GUARDED"}""",
            Charsets.UTF_8,
        )
        val legacy = store.loadAppSettings()
        assertEquals("http://example.com", legacy.serverUrl)
        assertFalse(legacy.persistentNotification)
        assertFalse(legacy.hideFromRecents)

        store.saveAppSettings(
            legacy.copy(
                persistentNotification = true,
                hideFromRecents = true,
            )
        )
        val reloaded = LocalStore(tempDir).loadAppSettings()
        assertTrue(reloaded.persistentNotification)
        assertTrue(reloaded.hideFromRecents)
    }
}
