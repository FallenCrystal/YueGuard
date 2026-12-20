package com.yueguard.android.guard

import com.yueguard.android.engine.AppSettingsFile
import com.yueguard.android.engine.CredentialsFile
import com.yueguard.android.engine.GateState
import com.yueguard.android.engine.GuardianSessionFile
import com.yueguard.android.net.DevicePermissions
import com.yueguard.android.net.GroupDto
import com.yueguard.android.net.PresenceStates
import com.yueguard.android.net.UserDto
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class GuardedVisibilityPolicyTest {

    private val pairedCreds = CredentialsFile(paired = true, deviceId = "dev_1", deviceToken = "tok_1")
    private val unpairedCreds = CredentialsFile(paired = false)
    private val authSession = GuardianSessionFile(
        accessToken = "jwt.acc",
        refreshToken = "jwt.ref",
        user = UserDto(id = "u1", email = "p@example.com"),
        group = GroupDto(id = "g1", name = "Family"),
    )
    private val emptySession = GuardianSessionFile()

    @Test
    fun isGuardedPairedMatchesAppModePrecedence() {
        assertFalse(
            GuardedVisibilityPolicy.isGuardedPaired(
                AppSettingsFile(appMode = "GUARDED"),
                unpairedCreds,
                emptySession,
            )
        )
        assertTrue(
            GuardedVisibilityPolicy.isGuardedPaired(
                AppSettingsFile(appMode = "GUARDED"),
                pairedCreds,
                emptySession,
            )
        )
        assertTrue(
            GuardedVisibilityPolicy.isGuardedPaired(
                AppSettingsFile(appMode = "ONBOARDING"),
                pairedCreds,
                emptySession,
            )
        )
        assertFalse(
            GuardedVisibilityPolicy.isGuardedPaired(
                AppSettingsFile(appMode = "GUARDIAN"),
                pairedCreds,
                authSession,
            )
        )
        assertTrue(
            GuardedVisibilityPolicy.isGuardedPaired(
                AppSettingsFile(appMode = "GUARDIAN"),
                pairedCreds,
                emptySession,
            )
        )
    }

    @Test
    fun keepAliveAndRecentsExclusionRequireEnabledAndGuardedPaired() {
        assertFalse(GuardedVisibilityPolicy.shouldRunKeepAlive(enabled = false, guardedPaired = true))
        assertFalse(GuardedVisibilityPolicy.shouldRunKeepAlive(enabled = true, guardedPaired = false))
        assertTrue(GuardedVisibilityPolicy.shouldRunKeepAlive(enabled = true, guardedPaired = true))

        assertFalse(GuardedVisibilityPolicy.shouldExcludeFromRecents(false, true, true))
        assertFalse(GuardedVisibilityPolicy.shouldExcludeFromRecents(true, false, true))
        assertFalse(GuardedVisibilityPolicy.shouldExcludeFromRecents(true, true, false))
        assertTrue(GuardedVisibilityPolicy.shouldExcludeFromRecents(true, true, true))
    }

    @Test
    fun resolveNotificationContentReflectsActualGuardHealth() {
        val allGranted = DevicePermissions(usageStats = true, overlay = true, accessibility = true)

        val missingA11y = GuardedVisibilityPolicy.resolveNotificationContent(
            GuardUiSnapshot(
                paired = true,
                permissions = allGranted.copy(accessibility = false),
                wsConnected = true,
            )
        )
        assertEquals("月宝守护监测未就绪", missingA11y.title)
        assertTrue(missingA11y.text.contains("无障碍服务"))

        val paused = GuardedVisibilityPolicy.resolveNotificationContent(
            GuardUiSnapshot(
                paired = true,
                permissions = allGranted,
                presenceState = PresenceStates.PAUSED,
                wsConnected = false,
            )
        )
        assertEquals("月宝守护已暂停", paused.title)

        val standby = GuardedVisibilityPolicy.resolveNotificationContent(
            GuardUiSnapshot(
                paired = true,
                permissions = allGranted,
                gateState = GateState.STANDBY_SILENT,
                wsConnected = false,
            )
        )
        assertEquals("月宝守护待机中", standby.title)

        val online = GuardedVisibilityPolicy.resolveNotificationContent(
            GuardUiSnapshot(
                paired = true,
                permissions = allGranted,
                gateState = GateState.ACTIVE_ONLINE,
                presenceState = PresenceStates.ACTIVE,
                wsConnected = true,
            )
        )
        assertEquals("月宝守护运行中", online.title)
        assertTrue(online.text.contains("在线守护中"))

        val offline = GuardedVisibilityPolicy.resolveNotificationContent(
            GuardUiSnapshot(
                paired = true,
                permissions = allGranted,
                gateState = GateState.ACTIVE_ONLINE,
                presenceState = PresenceStates.ACTIVE,
                wsConnected = false,
            )
        )
        assertEquals("月宝守护离线运行中", offline.title)
    }
}
