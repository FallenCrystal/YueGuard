package com.yueguard.android.engine

import java.nio.file.Files
import java.time.Instant
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class OfflineUnlockVerifierTest {

    private val testSecret = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    private val testDeviceId = "dev_test_001"

    @Test
    fun matchesGoVerifiedHmacVectorsIncludingHighBitAndLeadingZero() {
        // Verified byte-for-byte against backend/internal/protocol/offline_unlock.go
        val t1Ms = 1734510123L * 1000L // 2024-12-18T08:22:03Z, slot 5781700
        val g15 = OfflineUnlockVerifier.generateCode(testSecret, testDeviceId, 15, t1Ms)
        assertEquals(5781700L, g15.slot)
        assertEquals("34363653", g15.code)
        assertEquals(Instant.parse("2024-12-18T08:30:00Z").toEpochMilli(), g15.validUntilUtcMs)
        // Negative contrast: hex-decoding secret would erroneously yield "23725719"
        assertNotEquals("23725719", g15.code)

        val g30 = OfflineUnlockVerifier.generateCode(testSecret, testDeviceId, 30, t1Ms)
        assertEquals("30052065", g30.code)

        val g60 = OfflineUnlockVerifier.generateCode(testSecret, testDeviceId, 60, t1Ms)
        assertEquals("35814435", g60.code)

        // High-bit set (mac[0]=0xac >= 0x80) AND leading zeroes ("00162834")!
        val tHighZeroMs = 1734517200L * 1000L // slot 5781724
        val gHighZero = OfflineUnlockVerifier.generateCode(testSecret, testDeviceId, 15, tHighZeroMs)
        assertEquals(5781724L, gHighZero.slot)
        assertEquals("00162834", gHighZero.code)
        assertEquals(Instant.parse("2024-12-18T10:30:00Z").toEpochMilli(), gHighZero.validUntilUtcMs)

        // High-bit 30m (mac[0]=0xe5 >= 0x80) -> "55471250"
        val tHigh30Ms = 1734511500L * 1000L // slot 5781705
        val gHigh30 = OfflineUnlockVerifier.generateCode(testSecret, testDeviceId, 30, tHigh30Ms)
        assertEquals("55471250", gHigh30.code)
    }

    @Test
    fun verifierAcceptsCurrentSlotAndPreviousSlotAndRejectsExpiredOrFuture() {
        val baseMs = 1734510123L * 1000L // slot 5781700
        val code30 = OfflineUnlockVerifier.generateCode(testSecret, testDeviceId, 30, baseMs).code

        // Current slot (5781700) -> valid
        val cur = OfflineUnlockVerifier.verifyCode(testSecret, testDeviceId, code30, baseMs)
        assertTrue(cur.valid)
        assertEquals(30, cur.durationBucketMin)
        assertEquals(5781700L, cur.matchedSlot)
        assertEquals(code30, cur.matchedCode)
        assertEquals(OfflineUnlockVerifier.replayKey(5781700L, code30), cur.replayKey)

        // Next slot (+300s -> verifier checks curSlot and curSlot - 1) -> valid!
        val prevWindow = OfflineUnlockVerifier.verifyCode(testSecret, testDeviceId, code30, baseMs + 300_000L)
        assertTrue(prevWindow.valid)
        assertEquals(30, prevWindow.durationBucketMin)
        assertEquals(5781700L, prevWindow.matchedSlot)

        // Two slots later (+600s) -> expired -> rejected!
        val expired = OfflineUnlockVerifier.verifyCode(testSecret, testDeviceId, code30, baseMs + 600_000L)
        assertFalse(expired.valid)

        // Future slot (-300s) -> rejected!
        val future = OfflineUnlockVerifier.verifyCode(testSecret, testDeviceId, code30, baseMs - 300_000L)
        assertFalse(future.valid)
    }

    @Test
    fun rejectsTamperedWrongDeviceAndNonDigitCodes() {
        val baseMs = 1734510123L * 1000L
        assertFalse(OfflineUnlockVerifier.verifyCode(testSecret, testDeviceId, "34363654", baseMs).valid)
        assertFalse(OfflineUnlockVerifier.verifyCode(testSecret, "dev_other", "34363653", baseMs).valid)
        assertFalse(OfflineUnlockVerifier.verifyCode(testSecret, testDeviceId, "3436365", baseMs).valid)
        assertFalse(OfflineUnlockVerifier.verifyCode(testSecret, testDeviceId, "3436365a", baseMs).valid)
        assertFalse(OfflineUnlockVerifier.verifyCode(testSecret, testDeviceId, "", baseMs).valid)
    }

    @Test
    fun singleUseReplayTrackingPersistsAcrossLocalStoreReload() {
        val tempDir = Files.createTempDirectory("yg_offline_replay").toFile()
        try {
            val store = LocalStore(tempDir)
            val key = OfflineUnlockVerifier.replayKey(5781700L, "34363653")
            assertFalse(key in store.loadRedeemedCodes().codes)

            store.saveRedeemedCodes(
                RedeemedCodesFile(
                    codes = mapOf(
                        key to RedeemedOfflineCodeRecord(
                            slot = 5781700L,
                            code = "34363653",
                            bucketMin = 15,
                            packageId = "com.game.a",
                            redeemedAt = "2024-12-18T08:22:03Z",
                        )
                    )
                )
            )

            // Reload via fresh LocalStore instance
            val reloaded = LocalStore(tempDir).loadRedeemedCodes()
            assertTrue(key in reloaded.codes)
            assertEquals(15, reloaded.codes[key]?.bucketMin)
        } finally {
            tempDir.deleteRecursively()
        }
    }
}
