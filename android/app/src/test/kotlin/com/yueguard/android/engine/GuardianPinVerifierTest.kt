package com.yueguard.android.engine

import com.yueguard.android.net.MODULE_ID_APP_USAGE
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class GuardianPinVerifierTest {

    // Verified bit-for-bit against Go auth/password.go & RFC 9106 Section 5.3 (PIN = "123456")
    private val fastVectorHash =
        "\$argon2id\$v=19\$m=4096,t=2,p=1\$AAECAwQFBgcICQoLDA0ODw\$37RD0jAmlPz9Ut/7M7PiroRepA9cV61wcahxPO6njI8"
    private val prodVectorHash =
        "\$argon2id\$v=19\$m=19456,t=2,p=1\$AAECAwQFBgcICQoLDA0ODw\$yPpEOKmjoNj6RUe/+QKR3I63d3CpkoRVFSvrqKs4FNs"

    @Test
    fun verifiesGoGeneratedRfc9106Argon2idPhcVectors() {
        assertTrue(GuardianPinVerifier.verifyPhcHash("123456", fastVectorHash))
        assertFalse(GuardianPinVerifier.verifyPhcHash("654321", fastVectorHash))
        assertFalse(GuardianPinVerifier.verifyPhcHash("", fastVectorHash))

        assertTrue(GuardianPinVerifier.verifyPhcHash("123456", prodVectorHash))
        assertFalse(GuardianPinVerifier.verifyPhcHash("000000", prodVectorHash))

        // Round-trip generated PHC matches expected vector byte-for-byte!
        val salt = ByteArray(16) { it.toByte() }
        val generated = GuardianPinVerifier.hashPinPhc("123456", salt, memoryKb = 4096, iterations = 2, parallelism = 1)
        assertEquals(fastVectorHash, generated)
    }

    @Test
    fun rejectsMalformedPhcStringsSafelyWithoutThrowing() {
        val malformed = listOf(
            null,
            "",
            "not-a-hash",
            "\$argon2i\$v=19\$m=4096,t=2,p=1\$AAECAwQFBgcICQoLDA0ODw\$37RD0jAmlPz9Ut/7M7PiroRepA9cV61wcahxPO6njI8",
            "\$argon2id\$v=18\$m=4096,t=2,p=1\$AAECAwQFBgcICQoLDA0ODw\$37RD0jAmlPz9Ut/7M7PiroRepA9cV61wcahxPO6njI8",
            "\$argon2id\$v=19\$m=0,t=2,p=1\$AAECAwQFBgcICQoLDA0ODw\$37RD0jAmlPz9Ut/7M7PiroRepA9cV61wcahxPO6njI8",
            "\$argon2id\$v=19\$m=99999999,t=2,p=1\$AAECAwQFBgcICQoLDA0ODw\$37RD0jAmlPz9Ut/7M7PiroRepA9cV61wcahxPO6njI8",
            "\$argon2id\$v=19\$m=4096,t=2,p=1,x=9\$AAECAwQFBgcICQoLDA0ODw\$37RD0jAmlPz9Ut/7M7PiroRepA9cV61wcahxPO6njI8",
            // Padded base64 ('=') rejected per RawStdEncoding strict rule
            "\$argon2id\$v=19\$m=4096,t=2,p=1\$AAECAwQFBgcICQoLDA0ODw==\$37RD0jAmlPz9Ut/7M7PiroRepA9cV61wcahxPO6njI8=",
        )
        for (bad in malformed) {
            assertFalse("Expected false for malformed PHC: $bad", GuardianPinVerifier.verifyPhcHash("123456", bad))
        }
    }

    @Test
    fun enforcesExactThreeStrikeExponentialLockout30s120s600s() {
        var nowMs = 1_700_000_000_000L
        var state = PinLockoutState()

        // Failure 1 -> attemptsRemaining = 2
        val f1 = GuardianPinVerifier.verifyOfflineWithLockout("0000", fastVectorHash, state, nowMs) as PinVerifyOutcome.Invalid
        assertEquals(2, f1.attemptsRemaining)
        state = f1.newState

        // Failure 2 -> attemptsRemaining = 1
        val f2 = GuardianPinVerifier.verifyOfflineWithLockout("0000", fastVectorHash, state, nowMs) as PinVerifyOutcome.Invalid
        assertEquals(1, f2.attemptsRemaining)
        state = f2.newState

        // Failure 3 -> LOCKED 30s, level 1, triggeredTamper = true!
        val f3 = GuardianPinVerifier.verifyOfflineWithLockout("0000", fastVectorHash, state, nowMs) as PinVerifyOutcome.Locked
        assertEquals(30L, f3.retryAfterSec)
        assertEquals(1, f3.lockoutLevel)
        assertTrue(f3.triggeredTamper)
        state = f3.newState

        // Attempt during active lockout (+10s) -> still locked, does NOT escalate or re-trigger tamper!
        val duringLock = GuardianPinVerifier.verifyOfflineWithLockout("123456", fastVectorHash, state, nowMs + 10_000L) as PinVerifyOutcome.Locked
        assertEquals(20L, duringLock.retryAfterSec)
        assertEquals(1, duringLock.lockoutLevel)
        assertFalse(duringLock.triggeredTamper)
        state = duringLock.newState

        // Advance past 30s lockout -> next 3 failures escalate to level 2 = 120s!
        nowMs += 31_000L
        repeat(2) {
            val inv = GuardianPinVerifier.verifyOfflineWithLockout("bad", fastVectorHash, state, nowMs) as PinVerifyOutcome.Invalid
            state = inv.newState
        }
        val lock2 = GuardianPinVerifier.verifyOfflineWithLockout("bad", fastVectorHash, state, nowMs) as PinVerifyOutcome.Locked
        assertEquals(120L, lock2.retryAfterSec)
        assertEquals(2, lock2.lockoutLevel)
        assertTrue(lock2.triggeredTamper)
        state = lock2.newState

        // Advance past 120s -> next 3 failures escalate to level 3 = 600s!
        nowMs += 121_000L
        repeat(2) {
            state = (GuardianPinVerifier.verifyOfflineWithLockout("bad", fastVectorHash, state, nowMs) as PinVerifyOutcome.Invalid).newState
        }
        val lock3 = GuardianPinVerifier.verifyOfflineWithLockout("bad", fastVectorHash, state, nowMs) as PinVerifyOutcome.Locked
        assertEquals(600L, lock3.retryAfterSec)
        assertEquals(3, lock3.lockoutLevel)
        assertTrue(lock3.triggeredTamper)
        state = lock3.newState

        // Level 4 stays capped at 600s
        nowMs += 601_000L
        repeat(2) {
            state = (GuardianPinVerifier.verifyOfflineWithLockout("bad", fastVectorHash, state, nowMs) as PinVerifyOutcome.Invalid).newState
        }
        val lock4 = GuardianPinVerifier.verifyOfflineWithLockout("bad", fastVectorHash, state, nowMs) as PinVerifyOutcome.Locked
        assertEquals(600L, lock4.retryAfterSec)
        assertEquals(4, lock4.lockoutLevel)
        state = lock4.newState

        // Valid PIN after lockout expires resets ALL counters to 0!
        nowMs += 601_000L
        val valid = GuardianPinVerifier.verifyOfflineWithLockout("123456", fastVectorHash, state, nowMs) as PinVerifyOutcome.Valid
        assertEquals(0, valid.newState.failedAttempts)
        assertEquals(0, valid.newState.lockoutLevel)
        assertNull(valid.newState.lockedUntilUtcMs)
    }

    @Test
    fun tamperAuthFailedEnvelopeUsesAppUsageModuleIdForServerCoreRouting() {
        val env = GuardianPinVerifier.buildTamperAuthFailedEvent(
            deviceId = "dev_1",
            deviceName = "Pixel",
            lockoutLevel = 1,
            retryAfterSec = 30,
            occurredAtUtcMs = 1_700_000_000_000L,
            monotonicMs = 5555L,
        )
        assertEquals(MODULE_ID_APP_USAGE, env.moduleId)
        assertEquals("tamper.auth_failed", env.eventType)
        assertEquals("dev_1", env.deviceId)
    }
}
