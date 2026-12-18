package com.yueguard.android.engine

import com.yueguard.android.net.MODULE_ID_APP_USAGE
import com.yueguard.android.net.TelemetryEnvelope
import com.yueguard.android.net.formatInstantUtc
import java.security.MessageDigest
import java.util.Base64
import java.util.UUID
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import org.bouncycastle.crypto.generators.Argon2BytesGenerator
import org.bouncycastle.crypto.params.Argon2Parameters

data class PinLockoutState(
    val failedAttempts: Int = 0,
    val lockoutLevel: Int = 0,
    val lockedUntilUtcMs: Long? = null,
)

sealed class PinVerifyOutcome {
    data class Valid(val newState: PinLockoutState, val attemptsRemaining: Int = 3) : PinVerifyOutcome()
    data class Invalid(val newState: PinLockoutState, val attemptsRemaining: Int) : PinVerifyOutcome()
    data class Locked(
        val newState: PinLockoutState,
        val retryAfterSec: Long,
        val lockoutLevel: Int,
        val triggeredTamper: Boolean,
    ) : PinVerifyOutcome()
    data class NotConfigured(val reason: String = "protection PIN is not configured") : PinVerifyOutcome()
}

/**
 * Pure-Java (ZERO NDK) Argon2id PHC verifier & 3-strike exponential lockout state machine
 * matching `backend/internal/auth/password.go` and `backend/internal/agent/pin_verify.go`.
 */
object GuardianPinVerifier {
    const val MAX_FAILED_ATTEMPTS: Int = 3
    const val MAX_MEMORY_KB: Int = 262_144 // 256 MiB mobile OOM safety cap
    val LOCKOUT_DURATIONS_SEC: LongArray = longArrayOf(30L, 120L, 600L)

    private val RAW_STD_B64_REGEX = Regex("^[A-Za-z0-9+/]+$")

    private fun decodeRawStdBase64(encoded: String): ByteArray? {
        if (encoded.isEmpty() || !RAW_STD_B64_REGEX.matches(encoded)) return null
        if (encoded.length % 4 == 1) return null
        return try {
            val decoded = Base64.getDecoder().decode(encoded)
            if (decoded.isEmpty()) null else decoded
        } catch (_: IllegalArgumentException) {
            null
        }
    }

    /**
     * Generates an M1-compatible Argon2id PHC string using unpadded standard Base64.
     */
    fun hashPinPhc(
        pin: String,
        salt: ByteArray,
        memoryKb: Int = 19_456,
        iterations: Int = 2,
        parallelism: Int = 1,
        hashLength: Int = 32,
    ): String {
        val params = Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
            .withVersion(Argon2Parameters.ARGON2_VERSION_13)
            .withMemoryAsKB(memoryKb)
            .withIterations(iterations)
            .withParallelism(parallelism)
            .withSalt(salt)
            .build()
        val derived = ByteArray(hashLength)
        Argon2BytesGenerator().apply {
            init(params)
            generateBytes(pin.toByteArray(Charsets.UTF_8), derived)
        }
        val enc = Base64.getEncoder().withoutPadding()
        return "\$argon2id\$v=19\$m=$memoryKb,t=$iterations,p=$parallelism\$${enc.encodeToString(salt)}\$${enc.encodeToString(derived)}"
    }

    /**
     * Verifies a plaintext PIN against an M1 Go Argon2id PHC string in constant time.
     * Malformed PHC strings return `false` safely without throwing.
     */
    fun verifyPhcHash(pin: String, phcHash: String?): Boolean {
        if (phcHash.isNullOrBlank()) return false
        val parts = phcHash.split('$')
        if (parts.size != 6) return false
        if (parts[0].isNotEmpty() || parts[1] != "argon2id" || parts[2] != "v=19") return false

        var memoryKb = -1
        var iterations = -1
        var parallelism = -1
        val paramTokens = parts[3].split(',')
        if (paramTokens.size != 3) return false
        for (token in paramTokens) {
            val kv = token.split('=')
            if (kv.size != 2) return false
            val v = kv[1].toIntOrNull() ?: return false
            when (kv[0]) {
                "m" -> {
                    if (memoryKb != -1) return false
                    memoryKb = v
                }
                "t" -> {
                    if (iterations != -1) return false
                    iterations = v
                }
                "p" -> {
                    if (parallelism != -1) return false
                    parallelism = v
                }
                else -> return false
            }
        }
        if (memoryKb !in 1..MAX_MEMORY_KB || iterations <= 0 || parallelism !in 1..255) {
            return false
        }

        val salt = decodeRawStdBase64(parts[4]) ?: return false
        val expected = decodeRawStdBase64(parts[5]) ?: return false

        return try {
            val params = Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
                .withVersion(Argon2Parameters.ARGON2_VERSION_13)
                .withMemoryAsKB(memoryKb)
                .withIterations(iterations)
                .withParallelism(parallelism)
                .withSalt(salt)
                .build()
            val derived = ByteArray(expected.size)
            Argon2BytesGenerator().apply {
                init(params)
                generateBytes(pin.toByteArray(Charsets.UTF_8), derived)
            }
            MessageDigest.isEqual(derived, expected)
        } catch (_: Exception) {
            false
        }
    }

    /**
     * Executes offline PIN verification with exact 3-strike exponential lockout (`30s -> 120s -> 600s`).
     * Checks active lockout FIRST before spending Argon2id CPU.
     */
    fun verifyOfflineWithLockout(
        pin: String,
        phcHash: String?,
        state: PinLockoutState,
        nowUtcMs: Long,
    ): PinVerifyOutcome {
        if (phcHash.isNullOrBlank()) {
            return PinVerifyOutcome.NotConfigured()
        }

        // 1. Active lockout check first (do NOT consume attempts or re-emit tamper!)
        val lockedUntil = state.lockedUntilUtcMs
        if (lockedUntil != null && nowUtcMs < lockedUntil) {
            val retryAfter = ((lockedUntil - nowUtcMs + 999L) / 1000L).coerceAtLeast(1L)
            return PinVerifyOutcome.Locked(
                newState = state,
                retryAfterSec = retryAfter,
                lockoutLevel = state.lockoutLevel.coerceAtLeast(1),
                triggeredTamper = false,
            )
        }

        // 2. Expired lockout clears failedAttempts & lockedUntil, RETAINING lockoutLevel for escalation
        val working = if (lockedUntil != null && nowUtcMs >= lockedUntil) {
            state.copy(failedAttempts = 0, lockedUntilUtcMs = null)
        } else {
            state
        }

        // 3. Constant-time Argon2id PHC check
        if (verifyPhcHash(pin, phcHash)) {
            return PinVerifyOutcome.Valid(
                newState = PinLockoutState(failedAttempts = 0, lockoutLevel = 0, lockedUntilUtcMs = null),
                attemptsRemaining = MAX_FAILED_ATTEMPTS,
            )
        }

        // 4. Failed attempt -> escalate after 3 consecutive failures
        val nextFailed = working.failedAttempts + 1
        if (nextFailed < MAX_FAILED_ATTEMPTS) {
            return PinVerifyOutcome.Invalid(
                newState = working.copy(failedAttempts = nextFailed),
                attemptsRemaining = MAX_FAILED_ATTEMPTS - nextFailed,
            )
        }

        val nextLevel = working.lockoutLevel + 1
        val idx = (nextLevel - 1).coerceIn(0, LOCKOUT_DURATIONS_SEC.lastIndex)
        val durSec = LOCKOUT_DURATIONS_SEC[idx]
        val newLockedUntil = nowUtcMs + durSec * 1000L
        return PinVerifyOutcome.Locked(
            newState = PinLockoutState(
                failedAttempts = 0,
                lockoutLevel = nextLevel,
                lockedUntilUtcMs = newLockedUntil,
            ),
            retryAfterSec = durSec,
            lockoutLevel = nextLevel,
            triggeredTamper = true,
        )
    }

    /**
     * Builds the urgent `tamper.auth_failed` telemetry envelope.
     * CRITICAL: `module_id` MUST be `"app_usage"` so backend `appusage/module.go` routes it
     * to a critical Core alert `tamper.auth_failed` (Core drops unregistered `"core"` module_id!).
     */
    fun buildTamperAuthFailedEvent(
        deviceId: String,
        deviceName: String,
        lockoutLevel: Int,
        retryAfterSec: Long,
        occurredAtUtcMs: Long,
        monotonicMs: Long,
    ): TelemetryEnvelope = TelemetryEnvelope(
        eventId = "evt_${UUID.randomUUID()}",
        deviceId = deviceId,
        moduleId = MODULE_ID_APP_USAGE,
        eventType = "tamper.auth_failed",
        schemaVersion = 1,
        occurredAt = formatInstantUtc(occurredAtUtcMs),
        monotonicMs = monotonicMs,
        payload = buildJsonObject {
            put("device_id", deviceId)
            put("device_name", deviceName)
            put("lockout_level", lockoutLevel)
            put("retry_after_sec", retryAfterSec)
            put("failed_attempts", MAX_FAILED_ATTEMPTS)
            put("verified_offline", true)
        },
    )
}
