package com.yueguard.android.engine

import java.security.MessageDigest
import java.time.Instant
import java.util.Locale
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

data class GeneratedOfflineCode(
    val code: String,
    val slot: Long,
    val durationBucketMin: Int,
    val validUntilUtcMs: Long,
)

data class OfflineUnlockVerification(
    val valid: Boolean,
    val durationBucketMin: Int = 0,
    val matchedSlot: Long = 0,
    val matchedCode: String = "",
) {
    val replayKey: String
        get() = if (valid && matchedCode.isNotEmpty()) {
            OfflineUnlockVerifier.replayKey(matchedSlot, matchedCode)
        } else {
            ""
        }
}

/**
 * Exact Kotlin parity for `backend/internal/protocol/offline_unlock.go`.
 *
 * CRITICAL invariants:
 * 1. HMAC key is the RAW UTF-8 bytes of `offlineUnlockSecret` (the 64-char ASCII hex string),
 *    NEVER hex-decoded!
 * 2. Truncation assembles `mac[0..3]` into an UNSIGNED 32-bit value stored in a `Long`
 *    before `% 100_000_000L` (signed `Int` breaks when `mac[0] >= 0x80`).
 * 3. Formats with `Locale.US` `"%08d"` preserving leading zeroes.
 * 4. Verifier checks `slots = [curSlot, curSlot - 1]` x `buckets = [15, 30, 60]` without
 *    early exit using constant-time `MessageDigest.isEqual`, preferring `curSlot`.
 */
object OfflineUnlockVerifier {
    const val SLOT_DURATION_SEC: Long = 300L
    val SUPPORTED_BUCKETS_MIN: List<Int> = listOf(15, 30, 60)

    fun slotForUnixSec(unixNowSec: Long): Long = Math.floorDiv(unixNowSec, SLOT_DURATION_SEC)

    fun computeCodeForSlot(
        secret: String,
        deviceId: String,
        durationBucketMin: Int,
        slot: Long,
    ): String {
        require(secret.isNotEmpty()) { "offline unlock secret must not be empty" }
        require(deviceId.isNotEmpty()) { "deviceId must not be empty" }
        require(durationBucketMin in SUPPORTED_BUCKETS_MIN) {
            "unsupported duration_bucket_min $durationBucketMin (supported: $SUPPORTED_BUCKETS_MIN)"
        }

        val mac = Mac.getInstance("HmacSHA256").apply {
            init(SecretKeySpec(secret.toByteArray(Charsets.UTF_8), "HmacSHA256"))
        }.doFinal("$deviceId|$durationBucketMin|$slot".toByteArray(Charsets.UTF_8))

        val u32: Long =
            ((mac[0].toLong() and 0xFFL) shl 24) or
                ((mac[1].toLong() and 0xFFL) shl 16) or
                ((mac[2].toLong() and 0xFFL) shl 8) or
                (mac[3].toLong() and 0xFFL)

        return String.format(Locale.US, "%08d", u32 % 100_000_000L)
    }

    fun generateCode(
        secret: String,
        deviceId: String,
        durationBucketMin: Int,
        nowUtcMs: Long,
    ): GeneratedOfflineCode {
        val slot = slotForUnixSec(Math.floorDiv(nowUtcMs, 1000L))
        val code = computeCodeForSlot(secret, deviceId, durationBucketMin, slot)
        val validUntilSec = (slot + 2L) * SLOT_DURATION_SEC
        return GeneratedOfflineCode(
            code = code,
            slot = slot,
            durationBucketMin = durationBucketMin,
            validUntilUtcMs = Instant.ofEpochSecond(validUntilSec).toEpochMilli(),
        )
    }

    fun isEightAsciiDigits(code: String): Boolean =
        code.length == 8 && code.all { it in '0'..'9' }

    fun replayKey(slot: Long, code: String): String = "$slot:$code"

    fun verifyCode(
        secret: String,
        deviceId: String,
        rawCode: String,
        nowUtcMs: Long,
    ): OfflineUnlockVerification {
        val code = rawCode.trim()
        if (secret.isEmpty() || deviceId.isEmpty() || !isEightAsciiDigits(code)) {
            return OfflineUnlockVerification(valid = false)
        }

        val curSlot = slotForUnixSec(Math.floorDiv(nowUtcMs, 1000L))
        val slots = longArrayOf(curSlot, curSlot - 1L)
        val codeBytes = code.toByteArray(Charsets.UTF_8)

        var matched = false
        var matchedBucket = 0
        var matchedSlot = 0L

        // Evaluate all slot x bucket combinations without early exit; prefer curSlot over curSlot - 1.
        for (slot in slots) {
            for (bucket in SUPPORTED_BUCKETS_MIN) {
                val expected = computeCodeForSlot(secret, deviceId, bucket, slot)
                if (MessageDigest.isEqual(codeBytes, expected.toByteArray(Charsets.UTF_8))) {
                    if (!matched) {
                        matched = true
                        matchedBucket = bucket
                        matchedSlot = slot
                    }
                }
            }
        }

        return if (matched) {
            OfflineUnlockVerification(
                valid = true,
                durationBucketMin = matchedBucket,
                matchedSlot = matchedSlot,
                matchedCode = code,
            )
        } else {
            OfflineUnlockVerification(valid = false)
        }
    }
}
