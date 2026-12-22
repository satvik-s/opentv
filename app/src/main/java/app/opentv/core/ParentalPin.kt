/*
 * This file is part of OpenTV.
 * Copyright (C) 2026 The OpenTV Contributors
 * Licensed under the GNU General Public License v3.0 or later.
 */
package app.opentv.core

import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64
import java.util.Locale
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * The attempt limit on the parental PIN, as it is kept between launches.
 *
 * [failures] counts wrong answers in a row; a right answer clears it. While a lock runs, [lockMillis]
 * is its length, [lockStartElapsed] the `elapsedRealtime` it began at and [lockStartWall] the wall-clock
 * time it began at. Both clocks are kept because neither is enough on its own (see
 * [ParentalPin.remainingMillis]).
 */
@Serializable
data class PinLockout(
    val failures: Int = 0,
    val lockStartElapsed: Long = 0L,
    val lockMillis: Long = 0L,
    val lockStartWall: Long = 0L,
)

/**
 * The parental PIN's stored form and attempt limit. Free of Android types so the rules run on the JVM;
 * [AppSettings] reads and writes the strings and supplies the clocks.
 *
 * ### Storage
 * `pbkdf2$<iterations>$<salt, Base64>$<hash, Base64>`: PBKDF2-HMAC-SHA256 with a fresh random salt of
 * [SALT_BYTES] for each PIN set, so two installs with the same PIN store different strings. Installs from
 * before this format kept an unsalted SHA-256 hex digest; [isLegacy] recognises it so the caller can accept
 * it once and store it again with [hash].
 *
 * ### What this does and does not protect
 * A four-digit PIN has only 10,000 possibilities. The salt and iteration count make each guess slow and
 * defeat precomputed tables. They do not stop someone who has copied the app's private storage from trying
 * every PIN offline. The attempt limit only slows guessing on the device itself. This is a family lock,
 * not a vault.
 */
object ParentalPin {
    /** PBKDF2 rounds for new hashes. Each stored hash names its own count, so this can rise later. */
    const val ITERATIONS = 120_000

    const val SALT_BYTES = 16
    const val HASH_BYTES = 32

    /** Wrong answers allowed before the first lock. */
    const val FREE_ATTEMPTS = 3

    /** Lock lengths after each wrong answer past [FREE_ATTEMPTS]: 30 s, 1 min, 5 min, 15 min, then 1 h for good. */
    private val DELAYS_MILLIS = longArrayOf(30_000L, 60_000L, 300_000L, 900_000L, 3_600_000L)

    private const val SCHEME = "pbkdf2"
    private const val SEPARATOR = "\$"
    private const val LEGACY_SALT = "opentv-pin::"

    /** Sanity bound on a stored iteration count, so a corrupt value cannot stall the app for minutes. */
    private const val MAX_STORED_ITERATIONS = 10_000_000

    private val random = SecureRandom()
    private val json = Json { ignoreUnknownKeys = true }

    /** A fresh random salt, for one PIN. */
    fun newSalt(): ByteArray = ByteArray(SALT_BYTES).also { random.nextBytes(it) }

    /** The stored form of [pin]. A new salt is drawn unless one is given (tests do). */
    fun hash(pin: String, salt: ByteArray = newSalt(), iterations: Int = ITERATIONS): String {
        val derived = pbkdf2HmacSha256(pin.toByteArray(Charsets.UTF_8), salt, iterations, HASH_BYTES)
        val encoder = Base64.getEncoder()
        return listOf(SCHEME, iterations.toString(), encoder.encodeToString(salt), encoder.encodeToString(derived))
            .joinToString(SEPARATOR)
    }

    /** Whether [pin] is the PIN that [stored] was made from. False for an empty PIN or a malformed [stored]. */
    fun matches(pin: String, stored: String): Boolean {
        if (pin.isEmpty()) return false
        val parts = stored.split(SEPARATOR)
        if (parts.size != 4 || parts[0] != SCHEME) return false
        val iterations = parts[1].toIntOrNull()?.takeIf { it in 1..MAX_STORED_ITERATIONS } ?: return false
        val salt = decode(parts[2]) ?: return false
        val expected = decode(parts[3])?.takeIf { it.isNotEmpty() } ?: return false
        val actual = pbkdf2HmacSha256(pin.toByteArray(Charsets.UTF_8), salt, iterations, expected.size)
        return MessageDigest.isEqual(actual, expected)
    }

    /** Whether [stored] is an unsalted SHA-256 hex digest, as written before the salted format. */
    fun isLegacy(stored: String): Boolean =
        stored.length == 64 && stored.all { it in '0'..'9' || it in 'a'..'f' }

    /** Whether [pin] matches a legacy digest from [isLegacy]. Compared in constant time. */
    fun matchesLegacy(pin: String, stored: String): Boolean {
        val digest = MessageDigest.getInstance("SHA-256").digest((LEGACY_SALT + pin).toByteArray(Charsets.UTF_8))
        val hex = digest.joinToString("") { "%02x".format(it) }
        return MessageDigest.isEqual(hex.toByteArray(Charsets.US_ASCII), stored.toByteArray(Charsets.US_ASCII))
    }

    /** How long the PIN is refused after [failures] wrong answers in a row: nothing before [FREE_ATTEMPTS], then the steps, capped. */
    fun delayAfter(failures: Int): Long {
        val step = failures - FREE_ATTEMPTS
        return if (step < 0) 0L else DELAYS_MILLIS[minOf(step, DELAYS_MILLIS.lastIndex)]
    }

    /** The state after a wrong answer made at ([elapsedNow], [wallNow]). */
    fun afterFailure(previous: PinLockout, elapsedNow: Long, wallNow: Long): PinLockout {
        val failures = previous.failures + 1
        val delay = delayAfter(failures)
        return if (delay == 0L) {
            PinLockout(failures = failures)
        } else {
            PinLockout(failures = failures, lockStartElapsed = elapsedNow, lockMillis = delay, lockStartWall = wallNow)
        }
    }

    /**
     * Milliseconds until the PIN may be tried again; zero when it may.
     *
     * `elapsedRealtime` only moves forward within one boot, so changing the wall clock cannot shorten a lock
     * while the device stays on. After a reboot that count starts again from zero and means nothing against
     * the stored start, so the wall clock is used instead. Either way the answer is held to `0..lockMillis`.
     */
    fun remainingMillis(state: PinLockout, elapsedNow: Long, wallNow: Long): Long {
        if (state.lockMillis <= 0L) return 0L
        val left = if (elapsedNow < state.lockStartElapsed) {
            state.lockStartWall + state.lockMillis - wallNow
        } else {
            state.lockStartElapsed + state.lockMillis - elapsedNow
        }
        return left.coerceIn(0L, state.lockMillis)
    }

    /** `m:ss`, or `h:mm:ss` from an hour up, rounded up to the second so a running lock never reads `0:00`. */
    fun formatRemaining(millis: Long): String {
        val seconds = (millis.coerceAtLeast(0L) + 999L) / 1000L
        val hours = seconds / 3600L
        val minutes = (seconds % 3600L) / 60L
        val secs = seconds % 60L
        return if (hours > 0L) {
            String.format(Locale.ROOT, "%d:%02d:%02d", hours, minutes, secs)
        } else {
            String.format(Locale.ROOT, "%d:%02d", minutes, secs)
        }
    }

    /** The lock state as stored. */
    fun encodeLockout(state: PinLockout): String = json.encodeToString(PinLockout.serializer(), state)

    /** The lock state as stored; a missing or unreadable value is a clean slate. */
    fun decodeLockout(text: String?): PinLockout =
        text?.let { runCatching { json.decodeFromString(PinLockout.serializer(), it) }.getOrNull() } ?: PinLockout()

    private fun decode(text: String): ByteArray? = runCatching { Base64.getDecoder().decode(text) }.getOrNull()

    /**
     * RFC 8018 PBKDF2 with HMAC-SHA256. Written out here, not taken from `SecretKeyFactory`, because that
     * algorithm name is not provided on every Android version this app supports.
     */
    internal fun pbkdf2HmacSha256(password: ByteArray, salt: ByteArray, iterations: Int, keyLength: Int): ByteArray {
        require(password.isNotEmpty() && iterations >= 1 && keyLength >= 1)
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(password, "HmacSHA256"))
        val out = ByteArray(keyLength)
        var written = 0
        var block = 1
        while (written < keyLength) {
            mac.update(salt)
            mac.update(byteArrayOf((block ushr 24).toByte(), (block ushr 16).toByte(), (block ushr 8).toByte(), block.toByte()))
            var u = mac.doFinal()
            val t = u.copyOf()
            repeat(iterations - 1) {
                u = mac.doFinal(u)
                for (i in t.indices) t[i] = (t[i].toInt() xor u[i].toInt()).toByte()
            }
            val n = minOf(t.size, keyLength - written)
            t.copyInto(out, written, 0, n)
            written += n
            block++
        }
        return out
    }
}
