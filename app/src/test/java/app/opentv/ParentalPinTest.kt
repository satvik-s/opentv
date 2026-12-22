/*
 * This file is part of OpenTV.
 * Copyright (C) 2026 The OpenTV Contributors
 * Licensed under the GNU General Public License v3.0 or later.
 */
package app.opentv

import app.opentv.backup.BackupCodec
import app.opentv.backup.BackupPref
import app.opentv.core.ParentalPin
import app.opentv.core.PinLockout
import com.google.common.truth.Truth.assertThat
import kotlinx.serialization.json.JsonPrimitive
import org.junit.Test
import java.security.MessageDigest

/**
 * The parental PIN's stored form and attempt limit ([ParentalPin]). Pure JVM: the clocks are passed in.
 * The vectors were computed with Python's `hashlib`, which is independent of this code.
 */
class ParentalPinTest {

    private fun hex(bytes: ByteArray): String = bytes.joinToString("") { "%02x".format(it) }

    @Test
    fun `a stored PIN verifies only its own digits`() {
        val stored = ParentalPin.hash("1234")
        assertThat(ParentalPin.matches("1234", stored)).isTrue()
        assertThat(ParentalPin.matches("1235", stored)).isFalse()
        assertThat(ParentalPin.matches("4321", stored)).isFalse()
        assertThat(ParentalPin.matches("", stored)).isFalse()
    }

    @Test
    fun `the same PIN hashed twice gets a fresh salt, so the stored strings differ`() {
        val first = ParentalPin.hash("1234")
        val second = ParentalPin.hash("1234")
        assertThat(first).isNotEqualTo(second)
        assertThat(ParentalPin.matches("1234", first)).isTrue()
        assertThat(ParentalPin.matches("1234", second)).isTrue()
        assertThat(java.util.Base64.getDecoder().decode(first.split("\$")[2])).hasLength(ParentalPin.SALT_BYTES)
    }

    @Test
    fun `the salt, not only the PIN, decides the hash`() {
        val a = ParentalPin.hash("1234", salt = ByteArray(16) { 1 })
        val b = ParentalPin.hash("1234", salt = ByteArray(16) { 2 })
        assertThat(a).isNotEqualTo(b)
    }

    @Test
    fun `the stored form is pbkdf2 with the iteration count, the salt and the hash`() {
        // Salt 00..0f, 120,000 iterations, PIN 1234. Computed with hashlib.pbkdf2_hmac.
        val stored = ParentalPin.hash("1234", salt = ByteArray(16) { it.toByte() })
        assertThat(stored).isEqualTo(
            "pbkdf2\$120000\$AAECAwQFBgcICQoLDA0ODw==\$UHAyHKNNva/pslNx0cD4O8r+Bz+64fInTwCm1saOmJk=",
        )
        assertThat(ParentalPin.matches("1234", stored)).isTrue()
        assertThat(ParentalPin.ITERATIONS).isAtLeast(120_000)
    }

    @Test
    fun `PBKDF2-HMAC-SHA256 matches published vectors`() {
        // RFC 7914 section 11, and a second count checked against hashlib.
        assertThat(hex(ParentalPin.pbkdf2HmacSha256("passwd".toByteArray(), "salt".toByteArray(), 1, 64)))
            .isEqualTo(
                "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc" +
                    "49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783",
            )
        assertThat(hex(ParentalPin.pbkdf2HmacSha256("passwd".toByteArray(), "salt".toByteArray(), 2, 32)))
            .isEqualTo("2d412f896e76685e30df569f0a740634e31f031f749d607d9e44210bffb91a6a")
    }

    @Test
    fun `a legacy unsalted SHA-256 hash is recognised and matched, and nothing else is`() {
        // sha256("opentv-pin::1234"), as AppSettings wrote it before the salted format.
        val legacy = "d6586c7dce6f1da8a5796d260560d42b8f42152295e38b5fa61a448172704e02"
        assertThat(ParentalPin.isLegacy(legacy)).isTrue()
        assertThat(ParentalPin.matchesLegacy("1234", legacy)).isTrue()
        assertThat(ParentalPin.matchesLegacy("4321", legacy)).isFalse()
        assertThat(ParentalPin.matches("1234", legacy)).isFalse()

        val digest = MessageDigest.getInstance("SHA-256").digest("opentv-pin::1234".toByteArray())
        assertThat(hex(digest)).isEqualTo(legacy)

        assertThat(ParentalPin.isLegacy(ParentalPin.hash("1234"))).isFalse()
    }

    @Test
    fun `a malformed stored value never verifies`() {
        assertThat(ParentalPin.matches("1234", "")).isFalse()
        assertThat(ParentalPin.matches("1234", "pbkdf2\$nope\$AAAA\$AAAA")).isFalse()
        assertThat(ParentalPin.matches("1234", "pbkdf2\$0\$AAAA\$AAAA")).isFalse()
        assertThat(ParentalPin.matches("1234", "pbkdf2\$1\$!!\$!!")).isFalse()
        assertThat(ParentalPin.matches("1234", "pbkdf2\$1\$AAAA")).isFalse()
    }

    @Test
    fun `wrong answers are free twice, then each one locks longer, up to an hour`() {
        assertThat(ParentalPin.delayAfter(0)).isEqualTo(0L)
        assertThat(ParentalPin.delayAfter(2)).isEqualTo(0L)
        assertThat(listOf(3, 4, 5, 6, 7, 8, 20).map(ParentalPin::delayAfter))
            .containsExactly(30_000L, 60_000L, 300_000L, 900_000L, 3_600_000L, 3_600_000L, 3_600_000L).inOrder()

        // Walk eight wrong answers, waiting out each lock as a child would.
        var clock = 0L
        var state = PinLockout()
        val locks = mutableListOf<Long>()
        repeat(8) {
            state = ParentalPin.afterFailure(state, elapsedNow = clock, wallNow = clock)
            locks += state.lockMillis
            clock += state.lockMillis
        }
        assertThat(state.failures).isEqualTo(8)
        assertThat(locks).containsExactly(0L, 0L, 30_000L, 60_000L, 300_000L, 900_000L, 3_600_000L, 3_600_000L).inOrder()
    }

    @Test
    fun `a running lock counts down to zero`() {
        val state = ParentalPin.afterFailure(PinLockout(failures = 2), elapsedNow = 1_000L, wallNow = 5_000L)
        assertThat(state.lockMillis).isEqualTo(30_000L)
        assertThat(ParentalPin.remainingMillis(state, elapsedNow = 1_000L, wallNow = 5_000L)).isEqualTo(30_000L)
        assertThat(ParentalPin.remainingMillis(state, elapsedNow = 11_000L, wallNow = 15_000L)).isEqualTo(20_000L)
        assertThat(ParentalPin.remainingMillis(state, elapsedNow = 31_000L, wallNow = 35_000L)).isEqualTo(0L)
    }

    @Test
    fun `moving the wall clock during a lock does not shorten it`() {
        val state = ParentalPin.afterFailure(PinLockout(failures = 2), elapsedNow = 1_000_000L, wallNow = 5_000_000L)
        // Ten seconds of real time later, but the wall clock was set forward a day.
        val wallJumped = 5_000_000L + 86_400_000L
        assertThat(ParentalPin.remainingMillis(state, elapsedNow = 1_010_000L, wallNow = wallJumped)).isEqualTo(20_000L)
        // And set back: still never more than the lock's length.
        assertThat(ParentalPin.remainingMillis(state, elapsedNow = 1_000_000L, wallNow = 0L)).isEqualTo(30_000L)
    }

    @Test
    fun `after a reboot the wall clock measures the lock, and it is never longer than the lock`() {
        // Locked at 1,000,000 ms since boot. The device rebooted, so elapsed time is 2,000 now.
        val state = PinLockout(failures = 3, lockStartElapsed = 1_000_000L, lockMillis = 30_000L, lockStartWall = 5_000_000L)
        assertThat(ParentalPin.remainingMillis(state, elapsedNow = 2_000L, wallNow = 5_010_000L)).isEqualTo(20_000L)
        assertThat(ParentalPin.remainingMillis(state, elapsedNow = 2_000L, wallNow = 9_000_000L)).isEqualTo(0L)
        // A wall clock set far back after the reboot still gives at most the lock's length.
        assertThat(ParentalPin.remainingMillis(state, elapsedNow = 2_000L, wallNow = 0L)).isEqualTo(30_000L)
    }

    @Test
    fun `no lock means nothing remaining`() {
        assertThat(ParentalPin.remainingMillis(PinLockout(), elapsedNow = 10L, wallNow = 10L)).isEqualTo(0L)
        assertThat(ParentalPin.remainingMillis(PinLockout(failures = 2), elapsedNow = 10L, wallNow = 10L)).isEqualTo(0L)
    }

    @Test
    fun `the countdown rounds up to whole seconds and adds hours from an hour up`() {
        assertThat(ParentalPin.formatRemaining(30_000L)).isEqualTo("0:30")
        assertThat(ParentalPin.formatRemaining(29_001L)).isEqualTo("0:30")
        assertThat(ParentalPin.formatRemaining(29_000L)).isEqualTo("0:29")
        assertThat(ParentalPin.formatRemaining(59_500L)).isEqualTo("1:00")
        assertThat(ParentalPin.formatRemaining(299_000L)).isEqualTo("4:59")
        assertThat(ParentalPin.formatRemaining(900_000L)).isEqualTo("15:00")
        assertThat(ParentalPin.formatRemaining(3_600_000L)).isEqualTo("1:00:00")
        assertThat(ParentalPin.formatRemaining(0L)).isEqualTo("0:00")
    }

    @Test
    fun `the lock state survives storage, and anything unreadable is a clean slate`() {
        val state = PinLockout(failures = 5, lockStartElapsed = 42L, lockMillis = 300_000L, lockStartWall = 7L)
        assertThat(ParentalPin.decodeLockout(ParentalPin.encodeLockout(state))).isEqualTo(state)
        assertThat(ParentalPin.decodeLockout(null)).isEqualTo(PinLockout())
        assertThat(ParentalPin.decodeLockout("not json")).isEqualTo(PinLockout())
    }

    @Test
    fun `the PIN and its lock never go into a backup, even one with logins, and a restore does not bring them back`() {
        // The on-disk key names, as AppSettings stores them.
        val pinHashKey = "parental_pin_hash"
        val pinLockoutKey = "parental_pin_lockout"
        val raw = mapOf<String, Any?>(
            pinHashKey to ParentalPin.hash("1234"),
            pinLockoutKey to ParentalPin.encodeLockout(PinLockout(failures = 4)),
            "smb_password" to "hunter2",
            "theme_mode" to "DARK",
        )

        val withLogins = BackupCodec.exportPreferences(raw, includeSecrets = true)
        assertThat(withLogins.keys).containsExactly("smb_password", "theme_mode")
        assertThat(BackupCodec.exportPreferences(raw, includeSecrets = false).keys).containsExactly("theme_mode")

        // A file written by an older build that did carry the hash must not bring it back on restore.
        val fromOldBackup = withLogins + mapOf(
            pinHashKey to BackupPref("string", JsonPrimitive("x")),
            pinLockoutKey to BackupPref("string", JsonPrimitive("x")),
        )
        val restored = BackupCodec.restorePreferences(fromOldBackup, sourceIds = emptyMap())
        assertThat(restored.keys).containsNoneOf(pinHashKey, pinLockoutKey)
        assertThat(restored.keys).containsExactly("smb_password", "theme_mode")
    }
}
