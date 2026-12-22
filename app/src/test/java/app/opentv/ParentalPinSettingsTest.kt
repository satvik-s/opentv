/*
 * This file is part of OpenTV.
 * Copyright (C) 2026 The OpenTV Contributors
 * Licensed under the GNU General Public License v3.0 or later.
 */
package app.opentv

import android.app.Application
import android.content.Context
import app.opentv.backup.BackupCodec
import app.opentv.core.AppSettings
import app.opentv.core.ParentalPin
import com.google.common.truth.Truth.assertThat
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import org.robolectric.shadows.ShadowSystemClock
import java.security.MessageDigest
import java.time.Duration

/**
 * The parental PIN as [AppSettings] keeps it: a hash from before the salted format is upgraded on the
 * first right answer, a run of wrong answers locks entry on a rising schedule, and a right answer clears
 * the count. Time is moved with [ShadowSystemClock], so the lock's length is checked, not guessed at.
 */
@RunWith(RobolectricTestRunner::class)
@Config(application = Application::class, sdk = [33])
class ParentalPinSettingsTest {

    private val context: Context get() = RuntimeEnvironment.getApplication()
    private lateinit var settings: AppSettings

    @Before
    fun reset() {
        settings = AppSettings.get(context)
        settings.clearPin()
    }

    private fun stored(): String? = settings.rawPreferences()["parental_pin_hash"] as String?

    /** What AppSettings wrote for a PIN before the salted format: unsalted SHA-256, lower-case hex. */
    private fun legacyHash(pin: String): String =
        MessageDigest.getInstance("SHA-256").digest("opentv-pin::$pin".toByteArray())
            .joinToString("") { "%02x".format(it) }

    private fun storeLegacy(pin: String) {
        assertThat(settings.writeRawPreferences(mapOf("parental_pin_hash" to legacyHash(pin)))).isTrue()
    }

    @Test
    fun `with no PIN set every entry passes`() {
        assertThat(settings.verifyPin("0000")).isTrue()
    }

    @Test
    fun `a PIN is stored salted and slow, never as the digits`() {
        settings.setPin("1234")
        val value = stored()!!
        assertThat(value).startsWith("pbkdf2\$120000\$")
        assertThat(value).doesNotContain("1234")
        assertThat(settings.verifyPin("1234")).isTrue()
        assertThat(settings.verifyPin("1235")).isFalse()
    }

    @Test
    fun `a hash from before the salted format is accepted once and stored again in it`() {
        storeLegacy("1234")
        assertThat(ParentalPin.isLegacy(stored()!!)).isTrue()

        assertThat(settings.verifyPin("1234")).isTrue()

        assertThat(stored()).startsWith("pbkdf2\$")
        assertThat(ParentalPin.isLegacy(stored()!!)).isFalse()
        assertThat(settings.verifyPin("1234")).isTrue()
        assertThat(settings.verifyPin("0000")).isFalse()
    }

    @Test
    fun `a wrong answer against a legacy hash changes nothing about the hash`() {
        storeLegacy("1234")
        assertThat(settings.verifyPin("0000")).isFalse()
        assertThat(stored()).isEqualTo(legacyHash("1234"))
    }

    @Test
    fun `three wrong answers lock the PIN for 30 seconds, and the right one is not checked meanwhile`() {
        settings.setPin("1234")
        repeat(3) { assertThat(settings.verifyPin("0000")).isFalse() }

        assertThat(settings.pinLockoutRemainingMillis()).isAtLeast(25_000L)
        assertThat(settings.pinLockoutRemainingMillis()).isAtMost(30_000L)
        assertThat(settings.verifyPin("1234")).isFalse()

        ShadowSystemClock.advanceBy(Duration.ofSeconds(31))
        assertThat(settings.pinLockoutRemainingMillis()).isEqualTo(0L)
        assertThat(settings.verifyPin("1234")).isTrue()
    }

    @Test
    fun `each wrong answer after a lock ends starts a longer one`() {
        settings.setPin("1234")
        repeat(3) { settings.verifyPin("0000") }
        ShadowSystemClock.advanceBy(Duration.ofSeconds(31))

        assertThat(settings.verifyPin("0000")).isFalse()
        assertThat(settings.pinLockoutRemainingMillis()).isAtLeast(55_000L)
        assertThat(settings.pinLockoutRemainingMillis()).isAtMost(60_000L)

        ShadowSystemClock.advanceBy(Duration.ofSeconds(61))
        assertThat(settings.verifyPin("0000")).isFalse()
        assertThat(settings.pinLockoutRemainingMillis()).isAtLeast(295_000L)
        assertThat(settings.pinLockoutRemainingMillis()).isAtMost(300_000L)
    }

    @Test
    fun `a right answer clears the count, so the next lock starts at the first step again`() {
        settings.setPin("1234")
        repeat(2) { settings.verifyPin("0000") }
        assertThat(settings.verifyPin("1234")).isTrue()

        repeat(2) { settings.verifyPin("0000") }
        assertThat(settings.pinLockoutRemainingMillis()).isEqualTo(0L)

        settings.verifyPin("0000")
        assertThat(settings.pinLockoutRemainingMillis()).isAtLeast(25_000L)
        assertThat(settings.pinLockoutRemainingMillis()).isAtMost(30_000L)
    }

    @Test
    fun `a new PIN starts with a clean count`() {
        settings.setPin("1234")
        repeat(3) { settings.verifyPin("0000") }
        assertThat(settings.pinLockoutRemainingMillis()).isGreaterThan(0L)

        settings.setPin("4321")
        assertThat(settings.pinLockoutRemainingMillis()).isEqualTo(0L)
        assertThat(settings.verifyPin("4321")).isTrue()
    }

    @Test
    fun `the backup file leaves out the PIN and its lock, even with logins included`() {
        settings.setPin("1234")
        repeat(3) { settings.verifyPin("0000") }

        val exported = BackupCodec.exportPreferences(settings.rawPreferences(), includeSecrets = true)
        assertThat(exported.keys).doesNotContain("parental_pin_hash")
        assertThat(exported.keys).doesNotContain("parental_pin_lockout")
    }
}
