/*
 * Copyright (C) 2026 The Android Open Source Project
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package com.android.niapsec.encryption

import android.app.KeyguardManager
import android.content.Context
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.util.Log
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.android.niapsec.encryption.api.EncryptionManager
import com.android.niapsec.encryption.api.KeyProviderType
import com.android.niapsec.encryption.api.ProtectedDataUnavailableException
import com.android.niapsec.encryption.api.RawHybridKeyPolicy
import com.android.niapsec.encryption.tools.RawHybridDiagnostics
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Assume.assumeTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File
import java.security.KeyFactory
import java.security.KeyStore
import java.security.PrivateKey
import java.util.UUID
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory

/**
 * Key policy tests for RAW_HYBRID ([RawHybridKeyPolicy], format byte bits 7-6).
 *
 * Needs an unlocked device with a secure lock screen. The tests without an argument use a 1-second
 * authentication timeout, so the authentication has always expired when they run: they check the
 * key attributes, the fallback to the asymmetric envelope, the exceptions, the sweep and migration
 * behavior without an authentication, and tamper detection of the policy bits.
 *
 * The `authWindow` tests need a fresh user authentication: unlock the device (PIN, pattern,
 * password or strong biometric), then within [AUTH_WINDOW_SECONDS] run
 *
 *     adb shell am instrument -w -e authWindow true \
 *       -e class com.android.niapsec.encryption.RawHybridKeyPolicyTest \
 *       com.android.niapsec.encryption.test/androidx.test.runner.AndroidJUnitRunner
 */
@RunWith(AndroidJUnit4::class)
class RawHybridKeyPolicyTest {

    companion object {
        private const val TAG = "RawHybridKeyPolicyTest"
        private const val FORMAT_OFFSET = 4
        private const val EXPIRED_TIMEOUT_SECONDS = 1
        private const val AUTH_WINDOW_SECONDS = 300
        private val EXPIRED = RawHybridKeyPolicy.UserAuthentication(EXPIRED_TIMEOUT_SECONDS)
        private val WINDOW = RawHybridKeyPolicy.UserAuthentication(AUTH_WINDOW_SECONDS)
    }

    private lateinit var context: Context
    private lateinit var keyStore: KeyStore
    private lateinit var testDir: File
    private val aliasesToDestroy = mutableListOf<String>()

    @Before
    fun setup() {
        context = InstrumentationRegistry.getInstrumentation().targetContext
        val km = context.getSystemService(Context.KEYGUARD_SERVICE) as KeyguardManager
        assumeTrue("Device must be unlocked", !km.isDeviceLocked)
        assumeTrue("Device must have a secure lock screen", km.isDeviceSecure)
        keyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        testDir = File(context.cacheDir, "rawhybrid_policy_${UUID.randomUUID()}").apply { mkdirs() }
        RawHybridDiagnostics.forceLockedWritePath = false
        RawHybridDiagnostics.residueFlushEnabled = true
    }

    @After
    fun tearDown() {
        RawHybridDiagnostics.forceLockedWritePath = false
        for (alias in aliasesToDestroy) {
            try {
                manager(alias).destroy()
            } catch (_: Exception) {
            }
        }
        aliasesToDestroy.clear()
        if (::testDir.isInitialized) testDir.deleteRecursively()
    }

    private fun newAlias() = "policy_test_${UUID.randomUUID().toString().replace("-", "")}".also { aliasesToDestroy.add(it) }

    private fun manager(
        alias: String,
        policy: RawHybridKeyPolicy = RawHybridKeyPolicy.UnlockedDeviceRequired,
        rewrapOnRead: Boolean = true
    ) = EncryptionManager(
        context = context,
        masterKeyUri = "android-keystore://$alias",
        providerType = KeyProviderType.RAW_HYBRID,
        unlockedDeviceRequired = true,
        lockStatePollCount = 1,
        lockStatePollIntervalMs = 0L,
        rewrapOnRead = rewrapOnRead,
        keyPolicy = policy
    )

    private fun formatOf(file: File): Int = file.readBytes()[FORMAT_OFFSET].toInt() and 0xFF

    private fun write(m: EncryptionManager, file: File, text: String) =
        m.encryptToFile(file).use { it.write(text.toByteArray(Charsets.UTF_8)) }

    private fun writeStream(m: EncryptionManager, file: File, text: String) =
        m.encryptToFileStream(file).use { it.write(text.toByteArray(Charsets.UTF_8)) }

    private fun read(m: EncryptionManager, file: File): String =
        m.decryptFromFile(file).use { it.reader(Charsets.UTF_8).readText() }

    private fun readStream(m: EncryptionManager, file: File): String =
        m.decryptFromFileStream(file).use { it.reader(Charsets.UTF_8).readText() }

    private fun lockedWrite(m: EncryptionManager, file: File, text: String) {
        RawHybridDiagnostics.forceLockedWritePath = true
        try {
            write(m, file, text)
        } finally {
            RawHybridDiagnostics.forceLockedWritePath = false
        }
    }

    private fun assertUnavailable(expected: ProtectedDataUnavailableException.Reason, block: () -> Unit) {
        try {
            block()
            fail("Expected ProtectedDataUnavailableException($expected)")
        } catch (e: ProtectedDataUnavailableException) {
            Log.i(TAG, "Unavailable as expected: ${e.reason} (cause ${e.cause?.javaClass?.simpleName})")
            assertEquals(expected, e.reason)
        }
    }

    private fun assertRejected(what: String, block: () -> Unit) {
        try {
            block()
            fail("$what must not decrypt")
        } catch (e: ProtectedDataUnavailableException) {
            fail("$what must be rejected as invalid, not as unavailable (${e.reason})")
        } catch (expected: Exception) {
            Log.i(TAG, "$what rejected: ${expected.javaClass.simpleName}: ${expected.message}")
        }
    }

    /** Lets an authentication made right before the test expire for the 1-second keys. */
    private fun waitForExpiry() = Thread.sleep(EXPIRED_TIMEOUT_SECONDS * 1000L + 500L)

    private fun requireAuthWindow() = assumeTrue(
        "Needs a fresh user authentication (-e authWindow true right after unlocking)",
        InstrumentationRegistry.getArguments().getString("authWindow") == "true"
    )

    private fun flipPolicyBit6(file: File) {
        val bytes = file.readBytes()
        bytes[FORMAT_OFFSET] = (bytes[FORMAT_OFFSET].toInt() xor 0x40).toByte()
        file.writeBytes(bytes)
    }

    // ---------------------------------------------------------------------------------------
    // Without a recent authentication (1-second keys)
    // ---------------------------------------------------------------------------------------

    @Test
    fun authPolicy_createsSeparateKeys_thatRequireUserAuthenticationWithTheTimeout() {
        val alias = newAlias()
        manager(alias, EXPIRED)

        val ecKey = keyStore.getKey("${alias}_auth", null) as PrivateKey
        val ecInfo = KeyFactory.getInstance(ecKey.algorithm, "AndroidKeyStore").getKeySpec(ecKey, KeyInfo::class.java)
        val aesKey = keyStore.getKey("${alias}_aes_udr_auth", null) as SecretKey
        val aesInfo = SecretKeyFactory.getInstance(aesKey.algorithm, "AndroidKeyStore").getKeySpec(aesKey, KeyInfo::class.java) as KeyInfo
        for ((name, info) in listOf("EC" to ecInfo, "AES" to aesInfo)) {
            assertTrue("$name key must require user authentication", info.isUserAuthenticationRequired)
            assertEquals("$name key timeout", EXPIRED_TIMEOUT_SECONDS, info.userAuthenticationValidityDurationSeconds)
            assertEquals(
                "$name key authenticators",
                KeyProperties.AUTH_DEVICE_CREDENTIAL or KeyProperties.AUTH_BIOMETRIC_STRONG,
                info.userAuthenticationType
            )
            assertFalse("$name key must not depend on biometric enrollment", info.isInvalidatedByBiometricEnrollment)
            // KeyInfo.isUnlockedDeviceRequired() exists from API 36.1 (compileSdk is 36).
            val udr = try {
                KeyInfo::class.java.getMethod("isUnlockedDeviceRequired").invoke(info) as Boolean
            } catch (e: NoSuchMethodException) {
                null
            }
            Log.i(TAG, "$name key: userAuth=${info.isUserAuthenticationRequired} timeout=${info.userAuthenticationValidityDurationSeconds}s " +
                "type=${info.userAuthenticationType} unlockedDeviceRequired=${udr ?: "n/a"} securityLevel=${info.securityLevel}")
            if (udr != null) assertTrue("$name key must also be UnlockedDeviceRequired", udr)
        }
        assertFalse("Policy 00 keys are not created by a policy 01 manager", keyStore.containsAlias(alias))
        assertFalse(keyStore.containsAlias("${alias}_aes_udr"))
    }

    @Test
    fun expiredAuthentication_writeFallsBackTo0x42_andReadThrowsAuthenticationRequired() {
        val m = manager(newAlias(), EXPIRED)
        waitForExpiry()
        val a = File(testDir, "a.enc")
        val s = File(testDir, "s.enc")
        write(m, a, "written after the authentication expired")
        writeStream(m, s, "stream written after the authentication expired")
        assertEquals("Fallback to the asymmetric envelope with policy bits 01", 0x42, formatOf(a))
        assertEquals(0x42, formatOf(s))

        assertUnavailable(ProtectedDataUnavailableException.Reason.AUTHENTICATION_REQUIRED) { read(m, a) }
        assertUnavailable(ProtectedDataUnavailableException.Reason.AUTHENTICATION_REQUIRED) { readStream(m, s) }
        assertFalse("rewrapFileKey reports false without an authentication", m.rewrapFileKey(a))
        assertEquals("The file is left unchanged", 0x42, formatOf(a))
    }

    @Test
    fun expiredAuthentication_stopsTheSweep_withoutUnsealingAnything() {
        val m = manager(newAlias(), EXPIRED)
        for (i in 0 until 3) lockedWrite(m, File(testDir, "m$i.enc"), "mail $i")
        waitForExpiry()
        val ecdhBefore = RawHybridDiagnostics.ecdhFlushRuns.get()
        val r = m.sweepAndRewrapDirectory(testDir, 0L)
        Log.i(TAG, "Sweep without authentication: $r")
        assertEquals(0, r.rewrapped)
        assertEquals("Not counted as failed", 0, r.failed)
        assertEquals("Stops at the first file", 1, r.deferred)
        assertTrue(r.stoppedEarly)
        assertEquals(3, r.remaining)
        assertEquals("No DEK is unsealed when the target key is unavailable", 0, RawHybridDiagnostics.ecdhFlushRuns.get() - ecdhBefore)
        for (i in 0 until 3) assertEquals(0x42, formatOf(File(testDir, "m$i.enc")))
        assertTrue(testDir.listFiles()!!.none { it.name.endsWith(".tmp") })
    }

    @Test
    fun authPolicyManager_readsPolicy00Files_andLeavesThemUnchangedWithoutAuthentication() {
        val alias = newAlias()
        val old = manager(alias)
        val sym = File(testDir, "sym.enc").also { write(old, it, "policy 00 symmetric") }
        val asym = File(testDir, "asym.enc").also { lockedWrite(old, it, "policy 00 asymmetric") }
        assertEquals(0x03, formatOf(sym))
        assertEquals(0x02, formatOf(asym))

        val m = manager(alias, EXPIRED)
        waitForExpiry()
        val ecdhBefore = RawHybridDiagnostics.ecdhFlushRuns.get()
        val aesBefore = RawHybridDiagnostics.aesFlushRuns.get()
        assertEquals("policy 00 symmetric", read(m, sym))
        assertEquals("policy 00 asymmetric", read(m, asym))
        // Only the reads themselves: the migration (re-wrap on read) stops before unsealing.
        assertEquals(1, RawHybridDiagnostics.aesFlushRuns.get() - aesBefore)
        assertEquals(1, RawHybridDiagnostics.ecdhFlushRuns.get() - ecdhBefore)
        assertEquals("Not migrated without an authentication", 0x03, formatOf(sym))
        assertEquals(0x02, formatOf(asym))

        val r = m.sweepAndRewrapDirectory(testDir, 0L)
        assertEquals(0, r.rewrapped)
        assertEquals(0, r.failed)
        assertTrue(r.stoppedEarly)
        assertEquals(2, r.remaining)
    }

    @Test
    fun policy00Manager_defersPolicy01Files_andStillRewrapsItsOwn() {
        val alias = newAlias()
        val auth = manager(alias, EXPIRED)
        val authFile = File(testDir, "auth.enc").also { lockedWrite(auth, it, "policy 01") }
        val m = manager(alias)
        val ownFile = File(testDir, "own.enc").also { lockedWrite(m, it, "policy 00") }
        waitForExpiry()
        assertEquals(0x42, formatOf(authFile))
        assertEquals(0x02, formatOf(ownFile))

        val r = m.sweepAndRewrapDirectory(testDir, 0L)
        Log.i(TAG, "Sweep with a policy 01 file: $r")
        assertEquals(1, r.rewrapped)
        assertEquals("The policy 01 file waits for an authentication", 1, r.deferred)
        assertEquals(0, r.failed)
        assertFalse("Only the source key is unavailable: the sweep continues", r.stoppedEarly)
        assertEquals(1, r.remaining)
        assertEquals(0x03, formatOf(ownFile))
        assertEquals(0x42, formatOf(authFile))
        assertEquals("policy 00", read(m, ownFile))
        assertUnavailable(ProtectedDataUnavailableException.Reason.AUTHENTICATION_REQUIRED) { read(m, authFile) }
    }

    /**
     * Load: many files whose source key needs an authentication (deferred one by one) must not use
     * up Keystore operations; the sweep still re-wraps the other files, and Keystore keeps working.
     */
    @Test
    fun manyDeferredFiles_underLoad_keepKeystoreUsable() {
        val count = 150
        val alias = newAlias()
        val auth = manager(alias, EXPIRED)
        val m = manager(alias)
        for (i in 0 until count) lockedWrite(auth, File(testDir, "auth_$i.enc"), "policy 01 mail $i")
        val own = File(testDir, "own.enc").also { lockedWrite(m, it, "policy 00 mail") }
        waitForExpiry()

        val sweepStart = System.nanoTime()
        val r = m.sweepAndRewrapDirectory(testDir, 0L)
        val sweepMs = (System.nanoTime() - sweepStart) / 1_000_000
        Log.i(TAG, "Load sweep: $count deferred files + 1 own: $r in $sweepMs ms")
        assertEquals(1, r.rewrapped)
        assertEquals(count, r.deferred)
        assertEquals(0, r.failed)
        assertFalse(r.stoppedEarly)
        assertEquals(0x03, formatOf(own))

        val readStart = System.nanoTime()
        for (i in 0 until count) {
            assertUnavailable(ProtectedDataUnavailableException.Reason.AUTHENTICATION_REQUIRED) {
                read(m, File(testDir, "auth_$i.enc"))
            }
        }
        val readMs = (System.nanoTime() - readStart) / 1_000_000
        Log.i(TAG, "Load reads: $count reads refused in $readMs ms")

        // Keystore must still serve new operations right away.
        val after = File(testDir, "after.enc")
        write(m, after, "after the load")
        assertEquals(0x03, formatOf(after))
        assertEquals("after the load", read(m, after))
        assertEquals("policy 00 mail", read(m, own))
    }

    @Test
    fun clearedPolicyBits_failClosed() {
        val alias = newAlias()
        manager(alias) // creates the policy 00 keys, so that the downgraded file finds a key
        val m = manager(alias, EXPIRED, rewrapOnRead = false)
        val f = File(testDir, "downgraded.enc").also { lockedWrite(m, it, "policy 01 data") }
        assertEquals(0x42, formatOf(f))
        flipPolicyBit6(f)
        assertEquals(0x02, formatOf(f))
        // Read with the policy 00 key pair: the AAD (format byte) and the key no longer match.
        assertRejected("A 0x42 file relabeled as 0x02") { read(m, f) }
    }

    @Test
    fun policyBitsWithoutKeys_areRejected() {
        val m = manager(newAlias(), rewrapOnRead = false)
        val sym = File(testDir, "sym.enc").also { write(m, it, "x") }
        val asym = File(testDir, "asym.enc").also { lockedWrite(m, it, "x") }
        flipPolicyBit6(sym)
        flipPolicyBit6(asym)
        assertEquals(0x43, formatOf(sym))
        assertEquals(0x42, formatOf(asym))
        assertRejected("0x03 relabeled as 0x43 without policy 01 keys") { read(m, sym) }
        assertRejected("0x02 relabeled as 0x42 without policy 01 keys") { read(m, asym) }
    }

    /**
     * Android deletes the keys of the user-authentication policy when the secure lock screen is
     * removed (on Android 12 to 14 also UnlockedDeviceRequired keys), while a live provider still
     * holds the cached public key. Simulated here by deleting the key pair.
     */
    @Test
    fun deletedKeyPair_isNotUsedForNewFiles() {
        val alias = newAlias()
        val m = manager(alias)
        val before = File(testDir, "before.enc").also { lockedWrite(m, it, "before") }
        keyStore.deleteEntry(alias)
        val after = File(testDir, "after.enc").also { lockedWrite(m, it, "after") }
        assertTrue("A new key pair was created", keyStore.containsAlias(alias))
        assertEquals("A file written after the deletion is readable", "after", read(m, after))
        assertRejected("A file of the deleted key pair") { read(m, before) }
    }

    @Test
    fun deletedUserAuthenticationKeyPair_isCreatedAgainWhileALockScreenExists() {
        val alias = newAlias()
        val m = manager(alias, EXPIRED)
        keyStore.deleteEntry("${alias}_auth")
        lockedWrite(m, File(testDir, "after.enc"), "after")
        assertTrue(keyStore.containsAlias("${alias}_auth"))
        assertEquals(0x42, formatOf(File(testDir, "after.enc")))
    }

    @Test
    fun destroy_removesTheKeysOfBothPolicies() {
        val alias = newAlias()
        val m = manager(alias)
        write(m, File(testDir, "k.enc"), "x")
        manager(alias, EXPIRED)
        for (suffix in listOf("", "_aes_udr", "_auth", "_aes_udr_auth")) {
            assertTrue("$alias$suffix must exist", keyStore.containsAlias("$alias$suffix"))
        }
        m.destroy()
        for (suffix in listOf("", "_aes_udr", "_auth", "_aes_udr_auth")) {
            assertFalse("$alias$suffix must be deleted", keyStore.containsAlias("$alias$suffix"))
        }
    }

    // ---------------------------------------------------------------------------------------
    // Within a fresh user authentication (-e authWindow true right after unlocking)
    // ---------------------------------------------------------------------------------------

    @Test
    fun authWindow_writesAndReads0x43() {
        requireAuthWindow()
        val m = manager(newAlias(), WINDOW)
        val a = File(testDir, "a.enc")
        val s = File(testDir, "s.enc")
        write(m, a, "symmetric with user authentication")
        writeStream(m, s, "stream with user authentication")
        assertEquals(0x43, formatOf(a))
        assertEquals(0x43, formatOf(s))
        assertEquals("symmetric with user authentication", read(m, a))
        assertEquals("stream with user authentication", readStream(m, s))
    }

    @Test
    fun authWindow_rewraps0x42To0x43_onReadAndBySweep() {
        requireAuthWindow()
        val m = manager(newAlias(), WINDOW)
        val r = File(testDir, "r.enc").also { lockedWrite(m, it, "re-wrapped on read") }
        val s = File(testDir, "s.enc").also { lockedWrite(m, it, "re-wrapped by sweep") }
        assertEquals(0x42, formatOf(r))
        assertEquals("re-wrapped on read", read(m, r))
        assertEquals(0x43, formatOf(r))
        val result = m.sweepAndRewrapDirectory(testDir, 0L)
        assertEquals(1, result.rewrapped)
        assertEquals(0, result.remaining)
        assertEquals(0x43, formatOf(s))
        assertEquals("re-wrapped by sweep", read(m, s))
    }

    @Test
    fun authWindow_sweepMigratesPolicy00FilesTo0x43() {
        requireAuthWindow()
        val alias = newAlias()
        val old = manager(alias)
        val sym = File(testDir, "sym.enc").also { write(old, it, "was 0x03") }
        val asym = File(testDir, "asym.enc").also { lockedWrite(old, it, "was 0x02") }
        val m = manager(alias, WINDOW)
        val result = m.sweepAndRewrapDirectory(testDir, 0L)
        assertEquals(2, result.rewrapped)
        assertEquals(0, result.remaining)
        assertEquals(0x43, formatOf(sym))
        assertEquals(0x43, formatOf(asym))
        assertEquals("was 0x03", read(m, sym))
        assertEquals("was 0x02", read(m, asym))
    }

    @Test
    fun authWindow_relabeled0x43_failsClosed() {
        requireAuthWindow()
        val alias = newAlias()
        manager(alias) // policy 00 keys exist
        val m = manager(alias, WINDOW, rewrapOnRead = false)
        val f = File(testDir, "downgraded.enc").also { write(m, it, "policy 01 data") }
        assertEquals(0x43, formatOf(f))
        flipPolicyBit6(f)
        assertEquals(0x03, formatOf(f))
        assertRejected("A 0x43 file relabeled as 0x03") { read(m, f) }
    }
}
