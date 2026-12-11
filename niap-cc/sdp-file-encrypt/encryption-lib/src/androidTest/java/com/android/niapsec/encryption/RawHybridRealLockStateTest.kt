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
import android.util.Log
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.android.niapsec.encryption.api.EncryptionManager
import com.android.niapsec.encryption.api.KeyProviderType
import com.android.niapsec.encryption.api.ProtectedDataUnavailableException
import com.android.niapsec.encryption.api.RawHybridEnvelopeMode
import com.android.niapsec.encryption.api.RawHybridKeyPolicy
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File

/**
 * Real lock-state check, without RawHybridDiagnostics.forceLockedWritePath. The host drives three
 * runs with `-e realLock true` and locks / unlocks the device in between. Without that argument
 * (or in the wrong lock state) every step is skipped, so a normal test run is unaffected:
 *
 *   1. device unlocked:  -e realLock true -e class ...RawHybridRealLockStateTest#step1_prepareWhileUnlocked
 *   2. device locked:    -e realLock true -e class ...RawHybridRealLockStateTest#step2_writeAndReadWhileLocked
 *   3. device unlocked:  -e realLock true -e class ...RawHybridRealLockStateTest#step3_readAfterUnlock
 *
 * Run step 3 within 5 minutes of the unlock: the user-authentication key policy case
 * ([RawHybridKeyPolicy.UserAuthentication], 300 s) counts the unlock as the authentication.
 */
@RunWith(AndroidJUnit4::class)
class RawHybridRealLockStateTest {

    companion object {
        private const val TAG = "RawHybridRealLock"
        private const val ALIAS_SYMMETRIC_MODE = "real_lock_symmetric_mode"
        private const val ALIAS_ECDH_ONLY = "real_lock_ecdh_only"
        private const val ALIAS_USER_AUTH = "real_lock_user_auth"
        private val USER_AUTH_POLICY = RawHybridKeyPolicy.UserAuthentication(300)
        private const val FORMAT_OFFSET = 4
        private const val STATE_FILE = "step1_done"
    }

    private val context: Context get() = InstrumentationRegistry.getInstrumentation().targetContext
    private val keyguard: KeyguardManager get() = context.getSystemService(Context.KEYGUARD_SERVICE) as KeyguardManager
    private val dir: File get() = File(context.filesDir, "real_lock_state").apply { mkdirs() }

    private fun requireHostDriven() =
        assumeTrue("Host-driven test (-e realLock true)", InstrumentationRegistry.getArguments().getString("realLock") == "true")

    private fun manager(
        alias: String,
        mode: RawHybridEnvelopeMode,
        policy: RawHybridKeyPolicy = RawHybridKeyPolicy.UnlockedDeviceRequired
    ) = EncryptionManager(
        context = context,
        masterKeyUri = "android-keystore://$alias",
        providerType = KeyProviderType.RAW_HYBRID,
        unlockedDeviceRequired = true,
        lockStatePollCount = 1,
        lockStatePollIntervalMs = 0L,
        envelopeMode = mode,
        keyPolicy = policy
    )

    private fun userAuthManager() =
        manager(ALIAS_USER_AUTH, RawHybridEnvelopeMode.SYMMETRIC_AFTER_UNLOCK, USER_AUTH_POLICY)

    private fun formatOf(name: String): Int = File(dir, name).readBytes()[FORMAT_OFFSET].toInt()
    private fun write(m: EncryptionManager, name: String, text: String) =
        m.encryptToFile(File(dir, name)).use { it.write(text.toByteArray(Charsets.UTF_8)) }
    private fun read(m: EncryptionManager, name: String): String =
        m.decryptFromFile(File(dir, name)).use { it.reader(Charsets.UTF_8).readText() }

    /** Reading while locked must fail with [ProtectedDataUnavailableException.Reason.LOCKED], whatever the key policy. */
    private fun assertReadFails(m: EncryptionManager, name: String) {
        try {
            read(m, name)
            fail("$name must not be readable while the device is locked")
        } catch (expected: ProtectedDataUnavailableException) {
            Log.i(TAG, "$name not readable while locked: ${expected.reason}, cause ${expected.cause}")
            assertEquals(ProtectedDataUnavailableException.Reason.LOCKED, expected.reason)
        }
    }

    @Test
    fun step1_prepareWhileUnlocked() {
        requireHostDriven()
        assumeTrue("Run step 1 with the device unlocked", !keyguard.isDeviceLocked)
        manager(ALIAS_SYMMETRIC_MODE, RawHybridEnvelopeMode.SYMMETRIC_AFTER_UNLOCK).destroy()
        manager(ALIAS_ECDH_ONLY, RawHybridEnvelopeMode.ECDH_ONLY).destroy()
        userAuthManager().destroy()
        dir.deleteRecursively()
        // Creates the keys while unlocked and writes one file per mode.
        val sym = manager(ALIAS_SYMMETRIC_MODE, RawHybridEnvelopeMode.SYMMETRIC_AFTER_UNLOCK)
        val ecdh = manager(ALIAS_ECDH_ONLY, RawHybridEnvelopeMode.ECDH_ONLY)
        userAuthManager() // creates the policy 01 keys while unlocked
        write(sym, "sym_written_unlocked.enc", "symmetric mode, written while unlocked")
        write(ecdh, "ecdh_written_unlocked.enc", "ecdh only, written while unlocked")
        assertEquals(0x03, formatOf("sym_written_unlocked.enc"))
        assertEquals(0x02, formatOf("ecdh_written_unlocked.enc"))
        File(dir, STATE_FILE).writeText("ok")
    }

    @Test
    fun step2_writeAndReadWhileLocked() {
        requireHostDriven()
        assumeTrue("Run step 2 with the device locked", keyguard.isDeviceLocked)
        assertTrue("Run step 1 first", File(dir, STATE_FILE).exists())
        val sym = manager(ALIAS_SYMMETRIC_MODE, RawHybridEnvelopeMode.SYMMETRIC_AFTER_UNLOCK)
        val ecdh = manager(ALIAS_ECDH_ONLY, RawHybridEnvelopeMode.ECDH_ONLY)

        // Writes succeed while locked, in the asymmetric format (public key only).
        write(sym, "sym_written_locked.enc", "symmetric mode, written while locked")
        write(ecdh, "ecdh_written_locked.enc", "ecdh only, written while locked")
        assertEquals(0x02, formatOf("sym_written_locked.enc"))
        assertEquals(0x02, formatOf("ecdh_written_locked.enc"))

        // Nothing is readable while locked (UnlockedDeviceRequired keys), and nothing is re-wrapped.
        assertReadFails(sym, "sym_written_locked.enc")
        assertReadFails(sym, "sym_written_unlocked.enc")
        assertReadFails(ecdh, "ecdh_written_locked.enc")
        assertReadFails(ecdh, "ecdh_written_unlocked.enc")
        assertEquals(0x02, formatOf("sym_written_locked.enc"))
        assertEquals(0x03, formatOf("sym_written_unlocked.enc"))
        assertEquals(0, sym.sweepAndRewrapDirectory(dir))
        assertEquals(0x02, formatOf("sym_written_locked.enc"))

        // User-authentication policy: written while locked as 0x42; locked is reported before authentication.
        val auth = userAuthManager()
        write(auth, "auth_written_locked.enc", "user-auth policy, written while locked")
        assertEquals(0x42, formatOf("auth_written_locked.enc"))
        assertReadFails(auth, "auth_written_locked.enc")
        val r = auth.sweepAndRewrapDirectory(dir, 0L)
        Log.i(TAG, "Sweep while locked (policy 01): $r")
        assertEquals(0, r.rewrapped)
        assertTrue("The sweep stops while locked", r.stoppedEarly)
        assertEquals(0x42, formatOf("auth_written_locked.enc"))
    }

    @Test
    fun step3_readAfterUnlock() {
        requireHostDriven()
        assumeTrue("Run step 3 with the device unlocked", !keyguard.isDeviceLocked)
        assumeTrue("Run steps 1 and 2 first", File(dir, "sym_written_locked.enc").exists())
        val sym = manager(ALIAS_SYMMETRIC_MODE, RawHybridEnvelopeMode.SYMMETRIC_AFTER_UNLOCK)
        val ecdh = manager(ALIAS_ECDH_ONLY, RawHybridEnvelopeMode.ECDH_ONLY)
        val auth = userAuthManager()
        try {
            // The unlock counts as the user authentication: 0x42 is re-wrapped to 0x43 on read.
            assertEquals("user-auth policy, written while locked", read(auth, "auth_written_locked.enc"))
            assertEquals("Re-wrapped to 0x43 after unlock", 0x43, formatOf("auth_written_locked.enc"))
            assertEquals("user-auth policy, written while locked", read(auth, "auth_written_locked.enc"))

            assertEquals("symmetric mode, written while locked", read(sym, "sym_written_locked.enc"))
            assertEquals("Re-wrapped to 0x03 on the first read after unlock", 0x03, formatOf("sym_written_locked.enc"))
            assertEquals("symmetric mode, written while unlocked", read(sym, "sym_written_unlocked.enc"))

            assertEquals("ecdh only, written while locked", read(ecdh, "ecdh_written_locked.enc"))
            assertEquals("ECDH_ONLY never re-wraps", 0x02, formatOf("ecdh_written_locked.enc"))
            assertEquals("ecdh only, written while unlocked", read(ecdh, "ecdh_written_unlocked.enc"))
            assertFalse(keyguard.isDeviceLocked)
        } finally {
            sym.destroy()
            ecdh.destroy()
            auth.destroy()
            dir.deleteRecursively()
        }
    }
}
