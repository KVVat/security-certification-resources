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
import com.android.niapsec.encryption.api.ProtectedDataKeyLostException
import com.android.niapsec.encryption.tools.RawHybridDiagnostics
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Assume.assumeTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File
import java.security.KeyStore
import java.util.UUID

/**
 * [B-18] Files whose key no longer exists on the device (Android deletes the keys of the
 * user-authentication policy when the secure lock screen is removed; a deleted key pair is created
 * again with the same alias). They must be reported as [ProtectedDataKeyLostException], not as
 * modified files, and a sweep must not spend Keystore operations on them again and again.
 * The key loss is simulated by deleting the Keystore entries.
 */
@RunWith(AndroidJUnit4::class)
class RawHybridKeyLostTest {

    companion object {
        private const val TAG = "KeyLostTest"
        private const val FORMAT_OFFSET = 4
    }

    private lateinit var context: Context
    private lateinit var keyStore: KeyStore
    private lateinit var testDir: File
    private val aliases = mutableListOf<String>()

    @Before
    fun setup() {
        context = InstrumentationRegistry.getInstrumentation().targetContext
        val km = context.getSystemService(Context.KEYGUARD_SERVICE) as KeyguardManager
        assumeTrue("Device must be unlocked", !km.isDeviceLocked)
        keyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        testDir = File(context.cacheDir, "key_lost_${UUID.randomUUID()}").apply { mkdirs() }
    }

    @After
    fun tearDown() {
        RawHybridDiagnostics.forceLockedWritePath = false
        aliases.forEach { try { manager(it).destroy() } catch (_: Exception) {} }
        testDir.deleteRecursively()
    }

    private fun newAlias() = "key_lost_${UUID.randomUUID().toString().replace("-", "")}".also { aliases.add(it) }

    private fun manager(alias: String) = EncryptionManager(
        context = context,
        masterKeyUri = "android-keystore://$alias",
        providerType = KeyProviderType.RAW_HYBRID,
        unlockedDeviceRequired = true,
        lockStatePollCount = 1,
        lockStatePollIntervalMs = 0L,
        rewrapOnRead = false
    )

    private fun write(m: EncryptionManager, file: File, text: String, locked: Boolean) {
        RawHybridDiagnostics.forceLockedWritePath = locked
        try {
            m.encryptToFile(file).use { it.write(text.toByteArray()) }
        } finally {
            RawHybridDiagnostics.forceLockedWritePath = false
        }
    }

    private fun read(m: EncryptionManager, file: File): String = m.decryptFromFile(file).use { String(it.readBytes()) }

    private fun formatOf(file: File): Int = file.readBytes()[FORMAT_OFFSET].toInt() and 0xFF

    private fun assertKeyLost(what: String, block: () -> Unit) {
        try {
            block()
            fail("$what must not decrypt")
        } catch (expected: ProtectedDataKeyLostException) {
            Log.i(TAG, "$what: key lost as expected (${expected.message})")
        } catch (e: Exception) {
            fail("$what must be reported as ProtectedDataKeyLostException, got ${e.javaClass.simpleName}: ${e.message}")
        }
    }

    @Test
    fun replacedKeyPair_reportsKeyLost_andModifiedFileIsNotKeyLost() {
        val alias = newAlias()
        val m = manager(alias)
        val old = File(testDir, "old.enc").also { write(m, it, "old", locked = true) }
        val tampered = File(testDir, "tampered.enc").also { write(m, it, "tampered", locked = true) }
        // Flip the last byte (the content tag): the key exists, so this is a modified file.
        tampered.writeBytes(tampered.readBytes().also { it[it.size - 1] = (it[it.size - 1].toInt() xor 1).toByte() })
        try {
            read(m, tampered)
            fail("modified file must not decrypt")
        } catch (e: ProtectedDataKeyLostException) {
            fail("a modified file is not a lost key")
        } catch (expected: Exception) {
            Log.i(TAG, "modified file rejected: ${expected.javaClass.simpleName}")
        }

        keyStore.deleteEntry(alias) // the key pair is gone; the next locked write creates a new one
        val fresh = File(testDir, "fresh.enc").also { write(m, it, "fresh", locked = true) }
        assertEquals("fresh", read(m, fresh))
        assertKeyLost("file of the replaced key pair") { read(m, old) }
    }

    @Test
    fun deletedSymmetricKey_reportsKeyLost() {
        val alias = newAlias()
        val m = manager(alias)
        val f = File(testDir, "sym.enc").also { write(m, it, "sym", locked = false) }
        assertEquals(0x03, formatOf(f))
        keyStore.deleteEntry("${alias}_aes_udr")
        assertKeyLost("file of the deleted AES key") { read(m, f) }
        // A new AES key is created by the next unlocked write; the old file stays lost.
        val g = File(testDir, "sym2.enc").also { write(m, it, "sym2", locked = false) }
        assertEquals("sym2", read(m, g))
        assertKeyLost("file of the replaced AES key") { read(m, f) }
    }

    /** Load: a sweep must classify many lost files without Keystore operations or residue flushes. */
    @Test
    fun sweepOfManyLostFiles_isFast_andReportsThemAsUnrecoverable() {
        val count = 50
        val alias = newAlias()
        val m = manager(alias)
        for (i in 0 until count) write(m, File(testDir, "lost_$i.enc"), "lost $i", locked = true)
        keyStore.deleteEntry(alias)
        val own = File(testDir, "own.enc").also { write(m, it, "own", locked = true) } // new key pair
        val ecdhBefore = RawHybridDiagnostics.ecdhFlushRuns.get()
        val start = System.nanoTime()
        val r = m.sweepAndRewrapDirectory(testDir, 0L)
        val ms = (System.nanoTime() - start) / 1_000_000
        val ecdhFlushes = RawHybridDiagnostics.ecdhFlushRuns.get() - ecdhBefore
        Log.i(TAG, "Sweep of $count lost files + 1 own: $r in $ms ms, ECDH flushes=$ecdhFlushes")
        assertEquals(1, r.rewrapped)
        assertEquals(count, r.unrecoverable)
        assertEquals(0, r.failed)
        assertEquals("lost files are not counted as remaining", 0, r.remaining)
        assertEquals("only the own file needed an ECDH unseal", 1, ecdhFlushes)
        assertEquals("own", read(m, own))
        assertTrue("sweep took $ms ms", ms < 10_000)
    }
}
