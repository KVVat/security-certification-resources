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
import com.android.niapsec.encryption.api.RawHybridEnvelopeMode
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
import java.io.ByteArrayOutputStream
import java.io.DataOutputStream
import java.io.File
import java.nio.ByteBuffer
import java.security.KeyStore
import java.util.UUID

/**
 * Envelope format tests for RawHybridKeyProvider:
 * - SYMMETRIC_AFTER_UNLOCK (default): unlocked writes use 0x03 (DEK wrapped by a Keystore AES-GCM key),
 *   locked writes use 0x02 (ECDH + HKDF with a random salt), and 0x02 is re-wrapped to 0x03
 *   on read or by a sweep
 * - ECDH_ONLY: every write is 0x02 and nothing is re-wrapped
 * - other format bytes (including earlier development layouts) are rejected
 * - key inventory and destroy()
 * - every Keystore operation that carries secret material is followed by its own residue flush
 *
 * Requires an unlocked device (UnlockedDeviceRequired keys).
 */
@RunWith(AndroidJUnit4::class)
class RawHybridEnvelopeFormatTest {

    companion object {
        private const val TAG = "RawHybridFormatTest"
        private const val HEADER_LEN = 4
        private const val FORMAT_OFFSET = HEADER_LEN
        private const val ASYMMETRIC: Byte = 0x02
        private const val SYMMETRIC: Byte = 0x03
        private const val KEY_ID_SIZE = 8
    }

    private lateinit var context: Context
    private lateinit var keyStore: KeyStore
    private lateinit var testDir: File
    private val managersToDestroy = mutableListOf<EncryptionManager>()

    @Before
    fun setup() {
        context = InstrumentationRegistry.getInstrumentation().targetContext
        val km = context.getSystemService(Context.KEYGUARD_SERVICE) as KeyguardManager
        assumeTrue("Device must be unlocked for UnlockedDeviceRequired keys", !km.isDeviceLocked)
        keyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        testDir = File(context.cacheDir, "rawhybrid_format_${UUID.randomUUID()}").apply { mkdirs() }
        RawHybridDiagnostics.forceLockedWritePath = false
        RawHybridDiagnostics.residueFlushEnabled = true
    }

    @After
    fun tearDown() {
        RawHybridDiagnostics.forceLockedWritePath = false
        RawHybridDiagnostics.residueFlushEnabled = true
        managersToDestroy.forEach { try { it.destroy() } catch (_: Exception) {} }
        managersToDestroy.clear()
        if (::testDir.isInitialized) testDir.deleteRecursively()
    }

    private fun newAlias() = "fmt_test_${UUID.randomUUID().toString().replace("-", "")}"

    private fun createManager(
        alias: String,
        rewrapOnRead: Boolean = true,
        mode: RawHybridEnvelopeMode = RawHybridEnvelopeMode.SYMMETRIC_AFTER_UNLOCK
    ): EncryptionManager {
        val manager = EncryptionManager(
            context = context,
            masterKeyUri = "android-keystore://$alias",
            providerType = KeyProviderType.RAW_HYBRID,
            unlockedDeviceRequired = true,
            lockStatePollCount = 1,
            lockStatePollIntervalMs = 0L,
            rewrapOnRead = rewrapOnRead,
            envelopeMode = mode
        )
        managersToDestroy.add(manager)
        return manager
    }

    private fun formatOf(file: File): Byte = file.readBytes()[FORMAT_OFFSET]

    private fun writeAead(manager: EncryptionManager, file: File, text: String) =
        manager.encryptToFile(file).use { it.write(text.toByteArray(Charsets.UTF_8)) }

    private fun writeStream(manager: EncryptionManager, file: File, text: String) =
        manager.encryptToFileStream(file).use { it.write(text.toByteArray(Charsets.UTF_8)) }

    private fun readAead(manager: EncryptionManager, file: File): String =
        manager.decryptFromFile(file).use { it.reader(Charsets.UTF_8).readText() }

    private fun readStream(manager: EncryptionManager, file: File): String =
        manager.decryptFromFileStream(file).use { it.reader(Charsets.UTF_8).readText() }

    private fun <T> lockedWrite(block: () -> T): T {
        RawHybridDiagnostics.forceLockedWritePath = true
        try {
            return block()
        } finally {
            RawHybridDiagnostics.forceLockedWritePath = false
        }
    }

    /** Offset of the 32-byte salt of a 0x02 file (after the ephemeral key). */
    private fun saltOffsetOf02(bytes: ByteArray): Int {
        val buf = ByteBuffer.wrap(bytes)
        buf.position(FORMAT_OFFSET)
        assertEquals(ASYMMETRIC, buf.get())
        buf.position(buf.position() + KEY_ID_SIZE)
        val ephLen = buf.int
        buf.position(buf.position() + ephLen)
        assertEquals("Salt must be 32 bytes", 32, buf.int)
        return buf.position()
    }

    private fun saltOf02(file: File): ByteArray {
        val bytes = file.readBytes()
        val off = saltOffsetOf02(bytes)
        return bytes.copyOfRange(off, off + 32)
    }

    private fun assertRejected(manager: EncryptionManager, file: File, what: String) {
        try {
            readAead(manager, file)
            fail("$what must not decrypt")
        } catch (expected: Exception) {
            Log.i(TAG, "$what rejected: ${expected.javaClass.simpleName}: ${expected.message}")
        }
    }

    // ---------------------------------------------------------------------------------------
    // SYMMETRIC_AFTER_UNLOCK (default)
    // ---------------------------------------------------------------------------------------

    @Test
    fun unlockedWrite_usesSymmetric03_aeadAndStream() {
        val manager = createManager(newAlias())
        val a = File(testDir, "a.enc"); val s = File(testDir, "s.enc")
        writeAead(manager, a, "aead plaintext")
        writeStream(manager, s, "stream plaintext")
        assertEquals(SYMMETRIC, formatOf(a))
        assertEquals(SYMMETRIC, formatOf(s))
        assertEquals("aead plaintext", readAead(manager, a))
        assertEquals("stream plaintext", readStream(manager, s))
    }

    @Test
    fun lockedWrite_usesAsymmetric02_withRandomSalt_andStaysWithoutRewrapOnRead() {
        val alias = newAlias()
        val writer = createManager(alias)
        val a = File(testDir, "a.enc"); val b = File(testDir, "b.enc"); val s = File(testDir, "s.enc")
        lockedWrite {
            writeAead(writer, a, "locked one")
            writeAead(writer, b, "locked one")
            writeStream(writer, s, "locked stream")
        }
        assertEquals(ASYMMETRIC, formatOf(a))
        assertEquals(ASYMMETRIC, formatOf(s))
        assertFalse("Per-file salts must differ", saltOf02(a).contentEquals(saltOf02(b)))

        val reader = createManager(alias, rewrapOnRead = false)
        assertEquals("locked one", readAead(reader, a))
        assertEquals("locked stream", readStream(reader, s))
        assertEquals("No re-wrap when disabled", ASYMMETRIC, formatOf(a))
        assertEquals("No re-wrap when disabled", ASYMMETRIC, formatOf(s))
    }

    @Test
    fun rewrapOnRead_migrates02To03_aeadAndStream() {
        val manager = createManager(newAlias())
        val a = File(testDir, "a.enc"); val s = File(testDir, "s.enc")
        lockedWrite {
            writeAead(manager, a, "received while locked")
            writeStream(manager, s, "received while locked (stream)")
        }
        assertEquals(ASYMMETRIC, formatOf(a))
        val sizeBefore = a.length()

        assertEquals("received while locked", readAead(manager, a))
        assertEquals("Re-wrapped on read", SYMMETRIC, formatOf(a))
        assertEquals("received while locked (stream)", readStream(manager, s))
        assertEquals("Re-wrapped on read", SYMMETRIC, formatOf(s))
        // 0x03 has no ephemeral key and no salt, so the file shrinks.
        assertTrue(a.length() < sizeBefore)
        assertEquals("received while locked", readAead(manager, a))
        assertTrue(testDir.listFiles()!!.none { it.name.endsWith(".tmp") })
    }

    @Test
    fun sweep_migrates02To03() {
        val manager = createManager(newAlias())
        lockedWrite {
            for (i in 0 until 3) writeAead(manager, File(testDir, "m$i.enc"), "mail $i")
        }
        assertEquals(3, manager.sweepAndRewrapDirectory(testDir))
        assertEquals(0, manager.sweepAndRewrapDirectory(testDir))
        for (i in 0 until 3) {
            val f = File(testDir, "m$i.enc")
            assertEquals(SYMMETRIC, formatOf(f))
            assertEquals("mail $i", readAead(manager, f))
        }
    }

    @Test
    fun tamperedHeaders_areRejected() {
        val manager = createManager(newAlias(), rewrapOnRead = false)
        // 0x02: flip the first salt byte
        val f2 = File(testDir, "t2.enc").also { lockedWrite { writeAead(manager, it, "integrity") } }
        val b2 = f2.readBytes()
        val saltOff = saltOffsetOf02(b2)
        b2[saltOff] = (b2[saltOff].toInt() xor 0x01).toByte()
        f2.writeBytes(b2)
        assertRejected(manager, f2, "0x02 with a modified salt")
        // 0x03: flip the first byte of the wrapped DEK (EHBR | 0x03 | key id | int len | wrapped ...)
        val f3 = File(testDir, "t3.enc").also { writeAead(manager, it, "integrity") }
        val b3 = f3.readBytes()
        val wrappedOff = FORMAT_OFFSET + 1 + KEY_ID_SIZE + 4
        b3[wrappedOff] = (b3[wrappedOff].toInt() xor 0x01).toByte()
        f3.writeBytes(b3)
        assertRejected(manager, f3, "0x03 with a modified wrapped DEK")
    }

    @Test
    fun otherFormatBytes_andEarlierLayouts_areRejected() {
        val manager = createManager(newAlias(), rewrapOnRead = false)
        val good = File(testDir, "good.enc").also { lockedWrite { writeAead(manager, it, "x") } }
        val bytes = good.readBytes()
        // Unused and future suites, the reserved policy (10) and the extension markers (policy 11, suite 0x3F)
        for (format in listOf(0x00, 0x01, 0x04, 0x7f, 0x3f, 0x82, 0x83, 0xc2, 0xc3)) {
            val f = File(testDir, "fmt_$format.enc")
            f.writeBytes(bytes.copyOf().also { it[FORMAT_OFFSET] = format.toByte() })
            assertRejected(manager, f, "Format byte $format")
        }
        // Earlier development 0x02 layout (no salt field): EHBR | 0x02 | eph | wrapped | wrapIv | dataIv | content
        val legacy = ByteArrayOutputStream().also { bos ->
            DataOutputStream(bos).use { out ->
                out.write("EHBR".toByteArray(Charsets.US_ASCII)); out.writeByte(0x02)
                out.writeInt(158); out.write(ByteArray(158))
                out.writeInt(48); out.write(ByteArray(48))
                out.writeInt(12); out.write(ByteArray(12))
                out.writeInt(12); out.write(ByteArray(12))
                out.write(ByteArray(32))
            }
        }.toByteArray()
        val lf = File(testDir, "legacy02.enc").also { it.writeBytes(legacy) }
        assertRejected(manager, lf, "The earlier 0x02 layout")
        // Layout before segmented content: 12-byte data IV and one GCM operation over the whole content
        val unsegmented = ByteArrayOutputStream().also { bos ->
            DataOutputStream(bos).use { out ->
                out.write("EHBR".toByteArray(Charsets.US_ASCII)); out.writeByte(0x02)
                out.writeInt(158); out.write(ByteArray(158))
                out.writeInt(32); out.write(ByteArray(32))
                out.writeInt(48); out.write(ByteArray(48))
                out.writeInt(12); out.write(ByteArray(12))
                out.writeInt(12); out.write(ByteArray(12))
                out.write(ByteArray(48))
            }
        }.toByteArray()
        val uf = File(testDir, "unsegmented02.enc").also { it.writeBytes(unsegmented) }
        assertRejected(manager, uf, "The layout before segmented content")
    }

    @Test
    fun streamAndInMemoryApis_readEachOthersFiles() {
        // [B-2] One on-disk layout: segmented content, whichever API wrote the file.
        val manager = createManager(newAlias())
        val text = "x".repeat(200_000) // more than three 64 KiB segments
        val s = File(testDir, "stream.enc").also { writeStream(manager, it, text) }
        val a = File(testDir, "aead.enc").also { writeAead(manager, it, text) }
        assertEquals(text, readAead(manager, s))
        assertEquals(text, readStream(manager, a))
        assertEquals(s.length(), a.length())
        val l = File(testDir, "locked_stream.enc").also { lockedWrite { writeStream(manager, it, text) } }
        assertEquals(ASYMMETRIC, formatOf(l))
        assertEquals(text, readAead(manager, l))
        assertEquals("Re-wrapped on read", SYMMETRIC, formatOf(l))
        assertEquals(text, readStream(manager, l))
    }

    @Test
    fun onlyMasterAndAesKeysAreCreated_andDestroyRemovesAll() {
        val alias = newAlias()
        val manager = createManager(alias)
        writeAead(manager, File(testDir, "k.enc"), "key inventory")

        assertTrue(keyStore.containsAlias(alias))
        assertTrue(keyStore.containsAlias("${alias}_aes_udr"))
        // The user-authentication policy keys are created only by a manager configured with that policy.
        for (suffix in listOf("_kdf_hmac", "_symmetric", "_wrapping", "_symmetric_ec", "_auth", "_aes_udr_auth")) {
            assertFalse("Alias $alias$suffix must not be created", keyStore.containsAlias("$alias$suffix"))
        }

        manager.destroy()
        for (suffix in listOf("", "_aes_udr")) {
            assertFalse("Alias $alias$suffix must be deleted", keyStore.containsAlias("$alias$suffix"))
        }
    }

    @Test
    fun envelopesStillDecrypt_withResidueFlushDisabled() {
        // Functional check only: the flush must not be needed for correctness.
        RawHybridDiagnostics.residueFlushEnabled = false
        val manager = createManager(newAlias())
        val f = File(testDir, "noflush.enc")
        writeAead(manager, f, "no flush")
        assertEquals("no flush", readAead(manager, f))
        assertEquals(SYMMETRIC, formatOf(f))
    }

    // ---------------------------------------------------------------------------------------
    // ECDH_ONLY
    // ---------------------------------------------------------------------------------------

    @Test
    fun ecdhOnly_writes02EvenWhenUnlocked_andNeverRewraps() {
        val alias = newAlias()
        val manager = createManager(alias, mode = RawHybridEnvelopeMode.ECDH_ONLY)
        val a = File(testDir, "a.enc"); val s = File(testDir, "s.enc")
        writeAead(manager, a, "ecdh only")
        writeStream(manager, s, "ecdh only stream")
        assertEquals(ASYMMETRIC, formatOf(a))
        assertEquals(ASYMMETRIC, formatOf(s))

        assertEquals("ecdh only", readAead(manager, a))
        assertEquals("ecdh only stream", readStream(manager, s))
        assertEquals("No re-wrap on read in ECDH_ONLY", ASYMMETRIC, formatOf(a))
        assertEquals("No re-wrap by sweep in ECDH_ONLY", 0, manager.sweepAndRewrapDirectory(testDir))
        assertFalse("rewrapFileKey reports not symmetric", manager.rewrapFileKey(a))
        assertEquals(ASYMMETRIC, formatOf(a))
        assertFalse("No Keystore AES key in ECDH_ONLY", keyStore.containsAlias("${alias}_aes_udr"))
    }

    // ---------------------------------------------------------------------------------------
    // Residue flush: right after every Keystore operation that carries secret material
    // ---------------------------------------------------------------------------------------

    private fun aesFlushes() = RawHybridDiagnostics.aesFlushRuns.get()
    private fun ecdhFlushes() = RawHybridDiagnostics.ecdhFlushRuns.get()

    @Test
    fun everySymmetricWriteAndRead_isFollowedByItsOwnAesFlush() {
        val manager = createManager(newAlias())
        val files = (0 until 3).map { File(testDir, "u$it.enc") }
        val before = aesFlushes()
        files.forEachIndexed { i, f -> writeAead(manager, f, "file $i") }
        assertEquals("One AES flush per 0x03 write", 3, aesFlushes() - before)
        files.forEach { readAead(manager, it) }
        assertEquals("One AES flush per 0x03 read", 6, aesFlushes() - before)
    }

    @Test
    fun lockedWrite_usesNoKeystoreSecret_andNeedsNoFlush() {
        val manager = createManager(newAlias())
        val ecdhBefore = ecdhFlushes()
        val aesBefore = aesFlushes()
        lockedWrite { writeAead(manager, File(testDir, "l.enc"), "locked") }
        assertEquals(0, ecdhFlushes() - ecdhBefore)
        assertEquals(0, aesFlushes() - aesBefore)
    }

    @Test
    fun sweep_flushesAfterEveryFile() {
        val manager = createManager(newAlias())
        lockedWrite {
            for (i in 0 until 4) writeAead(manager, File(testDir, "s$i.enc"), "swept $i")
        }
        val ecdhBefore = ecdhFlushes()
        val aesBefore = aesFlushes()
        assertEquals(4, manager.sweepAndRewrapDirectory(testDir))
        assertEquals("One ECDH flush per re-wrapped file", 4, ecdhFlushes() - ecdhBefore)
        assertEquals("One AES flush per re-wrapped file", 4, aesFlushes() - aesBefore)
    }

    @Test
    fun rewrapOnRead_flushesAfterEachKeystoreOperation() {
        val manager = createManager(newAlias())
        val f = File(testDir, "r.enc").also { lockedWrite { writeAead(manager, it, "one read") } }
        val ecdhBefore = ecdhFlushes()
        val aesBefore = aesFlushes()
        assertEquals("one read", readAead(manager, f))
        // Re-wrap: ECDH unwrap (1 ECDH flush) + AES wrap (1 AES flush); then the 0x03 read (1 AES flush).
        assertEquals(1, ecdhFlushes() - ecdhBefore)
        assertEquals(2, aesFlushes() - aesBefore)
    }

    @Test
    fun ecdhOnly_readFlushesEcdhOnly() {
        val manager = createManager(newAlias(), mode = RawHybridEnvelopeMode.ECDH_ONLY)
        val f = File(testDir, "e.enc").also { writeAead(manager, it, "ecdh read") }
        val ecdhBefore = ecdhFlushes()
        val aesBefore = aesFlushes()
        assertEquals("ecdh read", readAead(manager, f))
        assertEquals(1, ecdhFlushes() - ecdhBefore)
        assertEquals(0, aesFlushes() - aesBefore)
    }
}
