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

package com.android.niapsec.encryption.internal

import com.android.niapsec.encryption.tools.CleanSecretKeySpec
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.security.GeneralSecurityException
import kotlin.random.Random

/** [B-2] Segmented AES-256-GCM content: framing, sizes, and detection of modified content. */
class SegmentedGcmTest {

    private val s = SegmentedGcm.SEGMENT_SIZE
    private val css = SegmentedGcm.CIPHERTEXT_SEGMENT_SIZE
    private val dek = Random(1).nextBytes(32)
    private val prefix = Random(2).nextBytes(SegmentedGcm.NONCE_PREFIX_SIZE)
    private val aad = "EHBR".toByteArray()

    private fun key() = CleanSecretKeySpec(dek, "AES")

    private fun encryptStream(plaintext: ByteArray, random: Random = Random(3)): ByteArray {
        val bos = ByteArrayOutputStream()
        SegmentedEncryptOutputStream(bos, key(), prefix, aad).use { out ->
            var off = 0
            while (off < plaintext.size) {
                if (random.nextInt(10) == 0) {
                    out.write(plaintext[off].toInt())
                    off++
                } else {
                    val n = minOf(plaintext.size - off, 1 + random.nextInt(3 * s / 2))
                    out.write(plaintext, off, n)
                    off += n
                }
            }
        }
        return bos.toByteArray()
    }

    private fun decryptStream(content: ByteArray, readAad: ByteArray = aad, readPrefix: ByteArray = prefix): ByteArray {
        val result = ByteArrayOutputStream()
        val random = Random(4)
        SegmentedDecryptInputStream(ByteArrayInputStream(content), key(), readPrefix, readAad).use { input ->
            val buf = ByteArray(2 * s)
            while (true) {
                if (random.nextInt(10) == 0) {
                    val b = input.read()
                    if (b < 0) break
                    result.write(b)
                } else {
                    val n = input.read(buf, 0, 1 + random.nextInt(buf.size))
                    if (n < 0) break
                    result.write(buf, 0, n)
                }
            }
        }
        return result.toByteArray()
    }

    private fun openAll(content: ByteArray): ByteArray = SegmentedGcm.openAll(key(), prefix, aad, content, 0, content.size)

    private fun sealAll(plaintext: ByteArray): ByteArray {
        val out = ByteArray(SegmentedGcm.ciphertextSize(plaintext.size.toLong()).toInt())
        SegmentedGcm.sealAll(key(), prefix, aad, plaintext, out, 0)
        return out
    }

    private val sizes = listOf(0, 1, 100, s - 1, s, s + 1, 2 * s, 3 * s + 5, 5 * s)

    @Test
    fun streamAndInMemoryPaths_roundTrip_andProduceTheSameLayout() {
        for (size in sizes) {
            val plaintext = Random(size).nextBytes(size)
            val streamed = encryptStream(plaintext)
            assertEquals("size $size", SegmentedGcm.ciphertextSize(size.toLong()), streamed.size.toLong())
            assertArrayEquals("stream -> stream, size $size", plaintext, decryptStream(streamed))
            assertArrayEquals("stream -> in-memory, size $size", plaintext, openAll(streamed))
            val sealed = sealAll(plaintext)
            assertArrayEquals("in-memory and stream writers produce the same bytes, size $size", streamed, sealed)
        }
    }

    @Test
    fun sizes_areConsistent() {
        assertEquals(1L, SegmentedGcm.segmentCount(0))
        assertEquals(16L, SegmentedGcm.ciphertextSize(0))
        for (size in (0..3 * s + 20).filter { it < 40 || it % 997 == 0 || it % s in listOf(0, 1, s - 1) }) {
            val c = SegmentedGcm.ciphertextSize(size.toLong())
            assertEquals("size $size", size.toLong(), SegmentedGcm.plaintextSize(c))
        }
        // Sizes that no writer produces
        for (c in listOf(0L, 1L, 15L, css + 1L, css + 15L, css + 16L, 2L * css + 16L)) {
            assertEquals("ciphertext size $c", -1L, SegmentedGcm.plaintextSize(c))
        }
    }

    @Test
    fun nonce_isPrefixIndexAndLastFlag() {
        val n = SegmentedGcm.nonce(prefix, 0x01020304L, last = true)
        assertArrayEquals(prefix, n.copyOfRange(0, 7))
        assertArrayEquals(byteArrayOf(1, 2, 3, 4, 1), n.copyOfRange(7, 12))
        assertEquals(0, SegmentedGcm.nonce(prefix, 5, last = false)[11].toInt())
        try {
            SegmentedGcm.nonce(prefix, 1L shl 32, last = false)
            fail("index beyond 32 bits")
        } catch (expected: GeneralSecurityException) {
        }
    }

    @Test
    fun segmentsAreWrittenAsSoonAsMoreDataFollows() {
        val bos = ByteArrayOutputStream()
        val out = SegmentedEncryptOutputStream(bos, key(), prefix, aad)
        out.write(ByteArray(s))
        assertEquals("a full segment waits until more data follows", 0, bos.size())
        out.write(ByteArray(2 * s + 1))
        assertEquals(3 * css, bos.size())
        out.close()
        assertEquals(3 * css + 1 + 16, bos.size())
    }

    private fun assertRejected(what: String, content: ByteArray) {
        try {
            decryptStream(content)
            fail("$what: stream must fail")
        } catch (expected: IOException) {
        }
        try {
            openAll(content)
            fail("$what: in-memory must fail")
        } catch (expected: GeneralSecurityException) {
        }
    }

    private fun segment(content: ByteArray, i: Int): ByteArray =
        content.copyOfRange(i * css, minOf(content.size, (i + 1) * css))

    @Test
    fun modifiedContent_isRejected() {
        val plaintext = Random(9).nextBytes(3 * s + 100)
        val c = encryptStream(plaintext)
        val seg = (0 until 4).map { segment(c, it) }

        assertRejected("flipped bit in segment 1", c.copyOf().also { it[css + 10] = (it[css + 10].toInt() xor 1).toByte() })
        assertRejected("flipped tag of the last segment", c.copyOf().also { it[it.size - 1] = (it[it.size - 1].toInt() xor 1).toByte() })
        assertRejected("segments 0 and 1 swapped", seg[1] + seg[0] + seg[2] + seg[3])
        assertRejected("segment 1 removed", seg[0] + seg[2] + seg[3])
        assertRejected("last segment removed (truncated at a boundary)", seg[0] + seg[1] + seg[2])
        assertRejected("truncated inside the last segment", c.copyOf(c.size - 1))
        assertRejected("truncated inside a full segment", c.copyOf(2 * css + 100))
        assertRejected("one byte appended", c + byteArrayOf(0))
        assertRejected("last segment duplicated", c + seg[3])
        assertRejected("empty content", ByteArray(0))
        assertRejected("shorter than one tag", c.copyOf(15))
    }

    @Test
    fun wrongAadOrPrefix_isRejected() {
        val c = encryptStream(Random(10).nextBytes(s + 1))
        try {
            decryptStream(c, readAad = "XXXX".toByteArray())
            fail("wrong AAD")
        } catch (expected: IOException) {
        }
        try {
            decryptStream(c, readPrefix = ByteArray(SegmentedGcm.NONCE_PREFIX_SIZE))
            fail("wrong nonce prefix")
        } catch (expected: IOException) {
        }
    }

    @Test
    fun verifiedSegmentsAreReturned_beforeALaterSegmentFails() {
        val plaintext = Random(11).nextBytes(2 * s + 1)
        val c = encryptStream(plaintext)
        c[css + 5] = (c[css + 5].toInt() xor 1).toByte() // segment 1 is modified
        val got = ByteArrayOutputStream()
        try {
            SegmentedDecryptInputStream(ByteArrayInputStream(c), key(), prefix, aad).use { input ->
                val buf = ByteArray(1024)
                while (true) {
                    val n = input.read(buf)
                    if (n < 0) break
                    got.write(buf, 0, n)
                }
            }
            fail("segment 1 must fail")
        } catch (expected: IOException) {
        }
        assertArrayEquals("only segment 0 (verified) was returned", plaintext.copyOf(s), got.toByteArray())
    }

    @Test
    fun keysAreDestroyedWhenStreamsClose() {
        val k1 = key()
        val bos = ByteArrayOutputStream()
        SegmentedEncryptOutputStream(bos, k1, prefix, aad).use { it.write(ByteArray(10)) }
        assertTrue(k1.isDestroyed)
        val k2 = key()
        SegmentedDecryptInputStream(ByteArrayInputStream(bos.toByteArray()), k2, prefix, aad).use { it.readBytes() }
        assertTrue(k2.isDestroyed)
        try {
            SegmentedEncryptOutputStream(ByteArrayOutputStream(), key(), prefix, aad).apply { close() }.write(1)
            fail("write after close")
        } catch (expected: IOException) {
        }
    }
}
