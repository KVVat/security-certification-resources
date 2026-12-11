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
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.security.GeneralSecurityException
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * [B-2] Content encryption of the RawHybrid envelopes: AES-256-GCM over fixed-size segments (the
 * STREAM construction), so that files are written and read with constant memory.
 *
 * - Segment: [SEGMENT_SIZE] bytes of plaintext (the last segment 0 to [SEGMENT_SIZE] bytes), stored as
 *   ciphertext followed by its 16-byte tag. Every content has at least one segment (an empty
 *   plaintext is one empty last segment).
 * - Nonce (12 bytes): the 7-byte random prefix from the envelope header, the segment index (32-bit
 *   big-endian), and 1 for the last segment or 0 otherwise. The index detects reordered or removed
 *   segments; the last-segment flag detects truncation and appended data.
 * - Key: the per-file DEK. AAD: the provider header. The envelope header is not part of the AAD,
 *   so that a re-wrap replaces only the header.
 * - Each segment is one `doFinal` between buffers that the library zeroizes. `Cipher.update` is
 *   never used: Conscrypt keeps update() input in an internal buffer that it does not zeroize.
 * - The segment buffers are larger than 12 KiB, so the runtime passes them to native code without
 *   copies. The native copies of the key that Conscrypt leaves on the stack are overwritten right
 *   after each call (see [OVERWRITE_KEY]); closing a stream schedules a GC ([HeapResidueSweeper]).
 */
internal object SegmentedGcm {
    const val CIPHER = "AES/GCM/NoPadding"
    const val SEGMENT_SIZE = 64 * 1024
    const val TAG_SIZE = 16
    const val NONCE_PREFIX_SIZE = 7
    const val CIPHERTEXT_SEGMENT_SIZE = SEGMENT_SIZE + TAG_SIZE
    private const val NONCE_SIZE = 12
    private const val TAG_BITS = TAG_SIZE * 8
    private const val MAX_SEGMENTS = 1L shl 32

    fun nonce(prefix: ByteArray, index: Long, last: Boolean): ByteArray {
        if (prefix.size != NONCE_PREFIX_SIZE) throw GeneralSecurityException("Nonce prefix must be $NONCE_PREFIX_SIZE bytes")
        if (index < 0 || index >= MAX_SEGMENTS) throw GeneralSecurityException("Too many segments")
        val nonce = ByteArray(NONCE_SIZE)
        prefix.copyInto(nonce)
        nonce[7] = (index ushr 24).toByte()
        nonce[8] = (index ushr 16).toByte()
        nonce[9] = (index ushr 8).toByte()
        nonce[10] = index.toByte()
        nonce[11] = if (last) 1 else 0
        return nonce
    }

    /** Number of segments for [plaintextSize] bytes. */
    fun segmentCount(plaintextSize: Long): Long =
        if (plaintextSize == 0L) 1 else (plaintextSize + SEGMENT_SIZE - 1) / SEGMENT_SIZE

    fun ciphertextSize(plaintextSize: Long): Long = plaintextSize + segmentCount(plaintextSize) * TAG_SIZE

    /**
     * Plaintext size of a content of [ciphertextSize] bytes, or -1 if no plaintext has that size.
     * Only the encoding that the writers produce is accepted: the last segment has 1 to
     * [SEGMENT_SIZE] bytes of plaintext, or 0 bytes when the whole plaintext is empty.
     */
    fun plaintextSize(ciphertextSize: Long): Long {
        if (ciphertextSize < TAG_SIZE) return -1
        val full = ciphertextSize / CIPHERTEXT_SEGMENT_SIZE
        val rest = ciphertextSize % CIPHERTEXT_SEGMENT_SIZE
        return when {
            rest == 0L -> full * SEGMENT_SIZE
            rest == TAG_SIZE.toLong() -> if (full == 0L) 0 else -1
            rest < TAG_SIZE -> -1
            else -> full * SEGMENT_SIZE + (rest - TAG_SIZE)
        }
    }

    /*
     * WORKAROUND [FCS_CKM_EXT.4]: for every AES-GCM call, Conscrypt's JNI layer initializes an
     * EVP_AEAD_CTX on the calling thread's native stack with the key (the AES key schedule starts
     * with the key itself) and copies keys of up to 1024 bytes into a stack buffer. Neither is
     * cleared when the call returns, so the DEK stays in the app's native stack memory until that
     * area is reused. Right after each real call, [sealSegment] and [openSegment] therefore make the
     * same call again from the same place with a public all-zero key: it runs at the same stack
     * depth and overwrites those copies. The overwrite must stay inline in those functions (a
     * helper function would add a frame and move the native frames).
     */
    private val OVERWRITE_KEY = SecretKeySpec(ByteArray(32), "AES")
    private val OVERWRITE_NONCE = ByteArray(NONCE_SIZE)
    private val EMPTY = ByteArray(0)

    /** Tag of the empty plaintext under the all-zero key and nonce, so that the decrypting overwrite succeeds. */
    private val OVERWRITE_TAG: ByteArray by lazy {
        val c = Cipher.getInstance(CIPHER)
        c.init(Cipher.ENCRYPT_MODE, OVERWRITE_KEY, GCMParameterSpec(TAG_BITS, OVERWRITE_NONCE))
        c.doFinal()
    }

    fun sealSegment(
        cipher: Cipher, key: CleanSecretKeySpec, prefix: ByteArray, aad: ByteArray, index: Long, last: Boolean,
        input: ByteArray, inOff: Int, inLen: Int, output: ByteArray, outOff: Int
    ): Int {
        try {
            cipher.init(Cipher.ENCRYPT_MODE, key, GCMParameterSpec(TAG_BITS, nonce(prefix, index, last)))
            cipher.updateAAD(aad)
            return cipher.doFinal(input, inOff, inLen, output, outOff)
        } finally {
            // Same call, same place, all-zero key (see OVERWRITE_KEY). Best effort.
            try {
                cipher.init(Cipher.ENCRYPT_MODE, OVERWRITE_KEY, GCMParameterSpec(TAG_BITS, OVERWRITE_NONCE))
                cipher.doFinal(EMPTY, 0, 0, ByteArray(TAG_SIZE), 0)
            } catch (_: Exception) {
            }
        }
    }

    fun openSegment(
        cipher: Cipher, key: CleanSecretKeySpec, prefix: ByteArray, aad: ByteArray, index: Long, last: Boolean,
        input: ByteArray, inOff: Int, inLen: Int, output: ByteArray, outOff: Int
    ): Int {
        try {
            cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(TAG_BITS, nonce(prefix, index, last)))
            cipher.updateAAD(aad)
            return cipher.doFinal(input, inOff, inLen, output, outOff)
        } finally {
            // Same call, same place, all-zero key (see OVERWRITE_KEY). Best effort.
            try {
                cipher.init(Cipher.DECRYPT_MODE, OVERWRITE_KEY, GCMParameterSpec(TAG_BITS, OVERWRITE_NONCE))
                cipher.doFinal(OVERWRITE_TAG, 0, OVERWRITE_TAG.size, ByteArray(TAG_SIZE), 0)
            } catch (_: Exception) {
            }
        }
    }

    /**
     * Seals all of [plaintext] into [output] at [outOff], which needs [ciphertextSize] bytes. Used by
     * the in-memory API (the plaintext is already in memory there).
     */
    fun sealAll(key: CleanSecretKeySpec, prefix: ByteArray, aad: ByteArray, plaintext: ByteArray, output: ByteArray, outOff: Int) {
        val cipher = Cipher.getInstance(CIPHER)
        try {
            val count = segmentCount(plaintext.size.toLong())
            var inOff = 0
            var o = outOff
            for (i in 0 until count) {
                val len = minOf(SEGMENT_SIZE, plaintext.size - inOff)
                o += sealSegment(cipher, key, prefix, aad, i, i == count - 1, plaintext, inOff, len, output, o)
                inOff += len
            }
        } finally {
            clearCipherState(cipher)
        }
    }

    /**
     * Opens the content of [len] bytes at [off] of [input] and returns the whole plaintext (the caller
     * zeroizes it). Every segment is verified before the plaintext is returned.
     */
    fun openAll(key: CleanSecretKeySpec, prefix: ByteArray, aad: ByteArray, input: ByteArray, off: Int, len: Int): ByteArray {
        val plainSize = plaintextSize(len.toLong())
        if (plainSize < 0) throw GeneralSecurityException("Malformed content: $len bytes")
        val plaintext = ByteArray(plainSize.toInt())
        // Each segment is opened into a scratch buffer: some providers write the plaintext out before
        // the tag check, and the scratch buffer is zeroized on every path.
        val scratch = ByteArray(CIPHERTEXT_SEGMENT_SIZE)
        val cipher = Cipher.getInstance(CIPHER)
        var done = false
        try {
            val count = segmentCount(plainSize)
            var inOff = off
            var p = 0
            for (i in 0 until count) {
                val segLen = minOf(CIPHERTEXT_SEGMENT_SIZE, off + len - inOff)
                val n = openSegment(cipher, key, prefix, aad, i, i == count - 1, input, inOff, segLen, scratch, 0)
                scratch.copyInto(plaintext, p, 0, n)
                scratch.fill(0, 0, n)
                p += n
                inOff += segLen
            }
            if (inOff != off + len || p != plaintext.size) throw GeneralSecurityException("Malformed content")
            done = true
            return plaintext
        } finally {
            scratch.fill(0)
            if (!done) plaintext.fill(0)
            clearCipherState(cipher)
        }
    }
}

/**
 * [B-2] Encrypting stream of the segmented content: holds at most one segment of plaintext, and
 * writes each segment as soon as it is known not to be the last one (that is, when more data
 * follows). [close] writes the last segment. Memory use does not depend on the amount of data.
 *
 * The plaintext buffer is zeroized after every segment. [close] destroys [key] and overwrites the
 * cipher's key state. After a failed write the stream is unusable; [close] then only cleans up, and
 * the partial output cannot be decrypted (it has no last segment).
 */
internal class SegmentedEncryptOutputStream(
    private val downstream: OutputStream,
    private val key: CleanSecretKeySpec,
    private val noncePrefix: ByteArray,
    private val aad: ByteArray
) : OutputStream() {
    private val cipher = Cipher.getInstance(SegmentedGcm.CIPHER)
    private val plain = ByteArray(SegmentedGcm.SEGMENT_SIZE)
    private val sealed = ByteArray(SegmentedGcm.CIPHERTEXT_SEGMENT_SIZE)
    private var fill = 0
    private var index = 0L
    private var closed = false
    private var failed = false

    private fun ensureWritable() {
        if (closed) throw IOException("Stream already closed")
        if (failed) throw IOException("Stream failed earlier")
    }

    override fun write(b: Int) {
        ensureWritable()
        if (fill == plain.size) emit(last = false)
        plain[fill++] = b.toByte()
    }

    override fun write(b: ByteArray, off: Int, len: Int) {
        if (off < 0 || len < 0 || off + len > b.size) throw IndexOutOfBoundsException("off=$off, len=$len, size=${b.size}")
        ensureWritable()
        var o = off
        var left = len
        while (left > 0) {
            // A full buffer followed by more data is not the last segment.
            if (fill == plain.size) emit(last = false)
            val n = minOf(left, plain.size - fill)
            System.arraycopy(b, o, plain, fill, n)
            fill += n
            o += n
            left -= n
        }
    }

    private fun emit(last: Boolean) {
        try {
            val n = SegmentedGcm.sealSegment(cipher, key, noncePrefix, aad, index, last, plain, 0, fill, sealed, 0)
            downstream.write(sealed, 0, n)
            index++
        } catch (e: Exception) {
            failed = true
            if (e is IOException) throw e
            throw IOException("Encryption failed: ${e.message}", e)
        } finally {
            plain.fill(0, 0, fill)
            fill = 0
        }
    }

    /** Flushes [downstream]. Buffered plaintext (less than one segment) is written by [close]. */
    override fun flush() {
        downstream.flush()
    }

    override fun close() {
        if (closed) return
        closed = true
        try {
            if (!failed) {
                emit(last = true)
                downstream.flush()
            }
        } finally {
            plain.fill(0)
            sealed.fill(0)
            if (!key.isDestroyed) key.destroy()
            clearCipherState(cipher)
            HeapResidueSweeper.schedule()
            downstream.close()
        }
    }
}

/**
 * [B-2] Decrypting stream of the segmented content: reads one segment at a time and returns its
 * plaintext only after the segment's tag has been verified. A segment is treated as the last one
 * when the end of [upstream] follows it, so truncation and appended data make the tag check fail.
 * If a later segment fails, the stream throws IOException; the data returned before came from
 * verified segments. Consumed plaintext is zeroized as it is read; [close] zeroizes the rest,
 * destroys [key], and overwrites the cipher's key state.
 */
internal class SegmentedDecryptInputStream(
    private val upstream: InputStream,
    private val key: CleanSecretKeySpec,
    private val noncePrefix: ByteArray,
    private val aad: ByteArray
) : InputStream() {
    private val cipher = Cipher.getInstance(SegmentedGcm.CIPHER)
    private val sealed = ByteArray(SegmentedGcm.CIPHERTEXT_SEGMENT_SIZE)
    private val plain = ByteArray(SegmentedGcm.CIPHERTEXT_SEGMENT_SIZE)
    private var sealedFill = 0
    private var plainLen = 0
    private var pos = 0
    private var index = 0L
    private var finished = false
    private var closed = false

    private fun fillSealed(): Int {
        while (sealedFill < sealed.size) {
            val r = upstream.read(sealed, sealedFill, sealed.size - sealedFill)
            if (r < 0) break
            sealedFill += r
        }
        return sealedFill
    }

    /** Decrypts the next segment into [plain]; false after the last segment. */
    private fun nextSegment(): Boolean {
        if (finished) return false
        val len = fillSealed()
        var lookahead = -1
        val last = if (len < sealed.size) {
            true
        } else {
            lookahead = upstream.read()
            lookahead < 0
        }
        if (len < SegmentedGcm.TAG_SIZE) throw IOException("Decryption failed: truncated content")
        try {
            plainLen = SegmentedGcm.openSegment(cipher, key, noncePrefix, aad, index, last, sealed, 0, len, plain, 0)
        } catch (e: GeneralSecurityException) {
            plain.fill(0)
            plainLen = 0
            throw IOException("Decryption failed: ${e.message}", e)
        }
        pos = 0
        index++
        sealedFill = 0
        if (lookahead >= 0) {
            sealed[0] = lookahead.toByte()
            sealedFill = 1
        }
        if (last) finished = true
        return true
    }

    override fun read(): Int {
        if (closed) return -1
        while (pos >= plainLen) {
            if (!nextSegment()) return -1
        }
        val v = plain[pos].toInt() and 0xFF
        plain[pos] = 0
        pos++
        return v
    }

    override fun read(b: ByteArray, off: Int, len: Int): Int {
        if (off < 0 || len < 0 || off + len > b.size) throw IndexOutOfBoundsException("off=$off, len=$len, size=${b.size}")
        if (len == 0) return 0
        if (closed) return -1
        while (pos >= plainLen) {
            if (!nextSegment()) return -1
        }
        val n = minOf(len, plainLen - pos)
        System.arraycopy(plain, pos, b, off, n)
        plain.fill(0, pos, pos + n)
        pos += n
        return n
    }

    override fun available(): Int = if (closed) 0 else (plainLen - pos).coerceAtLeast(0)

    override fun close() {
        if (closed) return
        closed = true
        try {
            plain.fill(0)
            plainLen = 0
            pos = 0
            if (!key.isDestroyed) key.destroy()
            clearCipherState(cipher)
            HeapResidueSweeper.schedule()
        } finally {
            upstream.close()
        }
    }
}
