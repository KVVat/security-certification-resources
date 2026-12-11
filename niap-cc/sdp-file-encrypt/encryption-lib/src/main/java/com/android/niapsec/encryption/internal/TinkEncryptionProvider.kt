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

import android.content.Context
import android.net.Uri
import android.util.Log
import com.android.niapsec.encryption.api.PendingRewrap
import com.android.niapsec.encryption.api.ProtectedDataKeyLostException
import com.android.niapsec.encryption.api.ProtectedDataTooLargeException
import com.android.niapsec.encryption.api.ProtectedDataUnavailableException
import com.android.niapsec.encryption.api.SweepResult
import com.android.niapsec.encryption.internal.keymanagement.KeyProvider
import com.android.niapsec.encryption.internal.keymanagement.RewrapTargetUnavailableException
import java.io.BufferedInputStream
import java.io.BufferedOutputStream
import java.io.DataInputStream
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.security.GeneralSecurityException
import java.util.UUID

class TinkEncryptionProvider(
    private val context: Context,
    val keyProvider: KeyProvider,
    private val providerHeader: ByteArray, // [MDFPP] 4-byte Magic Header: ERAW, EHBT, or EHBR
    /**
     * [FDP_DAR_EXT.2.4] When true (default), [decrypt] and [decryptStream] first re-wrap files
     * that were written while the device was locked to the symmetric unlocked-only format, if the
     * device is unlocked and the provider re-wraps at all. Strings are never re-wrapped.
     */
    private val rewrapOnRead: Boolean = true,
    /**
     * [B-6] Largest plaintext that [encrypt] (in-memory) and a buffering [encryptStream] hold in
     * memory for one file. A larger write throws [ProtectedDataTooLargeException] and deletes the
     * partial file. RAW_HYBRID streams do not buffer (segmented content), so the limit does not apply.
     */
    private val maxBufferedPlaintextBytes: Long = Long.MAX_VALUE
) : EncryptionProvider {

    private companion object {
        const val TAG = "TinkEncryptionProvider"
        /** Buffer size of the streaming re-wrap (the content is copied in chunks of this size). */
        const val COPY_BUFFER_SIZE = 64 * 1024
    }

    /** Serializes re-wrap file replacements (sweep, explicit re-wrap and re-wrap on read). */
    private val rewrapLock = Any()

    // --- File Operations (In-Memory, Zeroizing) ---

    override fun encrypt(file: File): OutputStream {
        val aead = keyProvider.getAead()
        val fileOutputStream = FileOutputStream(file)
        fileOutputStream.write(providerHeader)

        return object : OutputStream() {
            private val buffer = ZeroizingByteArrayOutputStream(256)
            private var closed = false

            override fun write(b: Int) {
                reserve(1)
                buffer.write(b)
            }

            override fun write(b: ByteArray, off: Int, len: Int) {
                reserve(len)
                buffer.write(b, off, len)
            }

            /** [B-6] Fails cleanly (buffer zeroized, partial file deleted) instead of running out of memory. */
            private fun reserve(len: Int) {
                if (closed) throw IOException("Stream already closed")
                if (buffer.size.toLong() + len > maxBufferedPlaintextBytes) {
                    closed = true
                    buffer.zeroize()
                    try {
                        fileOutputStream.close()
                    } catch (_: IOException) {
                    }
                    file.delete()
                    throw ProtectedDataTooLargeException(maxBufferedPlaintextBytes)
                }
            }

            override fun close() {
                if (closed) return
                closed = true
                var plainCopy: ByteArray? = null
                try {
                    plainCopy = buffer.toByteArrayCopy()
                    val ciphertext = aead.encrypt(plainCopy, providerHeader)
                    fileOutputStream.write(ciphertext)
                } finally {
                    plainCopy?.fill(0)
                    buffer.zeroize()
                    fileOutputStream.close()
                }
            }
        }
    }

    override fun decrypt(file: File): InputStream {
        rewrapBeforeReadIfNeeded(file)
        val fileInputStream = FileInputStream(file)
        try {
            val header = ByteArray(providerHeader.size)
            if (fileInputStream.read(header) != header.size || !header.contentEquals(providerHeader)) {
                throw GeneralSecurityException("Invalid provider header.")
            }
            val ciphertext = fileInputStream.readBytes()
            val aead = keyProvider.getAead()
            val plaintext = aead.decrypt(ciphertext, providerHeader)
            return ZeroizingByteArrayInputStream(plaintext)
        } finally {
            fileInputStream.close()
        }
    }

    // --- Stream Operations (StreamingAead) ---

    override fun encryptStream(file: File): OutputStream {
        val streamingAead = keyProvider.getStreamingAead() ?: throw UnsupportedOperationException("Streaming not supported")
        val fileOutputStream = FileOutputStream(file)
        try {
            fileOutputStream.write(providerHeader)
            val stream = streamingAead.newEncryptingStream(fileOutputStream, providerHeader)
            // [B-6] A stream that buffers the whole plaintext until close() gets the in-memory limit.
            return if (stream is AbortableOutputStream) {
                PlaintextLimitOutputStream(stream, maxBufferedPlaintextBytes) { file.delete() }
            } else {
                stream
            }
        } catch (e: Exception) {
            fileOutputStream.close()
            throw e
        }
    }

    override fun decryptStream(file: File): InputStream {
        val streamingAead = keyProvider.getStreamingAead() ?: throw UnsupportedOperationException("Streaming not supported")
        rewrapBeforeReadIfNeeded(file)
        val fileInputStream = FileInputStream(file)
        try {
            val header = ByteArray(providerHeader.size)
            if (fileInputStream.read(header) != header.size || !header.contentEquals(providerHeader)) {
                throw GeneralSecurityException("Invalid provider header.")
            }
            return streamingAead.newDecryptingStream(fileInputStream, providerHeader)
        } catch (e: Exception) {
            fileInputStream.close()
            throw e
        }
    }

    // --- String / Misc Operations ---

    override fun encrypt(plaintext: String): ByteArray {
        val aead = keyProvider.getAead()
        val ciphertext = aead.encrypt(plaintext.toByteArray(), providerHeader)
        return providerHeader + ciphertext
    }

    override fun decrypt(ciphertext: ByteArray): String {
        if (ciphertext.size < providerHeader.size) {
            throw GeneralSecurityException("Invalid ciphertext size.")
        }

        val header = ciphertext.copyOfRange(0, providerHeader.size)
        val actualCiphertext = ciphertext.copyOfRange(providerHeader.size, ciphertext.size)

        if (!header.contentEquals(providerHeader)) {
            throw GeneralSecurityException("Invalid provider header.")
        }

        val aead = keyProvider.getAead()
        val plaintext = aead.decrypt(actualCiphertext, providerHeader)
        return String(plaintext)
    }

    override fun rewrapFileKey(fileUri: Uri): Boolean = try {
        rewrapFileKeyLettingOomThrough(fileUri)
    } catch (e: OutOfMemoryError) {
        // [B-6] Never crash the app for a re-wrap: the file stays as it was and is retried later.
        Log.e(TAG, "Out of memory while re-wrapping ${fileUri.path}; the file was left unchanged")
        false
    } catch (e: RewrapTargetUnavailableException) {
        Log.i(TAG, "Re-wrap deferred (${e.unavailable.reason}): ${fileUri.lastPathSegment}")
        false
    } catch (e: ProtectedDataUnavailableException) {
        Log.i(TAG, "Re-wrap deferred (${e.reason}): ${fileUri.lastPathSegment}")
        false
    } catch (e: ProtectedDataKeyLostException) {
        Log.w(TAG, "Re-wrap impossible, the key no longer exists: ${fileUri.lastPathSegment}")
        false
    }

    /**
     * [rewrapFileKey] without the handling of OutOfMemoryError, of keys that cannot be used now
     * ([RewrapTargetUnavailableException], [ProtectedDataUnavailableException]) and of keys that no
     * longer exist ([ProtectedDataKeyLostException]), so that a sweep can react to them.
     */
    private fun rewrapFileKeyLettingOomThrough(fileUri: Uri): Boolean {
        val path = fileUri.path ?: return false
        val file = File(path)
        if (!file.exists() || !file.isFile) return false

        return try {
            synchronized(rewrapLock) {
                val formatByte = peekFormatByte(file) ?: return false

                // Checked under the lock, so a concurrent re-wrap of the same file is a no-op.
                if (!keyProvider.needsRewrap(formatByte)) {
                    return keyProvider.isSymmetricallyWrapped(byteArrayOf(formatByte))
                }
                rewrapFileStreaming(file) || rewrapFileInMemory(file)
            }
        } catch (e: NotImplementedError) {
            Log.d(TAG, "Rewrap not supported by current KeyProvider")
            false
        } catch (e: RewrapTargetUnavailableException) {
            throw e
        } catch (e: ProtectedDataUnavailableException) {
            throw e
        } catch (e: ProtectedDataKeyLostException) {
            throw e
        } catch (e: Exception) {
            Log.e(TAG, "Failed to rewrap file: $path", e)
            false
        }
    }

    /**
     * Re-wraps [file] with memory use independent of its size: writes the provider header and the
     * new envelope header from the key provider to a temporary file, copies the content unchanged
     * (it is not decrypted), syncs, and atomically renames the temporary file over [file]. If the
     * rename fails, [file] is left as it was. Returns false if the key provider has no streaming
     * re-wrap, so that the caller can fall back to [rewrapFileInMemory].
     */
    private fun rewrapFileStreaming(file: File): Boolean {
        // Unique temp name in the same directory: the rename is an atomic replace.
        val tmpFile = File(file.parentFile, "${file.name}.${UUID.randomUUID()}.rewrap.tmp")
        try {
            BufferedInputStream(FileInputStream(file), COPY_BUFFER_SIZE).use { input ->
                val header = ByteArray(providerHeader.size)
                DataInputStream(input).readFully(header)
                if (!header.contentEquals(providerHeader)) {
                    throw GeneralSecurityException("Invalid provider header.")
                }
                FileOutputStream(tmpFile).use { fos ->
                    val output = BufferedOutputStream(fos, COPY_BUFFER_SIZE)
                    output.write(providerHeader)
                    if (!keyProvider.rewrapEnvelopeHeader(input, output)) return false
                    input.copyTo(output, COPY_BUFFER_SIZE)
                    output.flush()
                    fos.fd.sync()
                }
            }
            if (!tmpFile.renameTo(file)) {
                throw IOException("Atomic rename failed; ${file.name} was left unchanged")
            }
            return true
        } finally {
            if (tmpFile.exists()) {
                tmpFile.delete()
            }
        }
    }

    /** Re-wrap through [KeyProvider.rewrapKeyToSymmetricUdr], holding the whole file in memory. */
    private fun rewrapFileInMemory(file: File): Boolean {
        val fileBytes = file.readBytes()
        if (fileBytes.size <= providerHeader.size) return false
        val header = fileBytes.copyOfRange(0, providerHeader.size)
        val actualCiphertext = fileBytes.copyOfRange(providerHeader.size, fileBytes.size)
        if (!header.contentEquals(providerHeader)) return false

        val newCiphertext = keyProvider.rewrapKeyToSymmetricUdr(actualCiphertext)
        val tmpFile = File(file.parentFile, "${file.name}.${UUID.randomUUID()}.rewrap.tmp")
        try {
            tmpFile.writeBytes(providerHeader + newCiphertext)
            if (!tmpFile.renameTo(file)) {
                throw IOException("Atomic rename failed; ${file.name} was left unchanged")
            }
        } finally {
            if (tmpFile.exists()) {
                tmpFile.delete()
            }
        }
        return true
    }

    /**
     * [FDP_DAR_EXT.2.4] Re-wrap on read. If [file] was written while the device was locked and
     * the device is now unlocked, its DEK wrapping is migrated to the symmetric unlocked-only
     * format before the file is decrypted. This is best effort: on any
     * failure the file is left as it is and the read uses the original envelope.
     */
    private fun rewrapBeforeReadIfNeeded(file: File) {
        if (!rewrapOnRead) return
        try {
            val formatByte = peekFormatByte(file) ?: return
            if (!keyProvider.shouldRewrapOnRead(formatByte)) return
            if (rewrapFileKey(Uri.fromFile(file))) {
                Log.i(TAG, "Re-wrapped on read: ${file.name}")
            }
        } catch (e: Exception) {
            Log.w(TAG, "Re-wrap on read skipped for ${file.name}: ${e.message}")
        }
    }

    /** Returns the envelope format byte right after the provider header, or null if the header does not match. */
    private fun peekFormatByte(file: File): Byte? {
        FileInputStream(file).use { input ->
            val head = ByteArray(providerHeader.size + 1)
            var read = 0
            while (read < head.size) {
                val n = input.read(head, read, head.size - read)
                if (n < 0) return null
                read += n
            }
            if (!head.copyOfRange(0, providerHeader.size).contentEquals(providerHeader)) return null
            return head[providerHeader.size]
        }
    }

    override fun sweepAndRewrapPendingFiles() {
        sweepAndRewrapDirectory(context.filesDir)
    }

    override fun sweepAndRewrapDirectory(targetDir: File): Int =
        sweepAndRewrapDirectory(targetDir, 0L).rewrapped

    /**
     * [FDP_DAR_EXT.2.4] / [B-6] Re-wraps the pending files in [targetDir] one by one. Stops starting
     * new files after [maxDurationMs] (0 = no limit), so that a large backlog can be processed in
     * several sweeps (each re-wrap costs about one second because of the residue flush; files that
     * are opened in between are re-wrapped on read). Stops on OutOfMemoryError instead of crashing.
     * A file whose key cannot be used now is deferred, not failed; if the configured key itself
     * cannot be used now (device locked, or the user-authentication timeout passed), the sweep stops.
     * A file that fails is left unchanged and counted as failed; a later sweep retries it.
     */
    override fun sweepAndRewrapDirectory(targetDir: File, maxDurationMs: Long): SweepResult {
        if (!targetDir.exists() || !targetDir.isDirectory) return SweepResult(0, 0, 0, false)
        val deadline = if (maxDurationMs > 0) System.nanoTime() + maxDurationMs * 1_000_000L else Long.MAX_VALUE
        var rewrapped = 0
        var failed = 0
        var deferred = 0
        var unrecoverable = 0
        var stoppedEarly = false
        val files = targetDir.listFiles() ?: return SweepResult(0, 0, 0, false)
        for (file in files) {
            if (!file.isFile || file.name.endsWith(".tmp")) continue
            if (System.nanoTime() > deadline) {
                stoppedEarly = true
                break
            }
            try {
                // Only the provider header and the format byte are read to decide.
                val formatByte = peekFormatByte(file)
                if (formatByte != null && keyProvider.needsRewrap(formatByte)) {
                    if (rewrapFileKeyLettingOomThrough(Uri.fromFile(file))) rewrapped++ else failed++
                }
            } catch (e: NotImplementedError) {
                return SweepResult(rewrapped, failed, 0, false, deferred, unrecoverable)
            } catch (e: OutOfMemoryError) {
                Log.e(TAG, "Sweep stopped: out of memory at ${file.name}; the file was left unchanged")
                failed++
                stoppedEarly = true
                break
            } catch (e: RewrapTargetUnavailableException) {
                // Every other file would fail the same way: the rest waits for a later sweep.
                Log.i(TAG, "Sweep stopped at ${file.name}: the configured key is unavailable now (${e.unavailable.reason})")
                deferred++
                stoppedEarly = true
                break
            } catch (e: ProtectedDataUnavailableException) {
                Log.i(TAG, "Sweep deferred ${file.name}: its key is unavailable now (${e.reason})")
                deferred++
            } catch (e: ProtectedDataKeyLostException) {
                // [B-18] Can never be re-wrapped: not failed, not remaining.
                Log.w(TAG, "Sweep: the key of ${file.name} no longer exists")
                unrecoverable++
            } catch (e: Exception) {
                Log.w(TAG, "Sweep skipped file: ${file.name}", e)
                failed++
            }
        }
        val remaining = try {
            (pendingRewrap(targetDir).files - unrecoverable).coerceAtLeast(0)
        } catch (t: Throwable) {
            failed + deferred
        }
        return SweepResult(rewrapped, failed, remaining, stoppedEarly, deferred, unrecoverable)
    }

    override fun pendingRewrap(targetDir: File): PendingRewrap {
        var files = 0
        var bytes = 0L
        targetDir.listFiles()?.forEach { file ->
            if (file.isFile && !file.name.endsWith(".tmp")) {
                val formatByte = try {
                    peekFormatByte(file)
                } catch (e: Exception) {
                    null
                }
                if (formatByte != null && keyProvider.needsRewrap(formatByte)) {
                    files++
                    bytes += file.length()
                }
            }
        }
        return PendingRewrap(files, bytes)
    }

    override fun destroy() {
        keyProvider.destroy()
    }
}
