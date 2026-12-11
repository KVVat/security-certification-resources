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
import com.android.niapsec.encryption.internal.keymanagement.KeyProvider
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
    private val rewrapOnRead: Boolean = true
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
                buffer.write(b)
            }

            override fun write(b: ByteArray, off: Int, len: Int) {
                buffer.write(b, off, len)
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
            return streamingAead.newEncryptingStream(fileOutputStream, providerHeader)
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

    override fun rewrapFileKey(fileUri: Uri): Boolean {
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

    override fun sweepAndRewrapDirectory(targetDir: File): Int {
        if (!targetDir.exists() || !targetDir.isDirectory) return 0
        var rewrappedCount = 0
        targetDir.listFiles()?.forEach { file ->
            if (file.isFile && !file.name.endsWith(".tmp")) {
                try {
                    // Only the provider header and the format byte are read to decide.
                    val formatByte = peekFormatByte(file)
                    if (formatByte != null && keyProvider.needsRewrap(formatByte)) {
                        if (rewrapFileKey(Uri.fromFile(file))) {
                            rewrappedCount++
                        }
                    }
                } catch (e: NotImplementedError) {
                    return 0
                } catch (e: Exception) {
                    Log.w(TAG, "Sweep skipped file: ${file.name}", e)
                }
            }
        }
        return rewrappedCount
    }

    override fun destroy() {
        keyProvider.destroy()
    }
}
