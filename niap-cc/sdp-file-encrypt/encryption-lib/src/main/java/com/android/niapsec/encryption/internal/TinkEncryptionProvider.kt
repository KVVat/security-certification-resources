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
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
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
                val fileBytes = file.readBytes()
                if (fileBytes.size <= providerHeader.size) return false

                val header = fileBytes.copyOfRange(0, providerHeader.size)
                val actualCiphertext = fileBytes.copyOfRange(providerHeader.size, fileBytes.size)

                if (!header.contentEquals(providerHeader)) return false

                // Checked under the lock, so a concurrent re-wrap of the same file is a no-op.
                if (!keyProvider.needsRewrap(actualCiphertext[0])) {
                    return keyProvider.isSymmetricallyWrapped(actualCiphertext)
                }

                val newCiphertext = keyProvider.rewrapKeyToSymmetricUdr(actualCiphertext)
                // Unique temp name in the same directory: the rename is an atomic replace.
                val tmpFile = File(file.parentFile, "${file.name}.${UUID.randomUUID()}.rewrap.tmp")
                try {
                    tmpFile.writeBytes(providerHeader + newCiphertext)
                    if (!tmpFile.renameTo(file)) {
                        Log.w(TAG, "Atomic rename failed; rewriting in place: ${file.name}")
                        file.writeBytes(providerHeader + newCiphertext)
                    }
                } finally {
                    if (tmpFile.exists()) {
                        tmpFile.delete()
                    }
                }
                true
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
                    val fileBytes = file.readBytes()
                    if (fileBytes.size > providerHeader.size) {
                        val header = fileBytes.copyOfRange(0, providerHeader.size)
                        val actualCiphertext = fileBytes.copyOfRange(providerHeader.size, fileBytes.size)
                        if (header.contentEquals(providerHeader) && keyProvider.needsRewrap(actualCiphertext[0])) {
                            if (rewrapFileKey(Uri.fromFile(file))) {
                                rewrappedCount++
                            }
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
