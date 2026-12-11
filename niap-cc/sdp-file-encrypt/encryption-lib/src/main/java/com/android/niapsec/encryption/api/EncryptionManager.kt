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
package com.android.niapsec.encryption.api

import android.content.Context
import android.util.Base64
import android.util.Log
import com.android.niapsec.encryption.internal.EncryptionProvider
import com.android.niapsec.encryption.internal.TinkEncryptionProvider
import com.android.niapsec.encryption.internal.keymanagement.HybridKeyProvider
import com.android.niapsec.encryption.internal.keymanagement.NoOpKeyProvider
import com.android.niapsec.encryption.internal.keymanagement.RawHybridKeyProvider
import com.android.niapsec.encryption.internal.keymanagement.RawKeyProvider
import java.io.File
import java.io.InputStream
import java.io.OutputStream

/**
 * Manages encryption and decryption operations for files and strings using a configurable KeyProvider.
 *
 * Defaults: [KeyProviderType.RAW_HYBRID] with `unlockedDeviceRequired = true`. Data written while
 * the device is locked can then only be read after the user unlocks the device.
 *
 * @param envelopeMode RAW_HYBRID only: [RawHybridEnvelopeMode.SYMMETRIC_AFTER_UNLOCK] (default,
 *   FDP_DAR_EXT.2.4) or [RawHybridEnvelopeMode.ECDH_ONLY] (no symmetric re-encryption; Keystore
 *   never receives a DEK).
 * @param rewrapOnRead [FDP_DAR_EXT.2.4] When true (default), reading a file that was written
 *   while the device was locked re-wraps its key to the symmetric unlocked-only format first, if
 *   the device is unlocked. This applies to [decryptFromFile] and [decryptFromFileStream];
 *   strings are not re-wrapped.
 * @param maxBufferedPlaintextBytes Largest plaintext that one write through an in-memory API holds
 *   in memory ([encryptToFile] encrypts the whole file at `close()`, using several times its size at
 *   the peak). A larger write throws [ProtectedDataTooLargeException] and leaves no file, instead of
 *   running the app out of memory. Default: [defaultMaxBufferedPlaintextBytes]. For RAW_HYBRID,
 *   [encryptToFileStream] and [decryptFromFileStream] stream the content in 64 KiB segments with
 *   constant memory, so this limit does not apply to them.
 * @param keyPolicy RAW_HYBRID only (FIA_UAU_EXT.1): when its keys can be used.
 *   [RawHybridKeyPolicy.UnlockedDeviceRequired] (default) needs the device to be unlocked.
 *   [RawHybridKeyPolicy.UserAuthentication] also needs a user authentication (device credential or
 *   strong biometric; unlocking the device counts) within its timeout, and a secure lock screen
 *   (otherwise this constructor throws; removing the lock screen makes Android delete these keys, so
 *   their files can no longer be read). Writing never needs the authentication: without it, data is
 *   written in the asymmetric envelope and re-wrapped later. Files of the other policy stay readable
 *   and are moved to the configured policy by the next re-wrap. See the README for the behavior
 *   without a secure lock screen, also for [RawHybridKeyPolicy.UnlockedDeviceRequired] on Android 12 to 14.
 *
 * Reading or re-wrapping data whose key cannot be used now throws
 * [ProtectedDataUnavailableException]: [ProtectedDataUnavailableException.Reason.LOCKED] (wait for
 * the next unlock) or [ProtectedDataUnavailableException.Reason.AUTHENTICATION_REQUIRED] (let the
 * user authenticate, for example with `BiometricPrompt` allowing the device credential, then retry).
 */
class EncryptionManager(
    context: Context,
    masterKeyUri: String,
    val providerType: KeyProviderType = KeyProviderType.RAW_HYBRID,
    unlockedDeviceRequired: Boolean = true,
    lockStatePollCount: Int = 5,
    lockStatePollIntervalMs: Long = 100,
    rewrapOnRead: Boolean = true,
    envelopeMode: RawHybridEnvelopeMode = RawHybridEnvelopeMode.SYMMETRIC_AFTER_UNLOCK,
    maxBufferedPlaintextBytes: Long = defaultMaxBufferedPlaintextBytes(),
    keyPolicy: RawHybridKeyPolicy = RawHybridKeyPolicy.UnlockedDeviceRequired,
    private val encryptionProvider: EncryptionProvider = TinkEncryptionProvider(context,
        when (providerType) {
            KeyProviderType.RAW ->
                RawKeyProvider(context, masterKeyUri.replace("android-keystore://", ""), unlockedDeviceRequired)
            KeyProviderType.HYBRID ->
                HybridKeyProvider(context, masterKeyUri, unlockedDeviceRequired, "tink_keyset_${masterKeyUri.replace("android-keystore://", "")}")
            KeyProviderType.RAW_HYBRID ->
                RawHybridKeyProvider(context, masterKeyUri, unlockedDeviceRequired, "tink_keyset_${masterKeyUri.replace("android-keystore://", "")}", lockStatePollCount, lockStatePollIntervalMs, envelopeMode, keyPolicy)
            KeyProviderType.NONE ->
                NoOpKeyProvider()
        },
        when (providerType) {
            KeyProviderType.RAW -> "ERAW".toByteArray()
            KeyProviderType.HYBRID -> "EHBT".toByteArray()
            KeyProviderType.RAW_HYBRID -> "EHBR".toByteArray()
            KeyProviderType.NONE -> "NONE".toByteArray()
        },
        rewrapOnRead,
        maxBufferedPlaintextBytes
    )
) {

    companion object {
        /**
         * Default of `maxBufferedPlaintextBytes`: 1/16 of the app's Java heap limit
         * ([Runtime.maxMemory]), at least 4 MB (16 MB with the common 256 MB limit). The in-memory
         * path needs several times the plaintext at its peak.
         */
        @JvmStatic
        fun defaultMaxBufferedPlaintextBytes(): Long =
            (Runtime.getRuntime().maxMemory() / 16).coerceAtLeast(4L * 1024 * 1024)
    }

    fun destroy() {
        encryptionProvider.destroy()
    }

    fun getUnlockDeviceRequired(): Boolean {
        return (encryptionProvider as TinkEncryptionProvider).keyProvider.getUnlockDeviceRequired()
    }

    /**
     * Encrypts a file using in-memory processing: the plaintext is buffered and encrypted at
     * `close()`. Suitable for small files. Writes beyond `maxBufferedPlaintextBytes` throw
     * [ProtectedDataTooLargeException]. Use [encryptToFileStream] for large files.
     */
    fun encryptToFile(file: File): OutputStream {
        val encryptedContent = encryptionProvider.encrypt(file);
        return encryptedContent
    }

    /**
     * Decrypts a file using in-memory processing: the whole content is verified before the
     * plaintext is returned, and the whole plaintext is held in memory. Use [decryptFromFileStream]
     * for large files.
     */
    fun decryptFromFile(file: File): InputStream {
        return encryptionProvider.decrypt(file)
    }

    /**
     * Encrypts a file using streaming processing. Throws UnsupportedOperationException if the
     * provider doesn't support streaming. For RAW_HYBRID the content is encrypted in 64 KiB segments
     * as it is written, so memory use does not depend on the file size; the last segment is written
     * by `close()`. If writing fails, the partial file cannot be decrypted and should be deleted
     * ([encryptFile] does this with a temporary file).
     */
    fun encryptToFileStream(file: File): OutputStream {
        return encryptionProvider.encryptStream(file)
    }

    /**
     * Encrypts a source file to a destination file using streaming processing.
     * Uses a temporary `.tmp` file during encryption to prevent corruption if interrupted,
     * and atomically renames it to the destination file upon successful completion.
     * 
     * @param sourceFile The plaintext input file.
     * @param destFile The target encrypted output file (e.g., `.enc`).
     * @param deleteOriginal If true, safely deletes the source file upon success.
     */
    fun encryptFile(sourceFile: File, destFile: File, deleteOriginal: Boolean = true) {
        val tmpFile = File(destFile.absolutePath + ".tmp")
        try {
            sourceFile.inputStream().use { input ->
                try {
                    encryptToFileStream(tmpFile).use { output ->
                        input.copyTo(output)
                    }
                } catch (e: java.lang.UnsupportedOperationException) {
                    // Fallback to in-memory encryption if streaming is not supported
                    encryptToFile(tmpFile).use { output ->
                        input.copyTo(output)
                    }
                }
            }
            // Stream writing completed and closed successfully. Atomic rename:
            if (!tmpFile.renameTo(destFile)) {
                throw java.io.IOException("Failed to rename temporary encrypted file to target destination.")
            }
            // If successful and requested, delete original
            if (deleteOriginal) {
                if (!sourceFile.delete()) {
                    throw java.io.IOException("Failed to delete original plaintext file after encryption.")
                }
            }
        } catch (e: Exception) {
            // Clean up temporary file on failure
            if (tmpFile.exists()) {
                tmpFile.delete()
            }
            throw e
        }
    }

    /**
     * Decrypts a file using streaming processing. For RAW_HYBRID each 64 KiB segment is verified
     * before its plaintext is returned, with constant memory. If a later segment is modified,
     * missing, or truncated, `read()` throws IOException; the data returned before came from
     * verified segments.
     */
    fun decryptFromFileStream(file: File): InputStream {
        return encryptionProvider.decryptStream(file)
    }

    /**
     * Encrypts a string and returns it as a Base64-encoded ciphertext.
     */
    fun encryptToString(plaintext: String): String {
        val ciphertext = encryptionProvider.encrypt(plaintext)
        return Base64.encodeToString(ciphertext, Base64.DEFAULT)
    }

    /**
     * Decrypts a Base64-encoded ciphertext string and returns the plaintext.
     */
    fun decryptFromString(ciphertext: String): String {
        val ciphertextBytes = Base64.decode(ciphertext, Base64.DEFAULT)
        return encryptionProvider.decrypt(ciphertextBytes)
    }

    /**
     * Re-wraps the file key from the locked-state (asymmetric) scheme to the symmetric scheme.
     * Use it to move data received while locked to symmetric, unlocked-only protection after
     * the device is unlocked (FDP_DAR_EXT.2.4). For RAW_HYBRID: envelope 0x02 (asymmetric) -> 0x03 (symmetric).
     * Only the envelope header is rebuilt; the content is copied unchanged through a small buffer,
     * so memory use does not depend on the file size (a temporary copy of the file is written in
     * the same directory and atomically renamed over it).
     * Requires the device to be unlocked. Returns true if the file is (now) symmetrically wrapped
     * with the configured key policy. Returns false, leaving the file unchanged, if it cannot be
     * re-wrapped now: for example while the device is locked or, with
     * [RawHybridKeyPolicy.UserAuthentication], without a recent user authentication.
     */
    fun rewrapFileKey(file: File): Boolean {
        return encryptionProvider.rewrapFileKey(android.net.Uri.fromFile(file))
    }

    /**
     * Sweeps the top level of the app's files directory (no subdirectories) and re-wraps all
     * pending encrypted files to the symmetric scheme. Use [sweepAndRewrapDirectory] for other
     * directories.
     */
    fun sweepAndRewrapPendingFiles() {
        encryptionProvider.sweepAndRewrapPendingFiles()
    }

    /**
     * Sweeps a specific directory (such as a messages folder or Device Protected storage
     * directory) and re-wraps pending asymmetrically encrypted files to the symmetric scheme.
     *
     * @return Number of files transitioned from asymmetric to symmetric wrapping.
     */
    fun sweepAndRewrapDirectory(targetDir: File): Int {
        return encryptionProvider.sweepAndRewrapDirectory(targetDir)
    }

    /**
     * Like [sweepAndRewrapDirectory], with a time budget: no new file is started after
     * [maxDurationMs] milliseconds (0 = no limit). Each re-wrap takes about a second because of the
     * Keystore residue workaround, so a large backlog (for example after many messages arrived
     * while the device was locked) can be processed over several sweeps; a file that is opened in
     * between is re-wrapped on read. The sweep also stops, instead of crashing, if memory runs out.
     * Files that cannot be re-wrapped are left unchanged and retried by a later sweep. Files whose
     * key cannot be used now are counted in [SweepResult.deferred]; the sweep stops when the key of
     * the configured policy cannot be used now (run it right after unlock or user authentication).
     */
    fun sweepAndRewrapDirectory(targetDir: File, maxDurationMs: Long): SweepResult {
        return encryptionProvider.sweepAndRewrapDirectory(targetDir, maxDurationMs)
    }

    /**
     * Counts the files in [targetDir] that still wait for a re-wrap, reading only their first
     * bytes. Apps can use it as a quota for data received while the device is locked.
     */
    fun pendingRewrap(targetDir: File): PendingRewrap {
        return encryptionProvider.pendingRewrap(targetDir)
    }
}
