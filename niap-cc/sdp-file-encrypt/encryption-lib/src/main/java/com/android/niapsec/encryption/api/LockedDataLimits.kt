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

import java.io.IOException

/**
 * Thrown by the stream returned from [EncryptionManager.encryptToFile] (and from
 * [EncryptionManager.encryptToFileStream] for providers whose stream buffers the whole file) when
 * one file would need more plaintext in memory than [limitBytes] ([EncryptionManager]'s
 * `maxBufferedPlaintextBytes`).
 *
 * The in-memory path encrypts the whole file at `close()`, so the plaintext is buffered in memory
 * (several times its size at the peak). The limit makes a too-large file fail early and cleanly
 * instead of running the app out of memory. When it is thrown, the buffered plaintext has been
 * zeroized and the partially written file has been deleted. For RAW_HYBRID, the stream API writes
 * the content in segments with constant memory and has no such limit.
 */
class ProtectedDataTooLargeException(val limitBytes: Long) : IOException(
    "The plaintext of one file exceeds the in-memory limit of $limitBytes bytes; the file was not written"
)

/**
 * Result of [EncryptionManager.sweepAndRewrapDirectory] with a time budget.
 *
 * @property rewrapped Files re-wrapped to the symmetric scheme by this sweep.
 * @property failed Files that needed a re-wrap but could not be re-wrapped for another reason than
 *   [deferred] (left unchanged; a later sweep or the first read retries them).
 * @property remaining Files that still need a re-wrap after this sweep (failed and deferred ones,
 *   and those not reached before the sweep stopped).
 * @property stoppedEarly True if the sweep stopped before visiting every file: the time budget ran
 *   out, memory ran low, or the configured key cannot be used now (the device was locked, or with
 *   [RawHybridKeyPolicy.UserAuthentication] the authentication timeout passed).
 * @property deferred Files not re-wrapped because a key they need cannot be used now (see
 *   [ProtectedDataUnavailableException]). They are re-wrapped by a sweep after the next unlock or
 *   user authentication. When the configured key itself cannot be used now, the sweep stops at the
 *   first such file ([stoppedEarly]), so this is 1 and the files that wait are in [remaining].
 * @property unrecoverable Files whose key no longer exists on this device (see
 *   [ProtectedDataKeyLostException]). They can never be decrypted or re-wrapped, and are not
 *   counted in [remaining].
 */
data class SweepResult(
    val rewrapped: Int,
    val failed: Int,
    val remaining: Int,
    val stoppedEarly: Boolean,
    val deferred: Int = 0,
    val unrecoverable: Int = 0
)

/**
 * Files in a directory that still wait for a re-wrap (written while the device was locked), from
 * [EncryptionManager.pendingRewrap]. Apps can use it as a quota for data received while locked.
 */
data class PendingRewrap(val files: Int, val bytes: Long)
