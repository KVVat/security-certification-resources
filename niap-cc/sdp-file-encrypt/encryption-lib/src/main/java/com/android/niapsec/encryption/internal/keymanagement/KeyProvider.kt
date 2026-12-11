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
package com.android.niapsec.encryption.internal.keymanagement

import com.google.crypto.tink.Aead
import com.google.crypto.tink.StreamingAead
import java.io.InputStream
import java.io.OutputStream

/**
 * A common interface for key providers, allowing different underlying key management
 * strategies (hardware-backed, software-only, etc.) to be used interchangeably.
 */
interface KeyProvider {
    /**
     * Retrieves the AEAD primitive for performing cryptographic operations.
     */
    fun getAead(): Aead

    /**
     * Retrieves the StreamingAead primitive for performing streaming cryptographic operations.
     * Returns null if streaming is not supported by this provider.
     */
    fun getStreamingAead(): StreamingAead? = null

    fun getUnlockDeviceRequired(): Boolean

    //new methods for rewrapping with UDR symmetric keys
    fun rewrapKeyToSymmetricUdr(encryptedDek: ByteArray): ByteArray

    /**
     * [FDP_DAR_EXT.2.4] Streaming re-wrap of one file envelope, used for files so that memory use
     * does not depend on the file size. [input] is positioned right after the provider header.
     * The provider reads only the envelope header from [input], writes the new (symmetric) envelope
     * header to [output] and returns true; the content that follows stays unread in [input] and the
     * caller copies it unchanged. Returns false, without reading or writing anything, if the
     * provider does not support this (default); the caller then uses [rewrapKeyToSymmetricUdr].
     * Called only for envelopes for which [needsRewrap] is true.
     */
    fun rewrapEnvelopeHeader(input: InputStream, output: OutputStream): Boolean = false

    fun isSymmetricallyWrapped(encryptedDek: ByteArray): Boolean

    /**
     * [FDP_DAR_EXT.2.4] Re-wrap on read: returns true if a file whose envelope starts with
     * [formatByte] (the first byte after the provider header) should be re-wrapped to the
     * provider's unlocked-only symmetric format before it is read. This is the case for data
     * received while the device was locked, when it is opened after unlock. Providers that do not
     * support re-wrapping return false (default).
     */
    fun shouldRewrapOnRead(formatByte: Byte): Boolean = false

    /**
     * Returns true if a file whose envelope starts with [formatByte] still has to be re-wrapped to
     * the provider's symmetric format (used by sweeps and explicit re-wraps). Default: false.
     */
    fun needsRewrap(formatByte: Byte): Boolean = false

    /**
     * Destroys all cryptographic material associated with this provider.
     */
    fun destroy()
}

