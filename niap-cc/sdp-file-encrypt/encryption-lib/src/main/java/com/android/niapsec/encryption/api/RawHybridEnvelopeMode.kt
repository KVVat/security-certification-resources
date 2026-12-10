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

/**
 * How [KeyProviderType.RAW_HYBRID] protects data written while the device is unlocked, and what
 * happens to data received while it was locked.
 *
 * Both modes write the asymmetric envelope `0x02` (ECDH P-521, needs only the cached public key)
 * while the device is locked or before the first unlock.
 */
enum class RawHybridEnvelopeMode {
    /**
     * FDP_DAR_EXT.2.4 (default): while unlocked, files are written in the symmetric envelope
     * `0x03`. After unlock, `0x02` files are re-wrapped to `0x03` (sweep, explicit re-wrap, or the
     * first read). The `0x03` DEK is wrapped and unwrapped by an AES-256-GCM key in Android
     * Keystore, so the DEK passes through keystore2 and the KeyMint HAL. Until the OS zeroizes those
     * buffers, leftover DEKs are possible there, even with the library's residue flush.
     */
    SYMMETRIC_AFTER_UNLOCK,

    /**
     * ECDH only: every file is written in the asymmetric envelope `0x02`, also while unlocked, and
     * nothing is re-wrapped. Keystore only computes the ECDH shared secret when a file is read, and
     * that residue is overwritten by the library's flush. This mode does not perform the symmetric
     * re-encryption of FDP_DAR_EXT.2.4. The data stays bound to the UnlockedDeviceRequired private
     * key (like iOS Class B).
     */
    ECDH_ONLY
}
