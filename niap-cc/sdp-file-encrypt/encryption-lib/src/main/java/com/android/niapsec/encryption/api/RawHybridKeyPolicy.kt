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

import java.security.GeneralSecurityException

/**
 * [FIA_UAU_EXT.1] Conditions under which the RAW_HYBRID long-term keys (the P-521 key-agreement
 * key and the AES-256 wrapping key) can be used.
 *
 * The policy is a separate axis from the algorithm: it is stored in the two high bits of the
 * envelope format byte (bits 5-0 identify the algorithm), and each policy has its own Keystore
 * keys, because key attributes cannot change after creation. New files use the configured policy;
 * files written under the other policy stay readable (with that policy's keys) and are moved to
 * the configured policy by the next re-wrap.
 */
sealed class RawHybridKeyPolicy {
    /**
     * Format bits `00`: the keys can be used only while the device is unlocked (UnlockedDeviceRequired).
     *
     * On Android 15 and higher this works with or without a secure lock screen (without one, the
     * device is never considered locked), and the keys are kept when the lock screen is removed or
     * set. On Android 12 to 14, because of platform bugs fixed in Android 15, the keys cannot be
     * created without a secure lock screen, and removing the lock screen deletes them.
     */
    data object UnlockedDeviceRequired : RawHybridKeyPolicy()

    /**
     * Format bits `01`: in addition, the keys can be used only within [timeoutSeconds] after the user
     * authenticated with the device credential or a strong biometric (unlocking the device counts).
     *
     * - Needs a secure lock screen (PIN, pattern, or password); without one, creating the keys fails.
     *   When the secure lock screen is removed, Android deletes these keys: files of this policy can
     *   no longer be read, also after a lock screen is set again (new keys are created then).
     * - The timeout applies when the keys are created. To change it, destroy the keys and start over.
     * - Writing while the authentication has expired still works: the file uses the asymmetric
     *   envelope (`0x42`) and is re-wrapped later. Reading then throws
     *   [ProtectedDataUnavailableException] with [ProtectedDataUnavailableException.Reason.AUTHENTICATION_REQUIRED]
     *   until the user authenticates again (for example with `BiometricPrompt` allowing the device credential).
     */
    data class UserAuthentication(val timeoutSeconds: Int) : RawHybridKeyPolicy() {
        init {
            require(timeoutSeconds >= 1) { "timeoutSeconds must be at least 1 (per-use authentication is not supported)" }
        }
    }
}

/**
 * Thrown when protected data cannot be read (or re-wrapped) now because its key cannot be used, so
 * that the app can tell the reasons apart: [Reason.LOCKED] (the device is locked; retry after the
 * next unlock) or [Reason.AUTHENTICATION_REQUIRED] (the key policy needs a recent user
 * authentication; let the user authenticate, then retry). The Android Keystore exception
 * (`InvalidKeyException` for a locked device, `UserNotAuthenticatedException` for a missing
 * authentication) is kept as the cause.
 */
class ProtectedDataUnavailableException(val reason: Reason, cause: Throwable? = null) : GeneralSecurityException(
    when (reason) {
        Reason.LOCKED -> "Protected data is unavailable while the device is locked"
        Reason.AUTHENTICATION_REQUIRED -> "Protected data needs a recent user authentication"
    },
    cause
) {
    enum class Reason { LOCKED, AUTHENTICATION_REQUIRED }
}

/**
 * Thrown when a file cannot be decrypted because the key it was encrypted with no longer exists on
 * this device: for example, Android deletes the keys of [RawHybridKeyPolicy.UserAuthentication] when
 * the secure lock screen is removed (on Android 12 to 14 also the keys of
 * [RawHybridKeyPolicy.UnlockedDeviceRequired]), and keys created afterwards are different keys. The
 * file can never be decrypted on this device.
 *
 * The decision uses the key identifier in the envelope header, which cannot be authenticated without
 * the key: a file whose header was modified can also be reported this way. Apps should ask the user
 * before deleting such files.
 */
class ProtectedDataKeyLostException(message: String, cause: Throwable? = null) : GeneralSecurityException(message, cause)

