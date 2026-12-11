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

/**
 * The RawHybrid envelope format byte (the first byte after the provider header):
 *
 * | Bits | Meaning | Values |
 * |------|---------|--------|
 * | 7-6  | key policy | `00` UnlockedDeviceRequired, `01` + user authentication (timeout), `10` reserved, `11` extension marker |
 * | 5-0  | algorithm suite | `0x02` ECDH P-521 + HKDF-SHA-512 + AES-256-GCM, `0x03` Keystore AES-256-GCM, `0x04`-`0x3E` future, `0x3F` extension marker; `0x00`, `0x01` unused |
 *
 * Examples: `0x02`, `0x03` (policy `00`, all files written before key policies existed), `0x42`, `0x43`.
 * The whole byte is part of the AAD of the DEK wrap, so changing the policy bits makes the file unreadable.
 * Reserved values and extension markers are rejected until they are defined.
 */
internal object RawHybridFormat {
    const val SUITE_ASYMMETRIC = 0x02
    const val SUITE_SYMMETRIC = 0x03
    const val SUITE_EXTENSION = 0x3F

    const val POLICY_UDR = 0
    const val POLICY_USER_AUTH = 1
    const val POLICY_RESERVED = 2
    const val POLICY_EXTENSION = 3

    fun compose(suite: Int, policy: Int): Byte {
        require(suite in 0..0x3F && policy in 0..3)
        return ((policy shl 6) or suite).toByte()
    }

    fun suiteOf(format: Byte): Int = format.toInt() and 0x3F

    fun policyOf(format: Byte): Int = (format.toInt() ushr 6) and 0x03

    /** True for the combinations this version reads and writes. */
    fun isKnown(format: Byte): Boolean =
        suiteOf(format) in SUITE_ASYMMETRIC..SUITE_SYMMETRIC && policyOf(format) in POLICY_UDR..POLICY_USER_AUTH

    fun name(format: Byte): String {
        val hex = "0x%02x".format(format.toInt() and 0xFF)
        if (!isKnown(format)) return "UNSUPPORTED($hex)"
        val suite = if (suiteOf(format) == SUITE_ASYMMETRIC) "ASYMMETRIC (ECDH P-521)" else "SYMMETRIC (Keystore AES-GCM)"
        val policy = if (policyOf(format) == POLICY_UDR) "" else ", user authentication"
        return "$hex $suite$policy"
    }
}
