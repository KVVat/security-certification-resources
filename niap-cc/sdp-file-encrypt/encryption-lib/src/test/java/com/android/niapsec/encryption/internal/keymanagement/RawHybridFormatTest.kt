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

import com.android.niapsec.encryption.api.RawHybridKeyPolicy
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** The RawHybrid format byte: bits 7-6 key policy, bits 5-0 algorithm suite. */
class RawHybridFormatTest {

    private fun b(value: Int): Byte = value.toByte()

    @Test
    fun compose_placesPolicyInTheTopTwoBits() {
        assertEquals(b(0x02), RawHybridFormat.compose(RawHybridFormat.SUITE_ASYMMETRIC, RawHybridFormat.POLICY_UDR))
        assertEquals(b(0x03), RawHybridFormat.compose(RawHybridFormat.SUITE_SYMMETRIC, RawHybridFormat.POLICY_UDR))
        assertEquals(b(0x42), RawHybridFormat.compose(RawHybridFormat.SUITE_ASYMMETRIC, RawHybridFormat.POLICY_USER_AUTH))
        assertEquals(b(0x43), RawHybridFormat.compose(RawHybridFormat.SUITE_SYMMETRIC, RawHybridFormat.POLICY_USER_AUTH))
    }

    @Test
    fun suiteAndPolicy_areParsedFromAnyByte() {
        for (value in 0..0xFF) {
            val format = b(value)
            assertEquals(value and 0x3F, RawHybridFormat.suiteOf(format))
            assertEquals(value ushr 6, RawHybridFormat.policyOf(format))
            assertEquals(format, RawHybridFormat.compose(RawHybridFormat.suiteOf(format), RawHybridFormat.policyOf(format)))
        }
    }

    @Test
    fun onlyTheFourDefinedCombinations_areKnown() {
        val known = (0..0xFF).filter { RawHybridFormat.isKnown(b(it)) }
        assertEquals(listOf(0x02, 0x03, 0x42, 0x43), known)
        // Reserved policy (10), extension markers (policy 11, suite 0x3F), unused and future suites
        for (value in listOf(0x00, 0x01, 0x04, 0x3E, 0x3F, 0x40, 0x41, 0x44, 0x7F, 0x82, 0x83, 0xC2, 0xC3, 0xFF)) {
            assertFalse("0x%02x must be rejected".format(value), RawHybridFormat.isKnown(b(value)))
        }
    }

    @Test(expected = IllegalArgumentException::class)
    fun compose_rejectsSuitesBeyondSixBits() {
        RawHybridFormat.compose(0x40, RawHybridFormat.POLICY_UDR)
    }

    @Test(expected = IllegalArgumentException::class)
    fun compose_rejectsPoliciesBeyondTwoBits() {
        RawHybridFormat.compose(RawHybridFormat.SUITE_SYMMETRIC, 4)
    }

    @Test
    fun names_showSuiteAndPolicy() {
        assertEquals("0x02 ASYMMETRIC (ECDH P-521)", RawHybridFormat.name(b(0x02)))
        assertEquals("0x03 SYMMETRIC (Keystore AES-GCM)", RawHybridFormat.name(b(0x03)))
        assertEquals("0x42 ASYMMETRIC (ECDH P-521), user authentication", RawHybridFormat.name(b(0x42)))
        assertEquals("0x43 SYMMETRIC (Keystore AES-GCM), user authentication", RawHybridFormat.name(b(0x43)))
        assertEquals("UNSUPPORTED(0x82)", RawHybridFormat.name(b(0x82)))
        assertEquals("UNSUPPORTED(0x3f)", RawHybridFormat.name(b(0x3F)))
    }

    @Test
    fun providerHelpers_classifyBySuite_forEitherPolicy() {
        for (value in listOf(0x02, 0x42)) {
            assertTrue(RawHybridKeyProvider.isLockedWriteFormat(b(value)))
            assertFalse(RawHybridKeyProvider.isUnlockedOnlyFormat(b(value)))
        }
        for (value in listOf(0x03, 0x43)) {
            assertTrue(RawHybridKeyProvider.isUnlockedOnlyFormat(b(value)))
            assertFalse(RawHybridKeyProvider.isLockedWriteFormat(b(value)))
        }
        assertFalse(RawHybridKeyProvider.isUserAuthenticationFormat(b(0x02)))
        assertFalse(RawHybridKeyProvider.isUserAuthenticationFormat(b(0x03)))
        assertTrue(RawHybridKeyProvider.isUserAuthenticationFormat(b(0x42)))
        assertTrue(RawHybridKeyProvider.isUserAuthenticationFormat(b(0x43)))
        for (value in listOf(0x82, 0x83, 0xC2, 0xC3, 0x3F, 0x04)) {
            assertFalse(RawHybridKeyProvider.isKnownFormat(b(value)))
            assertFalse(RawHybridKeyProvider.isLockedWriteFormat(b(value)))
            assertFalse(RawHybridKeyProvider.isUnlockedOnlyFormat(b(value)))
            assertFalse(RawHybridKeyProvider.isUserAuthenticationFormat(b(value)))
        }
        // The constants keep their policy-00 values.
        assertEquals(b(0x02), RawHybridKeyProvider.FORMAT_ASYMMETRIC)
        assertEquals(b(0x03), RawHybridKeyProvider.FORMAT_SYMMETRIC)
    }

    @Test(expected = IllegalArgumentException::class)
    fun userAuthenticationPolicy_needsAPositiveTimeout() {
        RawHybridKeyPolicy.UserAuthentication(0)
    }

    @Test
    fun userAuthenticationPolicy_keepsItsTimeout() {
        assertEquals(30, RawHybridKeyPolicy.UserAuthentication(30).timeoutSeconds)
    }
}
