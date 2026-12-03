/*
 * Copyright 2026 The Android Open Source Project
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

package com.example.niap.cert.ext.testapp

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.cert.CertificateException
import javax.net.ssl.SSLHandshakeException

class ValidatorTestConfigTest {

    @Test
    fun presetsContainExpectedLocalAndPublicTargets() {
        val urls = ValidatorTestConfig.TARGET_PRESETS.map { it.url }
        assertTrue(urls.contains("https://localhost:9443/"))
        assertTrue(urls.contains("https://localhost:8443/.well-known/est/cacerts"))
        assertTrue(urls.contains("https://localhost:8081/protected/"))
        assertTrue(urls.contains("https://csrc.nist.gov"))
        assertTrue(urls.contains("https://www.whitehouse.gov"))
        assertTrue(urls.contains("https://www.google.com"))
        assertTrue(urls.contains("https://www.wikipedia.org"))
        assertTrue(urls.contains("https://example.com"))

        // Public presets explain OCSP/NIAP expectations
        val publicPresets = ValidatorTestConfig.TARGET_PRESETS.filter {
            it.url.startsWith("https://") && !it.url.contains("localhost")
        }
        assertTrue(publicPresets.isNotEmpty())
        publicPresets.forEach { preset ->
            assertTrue(preset.note.contains("OCSP"))
        }

        // Local repro preset documents adb reverse
        val reproPreset = ValidatorTestConfig.TARGET_PRESETS.first { it.url == "https://localhost:9443/" }
        assertTrue(reproPreset.note.contains("adb reverse tcp:9443 tcp:9443"))
    }

    @Test
    fun parseRepeatCountClampsAndHandlesInvalidInput() {
        assertEquals(1, ValidatorTestConfig.parseRepeatCount(null))
        assertEquals(1, ValidatorTestConfig.parseRepeatCount(""))
        assertEquals(1, ValidatorTestConfig.parseRepeatCount("abc"))
        assertEquals(1, ValidatorTestConfig.parseRepeatCount("0"))
        assertEquals(1, ValidatorTestConfig.parseRepeatCount("-5"))
        assertEquals(3, ValidatorTestConfig.parseRepeatCount(" 3 "))
        assertEquals(TestRequestConfig.MAX_REPEAT, ValidatorTestConfig.parseRepeatCount("9999"))
    }

    @Test
    fun normalizeTypeHandlesHttpAndOkHttp() {
        assertEquals("http", ValidatorTestConfig.normalizeType(null))
        assertEquals("http", ValidatorTestConfig.normalizeType("http"))
        assertEquals("http", ValidatorTestConfig.normalizeType("unknown"))
        assertEquals("okhttp3", ValidatorTestConfig.normalizeType("okhttp3"))
        assertEquals("okhttp3", ValidatorTestConfig.normalizeType("OKHTTP3"))
    }

    @Test
    fun buildWorkDataWithBase64Extras() {
        val data = ValidatorTestConfig.buildWorkData(
            TestRequestConfig(
                url = "  https://localhost:9443/  ",
                type = "okhttp3",
                repeat = 2,
                forceTls12Wire = true,
                caB64 = "Q0E=",
                clientP12B64 = "UDEy",
                clientP12Pass = "secret"
            )
        )

        assertEquals("https://localhost:9443/", data.getString(ValidatorTestConfig.KEY_URL))
        assertEquals("okhttp3", data.getString(ValidatorTestConfig.KEY_TYPE))
        assertEquals(2, data.getInt(ValidatorTestConfig.KEY_REPEAT, -1))
        assertTrue(data.getBoolean(ValidatorTestConfig.KEY_FORCE_TLS12_WIRE, false))
        assertEquals("Q0E=", data.getString(ValidatorTestConfig.KEY_CA_B64))
        assertNull(data.getString(ValidatorTestConfig.KEY_CA_PATH))
        assertEquals("UDEy", data.getString(ValidatorTestConfig.KEY_CLIENT_P12_B64))
        assertNull(data.getString(ValidatorTestConfig.KEY_CLIENT_P12_PATH))
        assertEquals("secret", data.getString(ValidatorTestConfig.KEY_CLIENT_P12_PASS))
    }

    @Test
    fun buildWorkDataWithImportedFilePaths() {
        val data = ValidatorTestConfig.buildWorkData(
            TestRequestConfig(
                url = "https://localhost:8081/protected/",
                type = "http",
                repeat = 1,
                forceTls12Wire = false,
                caPath = "/data/user/0/pkg/files/imported_ca.bin",
                clientP12Path = "/data/user/0/pkg/files/imported_client.p12",
                clientP12Pass = "changeit"
            )
        )

        assertEquals("https://localhost:8081/protected/", data.getString(ValidatorTestConfig.KEY_URL))
        assertEquals("http", data.getString(ValidatorTestConfig.KEY_TYPE))
        assertEquals(1, data.getInt(ValidatorTestConfig.KEY_REPEAT, -1))
        assertFalse(data.getBoolean(ValidatorTestConfig.KEY_FORCE_TLS12_WIRE, true))
        assertNull(data.getString(ValidatorTestConfig.KEY_CA_B64))
        assertEquals("/data/user/0/pkg/files/imported_ca.bin", data.getString(ValidatorTestConfig.KEY_CA_PATH))
        assertNull(data.getString(ValidatorTestConfig.KEY_CLIENT_P12_B64))
        assertEquals("/data/user/0/pkg/files/imported_client.p12", data.getString(ValidatorTestConfig.KEY_CLIENT_P12_PATH))
        assertEquals("changeit", data.getString(ValidatorTestConfig.KEY_CLIENT_P12_PASS))
    }

    @Test
    fun formatCapabilitySummaryReflectsApiAndOverrideState() {
        val api37 = ValidatorTestConfig.formatCapabilitySummary(
            sdkInt = 37,
            isPublicStapleApiAvailable = true,
            isForceTls12WireEnabled = false
        )
        assertTrue(api37.contains("37"))
        assertTrue(api37.contains("TLS 1.2 + TLS 1.3"))

        val api36 = ValidatorTestConfig.formatCapabilitySummary(
            sdkInt = 36,
            isPublicStapleApiAvailable = false,
            isForceTls12WireEnabled = false
        )
        assertTrue(api36.contains("36"))
        assertTrue(api36.contains("TLS 1.2 only"))

        val forced = ValidatorTestConfig.formatCapabilitySummary(
            sdkInt = 37,
            isPublicStapleApiAvailable = false,
            isForceTls12WireEnabled = true
        )
        assertTrue(forced.contains("wire-capture test hook"))
    }

    @Test
    fun formatExceptionMessageIncludesRootCauseWhenDistinct() {
        val root = CertificateException("Revocation status unavailable: missing OCSP staple")
        val outer = SSLHandshakeException("Handshake failed").apply { initCause(root) }
        val formatted = ValidatorTestConfig.formatExceptionMessage(outer)
        assertTrue(formatted.contains("SSLHandshakeException: Handshake failed"))
        assertTrue(formatted.contains("Caused by: CertificateException: Revocation status unavailable"))
    }

    @Test
    fun formatUiRequestSummaryIncludesAllFields() {
        val line = ValidatorTestConfig.formatUiRequestSummary(
            index = 2,
            total = 2,
            responseCode = 200,
            protocol = "TLSv1.2",
            cipher = "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
            sessionIdHex = "aabbcc",
            resumed = true
        )
        assertTrue(line.contains("[2/2] HTTP 200"))
        assertTrue(line.contains("protocol=TLSv1.2"))
        assertTrue(line.contains("cipher=TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"))
        assertTrue(line.contains("sessionId=aabbcc"))
        assertTrue(line.contains("resumed=true"))
    }
}
