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

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.KeyPairGenerator
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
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
        assertNull(data.getString(ValidatorTestConfig.KEY_CLIENT_KEYCHAIN_ALIAS))
    }

    @Test
    fun buildWorkDataWithKeyChainAliasOmitsPkcs12Keys() {
        val data = ValidatorTestConfig.buildWorkData(
            TestRequestConfig(
                url = "https://localhost:9448/",
                type = "okhttp3",
                clientP12B64 = "UDEy",
                clientP12Path = "/data/user/0/pkg/files/imported_client.p12",
                clientKeyChainAlias = "  niap-client-alias  "
            )
        )

        assertEquals("niap-client-alias", data.getString(ValidatorTestConfig.KEY_CLIENT_KEYCHAIN_ALIAS))
        assertNull(data.getString(ValidatorTestConfig.KEY_CLIENT_P12_B64))
        assertNull(data.getString(ValidatorTestConfig.KEY_CLIENT_P12_PATH))
        assertNull(data.getString(ValidatorTestConfig.KEY_CLIENT_P12_PASS))
    }

    @Test
    fun clientCredentialStateEnforcesMutualExclusivity() {
        val initial = ClientCredentialState()
        assertFalse(initial.hasCredential)

        val withP12 = initial.withPkcs12("/app/files/client.p12", "niap-lab-client.p12")
        assertTrue(withP12.hasCredential)
        assertEquals("/app/files/client.p12", withP12.p12Path)
        assertEquals("niap-lab-client.p12", withP12.p12Name)
        assertNull(withP12.keyChainAlias)

        val switchedToKeyChain = withP12.withKeyChainAlias("niap-keychain-client")
        assertTrue(switchedToKeyChain.hasCredential)
        assertEquals("niap-keychain-client", switchedToKeyChain.keyChainAlias)
        assertNull(switchedToKeyChain.p12Path)
        assertNull(switchedToKeyChain.p12Name)

        val switchedBackToP12 = switchedToKeyChain.withPkcs12("/app/files/other.p12", "other.p12")
        assertTrue(switchedBackToP12.hasCredential)
        assertEquals("/app/files/other.p12", switchedBackToP12.p12Path)
        assertNull(switchedBackToP12.keyChainAlias)

        val cleared = switchedToKeyChain.cleared()
        assertFalse(cleared.hasCredential)
        assertNull(cleared.p12Path)
        assertNull(cleared.p12Name)
        assertNull(cleared.keyChainAlias)
    }

    @Test
    fun keyChainX509KeyManagerReturnsConfiguredAliasKeyAndChain() {
        val kpg = KeyPairGenerator.getInstance("EC")
        kpg.initialize(256)
        val privateKey = kpg.generateKeyPair().private
        val emptyChain = emptyArray<X509Certificate>()

        val km = KeyChainX509KeyManager("client-alias", privateKey, emptyChain)
        assertArrayEquals(arrayOf("client-alias"), km.getClientAliases("EC", null))
        assertEquals("client-alias", km.chooseClientAlias(arrayOf("EC", "RSA"), null, null))
        assertEquals("client-alias", km.chooseEngineClientAlias(arrayOf("EC", "RSA"), null, null))
        assertSame(privateKey, km.getPrivateKey("client-alias"))
        assertArrayEquals(emptyChain, km.getCertificateChain("client-alias"))
        assertNull(km.getPrivateKey("other-alias"))
        assertNull(km.getCertificateChain("other-alias"))
        assertNull(km.getServerAliases("EC", null))
        assertNull(km.chooseServerAlias("EC", null, null))
        assertNull(km.chooseEngineServerAlias("EC", null, null))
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
    fun formatUiRequestSummaryIncludesAllFieldsAndResumptionModes() {
        val tls13Resumed = ValidatorTestConfig.formatUiRequestSummary(
            index = 2,
            total = 2,
            responseCode = 200,
            protocol = "TLSv1.3",
            cipher = "TLS_AES_256_GCM_SHA384",
            sessionIdHex = "",
            resumption = ResumptionResult(ResumptionStatus.RESUMED, ResumptionMethod.PSK)
        )
        assertTrue(tls13Resumed.contains("[2/2] HTTP 200"))
        assertTrue(tls13Resumed.contains("protocol=TLSv1.3"))
        assertTrue(tls13Resumed.contains("cipher=TLS_AES_256_GCM_SHA384"))
        assertTrue(tls13Resumed.contains("sessionId=(none)"))
        assertTrue(tls13Resumed.contains("resumed=true (TLS 1.3 PSK)"))

        val tls12Resumed = ValidatorTestConfig.formatUiRequestSummary(
            index = 2,
            total = 2,
            responseCode = 200,
            protocol = "TLSv1.2",
            cipher = "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
            sessionIdHex = "aabbcc",
            resumption = ResumptionResult(ResumptionStatus.RESUMED, ResumptionMethod.SESSION_ID)
        )
        assertTrue(tls12Resumed.contains("sessionId=aabbcc"))
        assertTrue(tls12Resumed.contains("resumed=true (TLS 1.2 session ID)"))

        val notResumed = ValidatorTestConfig.formatUiRequestSummary(
            index = 1,
            total = 2,
            responseCode = 200,
            protocol = "TLSv1.3",
            cipher = "TLS_AES_128_GCM_SHA256",
            sessionIdHex = "",
            resumption = ResumptionResult(ResumptionStatus.NOT_RESUMED, ResumptionMethod.NONE)
        )
        assertTrue(notResumed.contains("resumed=false"))

        val unknown = ValidatorTestConfig.formatUiRequestSummary(
            index = 1,
            total = 1,
            responseCode = 200,
            protocol = "TLSv1.3",
            cipher = "TLS_AES_128_GCM_SHA256",
            sessionIdHex = "",
            resumption = ResumptionResult(ResumptionStatus.UNKNOWN, ResumptionMethod.UNKNOWN)
        )
        assertTrue(unknown.contains("resumed=unknown"))
    }
}
