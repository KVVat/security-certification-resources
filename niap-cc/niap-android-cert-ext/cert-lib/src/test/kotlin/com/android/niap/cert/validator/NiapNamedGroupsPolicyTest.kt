/*
 * Copyright 2026 Google LLC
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

package com.android.niap.cert.validator

import javax.net.ssl.HandshakeCompletedListener
import javax.net.ssl.SSLException
import javax.net.ssl.SSLParameters
import javax.net.ssl.SSLSession
import javax.net.ssl.SSLSocket
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

/**
 * Supported-groups restriction ([NiapTlsPolicy.applyNamedGroups]). The JVM test runtime (JDK 20+)
 * exposes `SSLParameters.setNamedGroups()`, like Android API 37+. Device behavior (Conscrypt) is
 * verified separately with tools/tls-lab-repro.
 */
class NiapNamedGroupsPolicyTest {

    @After
    fun tearDown() {
        NiapTlsPolicy.resetCapabilityStateForTesting()
    }

    /** Keeps the SSLParameters object it is given, like a platform that honors named groups. */
    private open class FakeSSLSocket : SSLSocket() {
        var params: SSLParameters =
            SSLParameters(arrayOf("TLS_AES_128_GCM_SHA256"), arrayOf("TLSv1.3", "TLSv1.2"))
        var setCalls = 0

        override fun getSSLParameters(): SSLParameters = params
        override fun setSSLParameters(p: SSLParameters) {
            setCalls++
            params = p
        }

        override fun getSupportedCipherSuites(): Array<String> = params.cipherSuites
        override fun getEnabledCipherSuites(): Array<String> = params.cipherSuites
        override fun setEnabledCipherSuites(suites: Array<String>) {
            params.cipherSuites = suites
        }
        override fun getSupportedProtocols(): Array<String> = params.protocols
        override fun getEnabledProtocols(): Array<String> = params.protocols
        override fun setEnabledProtocols(protocols: Array<String>) {
            params.protocols = protocols
        }
        override fun getSession(): SSLSession = throw UnsupportedOperationException()
        override fun addHandshakeCompletedListener(listener: HandshakeCompletedListener?) {}
        override fun removeHandshakeCompletedListener(listener: HandshakeCompletedListener?) {}
        override fun startHandshake() {}
        override fun setUseClientMode(mode: Boolean) {}
        override fun getUseClientMode(): Boolean = true
        override fun setNeedClientAuth(need: Boolean) {}
        override fun getNeedClientAuth(): Boolean = false
        override fun setWantClientAuth(want: Boolean) {}
        override fun getWantClientAuth(): Boolean = false
        override fun setEnableSessionCreation(flag: Boolean) {}
        override fun getEnableSessionCreation(): Boolean = true
    }

    /** Accepts the call but drops the named groups, like a platform that ignores them. */
    private class IgnoringSSLSocket : FakeSSLSocket() {
        override fun setSSLParameters(p: SSLParameters) {
            setCalls++
            params = SSLParameters(p.cipherSuites, p.protocols)
        }
    }

    private fun namedGroupsOf(p: SSLParameters): List<Any?>? =
        (SSLParameters::class.java.getMethod("getNamedGroups").invoke(p) as Array<*>?)?.toList()

    @Test
    fun approvedNamedGroups_areP256AndP384Only() {
        assertEquals(listOf("secp256r1", "secp384r1"), NiapTlsPolicy.APPROVED_NAMED_GROUPS)
    }

    @Test
    fun applyNamedGroups_restrictsGroupsWhenApiAvailable() {
        assertTrue(
            "test runtime must expose SSLParameters.setNamedGroups() (JDK 20+)",
            NiapTlsPolicy.isNamedGroupsApiAvailable
        )
        val socket = FakeSSLSocket()

        NiapTlsPolicy.applyNamedGroups(socket)

        assertEquals(listOf("secp256r1", "secp384r1"), namedGroupsOf(socket.params))
        assertEquals(1, socket.setCalls)
        // Protocols and cipher suites are preserved.
        assertEquals(listOf("TLSv1.3", "TLSv1.2"), socket.params.protocols.toList())
        assertEquals(listOf("TLS_AES_128_GCM_SHA256"), socket.params.cipherSuites.toList())
    }

    @Test
    fun applyNamedGroups_failsClosedWhenPlatformIgnoresGroups() {
        val socket = IgnoringSSLSocket()
        try {
            NiapTlsPolicy.applyNamedGroups(socket)
            fail("expected SSLException")
        } catch (e: SSLException) {
            assertTrue(e.message, e.message!!.contains("did not apply the supported-groups restriction"))
        }
    }

    @Test
    fun applyNamedGroups_isNoOpWhenApiUnavailable() {
        NiapTlsPolicy.overrideNamedGroupsApiAvailable = false
        val socket = FakeSSLSocket()

        NiapTlsPolicy.applyNamedGroups(socket)

        assertEquals(0, socket.setCalls)
        assertNull(namedGroupsOf(socket.params))
    }
}
