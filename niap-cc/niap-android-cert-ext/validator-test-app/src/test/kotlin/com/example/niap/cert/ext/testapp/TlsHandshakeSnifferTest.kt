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

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.Socket
import javax.net.ssl.SSLSocketFactory
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

class TlsHandshakeSnifferTest {

    @Test
    fun tls13FullHandshakeIsNotResumed() {
        val sniffer = TlsHandshakeSniffer()
        val compatSid = ByteArray(32) { (it + 1).toByte() }
        sniffer.feedOut(tlsRecord(0x16, clientHello(sessionId = compatSid)))
        sniffer.feedIn(
            tlsRecord(
                0x16,
                serverHello(
                    legacyVersion = 0x0303,
                    sessionId = compatSid, // TLS 1.3 middlebox compat echo must NOT count
                    cipherSuite = 0x1301,
                    extensions = listOf(
                        extSupportedVersions(0x0304),
                        ext(0x0033, ByteArray(36) { 0x55 }) // key_share
                    )
                )
            )
        )

        val res = sniffer.result()
        assertEquals(ResumptionStatus.NOT_RESUMED, res.status)
        assertEquals(ResumptionMethod.NONE, res.method)
        assertEquals(0x0304, res.selectedVersion)
        assertEquals(0x1301, res.cipherSuite)
        assertTrue(sniffer.isOutboundDone)
        assertTrue(sniffer.isInboundDone)
    }

    @Test
    fun tls13ResumedHandshakeWithPskExtension() {
        val sniffer = TlsHandshakeSniffer()
        val compatSid = ByteArray(32) { (0xA0 + it).toByte() }
        sniffer.feedOut(tlsRecord(0x16, clientHello(sessionId = compatSid)))
        sniffer.feedIn(
            tlsRecord(
                0x16,
                serverHello(
                    legacyVersion = 0x0303,
                    sessionId = compatSid,
                    cipherSuite = 0x1302,
                    extensions = listOf(
                        extSupportedVersions(0x0304),
                        ext(0x0029, byteArrayOf(0x00, 0x00)) // pre_shared_key selected_identity=0
                    )
                )
            )
        )

        val res = sniffer.result()
        assertEquals(ResumptionStatus.RESUMED, res.status)
        assertEquals(ResumptionMethod.PSK, res.method)
        assertEquals(0x0304, res.selectedVersion)
        assertEquals(0x1302, res.cipherSuite)
        assertTrue(TlsHandshakeSniffer.EXT_PRE_SHARED_KEY in res.extensionTypes)
    }

    @Test
    fun tls13HelloRetryRequestFollowedByCcsAndResumedServerHello() {
        val sniffer = TlsHandshakeSniffer()
        val compatSid = ByteArray(32) { 0x22 }
        val hrr = serverHello(
            legacyVersion = 0x0303,
            random = TlsHandshakeSniffer.HRR_RANDOM,
            sessionId = compatSid,
            cipherSuite = 0x1301,
            extensions = listOf(
                extSupportedVersions(0x0304),
                ext(0x0033, byteArrayOf(0x00, 0x1D)) // key_share selected_group=x25519
            )
        )
        val realSh = serverHello(
            legacyVersion = 0x0303,
            sessionId = compatSid,
            cipherSuite = 0x1301,
            extensions = listOf(
                extSupportedVersions(0x0304),
                ext(0x0029, byteArrayOf(0x00, 0x00))
            )
        )

        sniffer.feedOut(tlsRecord(0x16, clientHello(sessionId = compatSid)))
        // Second ClientHello after HRR should be ignored (pass-through)
        sniffer.feedOut(tlsRecord(0x16, clientHello(sessionId = ByteArray(32) { 0x99.toByte() })))

        val inbound = concat(
            tlsRecord(0x16, hrr),
            tlsRecord(0x14, byteArrayOf(0x01)), // middlebox compat ChangeCipherSpec
            tlsRecord(0x16, realSh)
        )
        sniffer.feedIn(inbound)

        val res = sniffer.result()
        assertEquals(ResumptionStatus.RESUMED, res.status)
        assertEquals(ResumptionMethod.PSK, res.method)
        assertTrue(sniffer.isInboundDone)
    }

    @Test
    fun tls13HelloRetryRequestFollowedByFullServerHello() {
        val sniffer = TlsHandshakeSniffer()
        val hrr = serverHello(
            legacyVersion = 0x0303,
            random = TlsHandshakeSniffer.HRR_RANDOM,
            sessionId = ByteArray(0),
            cipherSuite = 0x1301,
            extensions = listOf(extSupportedVersions(0x0304))
        )
        val realSh = serverHello(
            legacyVersion = 0x0303,
            sessionId = ByteArray(0),
            cipherSuite = 0x1301,
            extensions = listOf(extSupportedVersions(0x0304))
        )

        sniffer.feedOut(tlsRecord(0x16, clientHello(sessionId = ByteArray(0))))
        sniffer.feedIn(concat(tlsRecord(0x16, hrr), tlsRecord(0x16, realSh)))

        val res = sniffer.result()
        assertEquals(ResumptionStatus.NOT_RESUMED, res.status)
        assertEquals(ResumptionMethod.NONE, res.method)
    }

    @Test
    fun tls12FullHandshakeWithNewSessionIdIsNotResumed() {
        val sniffer = TlsHandshakeSniffer()
        val clientSid = ByteArray(32) { 0x11 }
        val serverSid = ByteArray(32) { 0x22 }
        sniffer.feedOut(tlsRecord(0x16, clientHello(sessionId = clientSid)))
        sniffer.feedIn(
            tlsRecord(
                0x16,
                serverHello(
                    legacyVersion = 0x0303,
                    sessionId = serverSid,
                    cipherSuite = 0xC02B,
                    extensions = listOf(ext(0x0017, ByteArray(0))) // EMS
                )
            )
        )

        val res = sniffer.result()
        assertEquals(ResumptionStatus.NOT_RESUMED, res.status)
        assertEquals(ResumptionMethod.NONE, res.method)
        assertEquals(0x0303, res.selectedVersion)
        assertEquals(0xC02B, res.cipherSuite)
    }

    @Test
    fun tls12FullHandshakeWithEmptyClientSessionIdIsNotResumed() {
        val sniffer = TlsHandshakeSniffer()
        val serverSid = ByteArray(32) { 0x33 }
        sniffer.feedOut(tlsRecord(0x16, clientHello(sessionId = ByteArray(0))))
        sniffer.feedIn(
            tlsRecord(
                0x16,
                serverHello(
                    legacyVersion = 0x0303,
                    sessionId = serverSid,
                    cipherSuite = 0xC02B
                )
            )
        )

        val res = sniffer.result()
        assertEquals(ResumptionStatus.NOT_RESUMED, res.status)
        assertEquals(ResumptionMethod.NONE, res.method)
    }

    @Test
    fun tls12ResumedHandshakeWithEchoedSessionId() {
        val sniffer = TlsHandshakeSniffer()
        val sid = ByteArray(32) { (it * 3).toByte() }
        sniffer.feedOut(tlsRecord(0x16, clientHello(sessionId = sid)))
        sniffer.feedIn(
            tlsRecord(
                0x16,
                serverHello(
                    legacyVersion = 0x0303,
                    sessionId = sid,
                    cipherSuite = 0xC02C,
                    extensions = listOf(ext(0x0017, ByteArray(0)))
                )
            )
        )

        val res = sniffer.result()
        assertEquals(ResumptionStatus.RESUMED, res.status)
        assertEquals(ResumptionMethod.SESSION_ID, res.method)
        assertEquals(0x0303, res.selectedVersion)
        assertEquals(0xC02C, res.cipherSuite)
    }

    @Test
    fun tls13CompatSessionIdEchoWithoutPskIsNotCountedAsResumed() {
        val sniffer = TlsHandshakeSniffer()
        val sid = ByteArray(32) { 0x77 }
        sniffer.feedOut(tlsRecord(0x16, clientHello(sessionId = sid)))
        sniffer.feedIn(
            tlsRecord(
                0x16,
                serverHello(
                    legacyVersion = 0x0303,
                    sessionId = sid,
                    cipherSuite = 0x1301,
                    extensions = listOf(extSupportedVersions(0x0304))
                )
            )
        )

        val res = sniffer.result()
        assertEquals(ResumptionStatus.NOT_RESUMED, res.status)
        assertEquals(ResumptionMethod.NONE, res.method)
    }

    @Test
    fun byteAtATimeFeedingWorksForBothDirections() {
        val sniffer = TlsHandshakeSniffer()
        val sid = ByteArray(32) { (it + 0x10).toByte() }
        val outWire = tlsRecord(0x16, clientHello(sessionId = sid))
        val inWire = tlsRecord(
            0x16,
            serverHello(
                legacyVersion = 0x0303,
                sessionId = sid,
                cipherSuite = 0xC02B,
                extensions = listOf(ext(0x0017, ByteArray(0)))
            )
        )

        for (b in outWire) {
            sniffer.onOutboundByte(b.toInt() and 0xFF)
        }
        for (b in inWire) {
            sniffer.onInboundByte(b.toInt() and 0xFF)
        }

        val res = sniffer.result()
        assertEquals(ResumptionStatus.RESUMED, res.status)
        assertEquals(ResumptionMethod.SESSION_ID, res.method)
    }

    @Test
    fun serverHelloSplitAcrossTwoRecordsAndFollowedByAnotherMessage() {
        val sniffer = TlsHandshakeSniffer()
        val sh = serverHello(
            legacyVersion = 0x0303,
            sessionId = ByteArray(32) { 0x44 },
            cipherSuite = 0x1301,
            extensions = listOf(
                extSupportedVersions(0x0304),
                ext(0x0029, byteArrayOf(0x00, 0x00))
            )
        )
        val splitPoint = 20
        val trailingMsg = handshakeMsg(0x0B, ByteArray(16) { 0x01 }) // dummy Certificate message
        val rec1 = tlsRecord(0x16, sh.copyOfRange(0, splitPoint))
        val rec2 = tlsRecord(0x16, concat(sh.copyOfRange(splitPoint, sh.size), trailingMsg))

        sniffer.feedOut(tlsRecord(0x16, clientHello(sessionId = ByteArray(32) { 0x44 })))
        sniffer.feedIn(rec1)
        assertEquals(ResumptionStatus.UNKNOWN, sniffer.result().status)
        sniffer.feedIn(rec2)

        val res = sniffer.result()
        assertEquals(ResumptionStatus.RESUMED, res.status)
        assertEquals(ResumptionMethod.PSK, res.method)
        assertTrue(sniffer.isInboundDone)
    }

    @Test
    fun alertFirstRecordYieldsUnknown() {
        val sniffer = TlsHandshakeSniffer()
        sniffer.feedOut(tlsRecord(0x16, clientHello(sessionId = ByteArray(0))))
        sniffer.feedIn(tlsRecord(0x15, byteArrayOf(0x02, 0x28))) // fatal handshake_failure

        val res = sniffer.result()
        assertEquals(ResumptionStatus.UNKNOWN, res.status)
        assertEquals(ResumptionMethod.UNKNOWN, res.method)
        assertTrue(sniffer.isInboundDone)
    }

    @Test
    fun garbageInputYieldsUnknownWithoutExceptions() {
        val sniffer = TlsHandshakeSniffer()
        val garbage = ByteArray(256) { (it * 37 + 13).toByte() }
        sniffer.feedOut(garbage)
        sniffer.feedIn(garbage)

        val res = sniffer.result()
        assertEquals(ResumptionStatus.UNKNOWN, res.status)
        assertEquals(ResumptionMethod.UNKNOWN, res.method)
        assertTrue(sniffer.isOutboundDone)
        assertTrue(sniffer.isInboundDone)
    }

    @Test
    fun oversizedHandshakeStopsBufferingAndYieldsUnknown() {
        val sniffer = TlsHandshakeSniffer()
        // Valid handshake record header claiming a huge ServerHello beyond MAX_INSPECT_BYTES
        val bigHeader = byteArrayOf(0x02, 0x02, 0x00, 0x00) // ServerHello, len = 131072
        sniffer.feedIn(tlsRecord(0x16, bigHeader + ByteArray(100)))
        assertEquals(ResumptionStatus.UNKNOWN, sniffer.result().status)
        assertTrue(sniffer.isInboundDone)
    }

    @Test
    fun sniffingSocketAndFactoryTeeBytesWithoutAlteringStreams() {
        val sid = ByteArray(32) { 0x5A }
        val outWire = tlsRecord(0x16, clientHello(sessionId = sid))
        val inWire = tlsRecord(
            0x16,
            serverHello(
                legacyVersion = 0x0303,
                sessionId = sid,
                cipherSuite = 0x1301,
                extensions = listOf(
                    extSupportedVersions(0x0304),
                    ext(0x0029, byteArrayOf(0x00, 0x00))
                )
            )
        )

        val capturedOut = ByteArrayOutputStream()
        val rawSocket = object : Socket() {
            private val inStream = ByteArrayInputStream(inWire)
            override fun getInputStream(): InputStream = inStream
            override fun getOutputStream(): OutputStream = capturedOut
        }

        var capturedSniffer: TlsHandshakeSniffer? = null
        var delegateSawWrappedSocket = false
        val fakeDelegate = object : SSLSocketFactory() {
            override fun getDefaultCipherSuites(): Array<String> = emptyArray()
            override fun getSupportedCipherSuites(): Array<String> = emptyArray()
            override fun createSocket(s: Socket?, host: String?, port: Int, autoClose: Boolean): Socket {
                delegateSawWrappedSocket = s is ResumptionSniffingSocket
                return s!!
            }
            override fun createSocket(host: String?, port: Int): Socket = throw UnsupportedOperationException()
            override fun createSocket(host: String?, port: Int, localHost: InetAddress?, localPort: Int): Socket =
                throw UnsupportedOperationException()
            override fun createSocket(host: InetAddress?, port: Int): Socket = throw UnsupportedOperationException()
            override fun createSocket(address: InetAddress?, port: Int, localAddress: InetAddress?, localPort: Int): Socket =
                throw UnsupportedOperationException()
        }

        val factory = ResumptionSniffingSSLSocketFactory(fakeDelegate) { capturedSniffer = it }
        val sock = factory.createSocket(rawSocket, "localhost", 19443, true)
        assertTrue(delegateSawWrappedSocket)
        assertNotNull(capturedSniffer)

        sock.getOutputStream().write(outWire)
        val readBack = sock.getInputStream().readBytes()

        assertArrayEquals(outWire, capturedOut.toByteArray())
        assertArrayEquals(inWire, readBack)
        assertEquals(ResumptionStatus.RESUMED, capturedSniffer!!.result().status)
        assertEquals(ResumptionMethod.PSK, capturedSniffer!!.result().method)
    }

    // -------------------------------------------------------------------------
    // TLS wire-format builders for test fixtures
    // -------------------------------------------------------------------------

    private fun TlsHandshakeSniffer.feedOut(bytes: ByteArray) = onOutbound(bytes, 0, bytes.size)
    private fun TlsHandshakeSniffer.feedIn(bytes: ByteArray) = onInbound(bytes, 0, bytes.size)

    private fun tlsRecord(contentType: Int, payload: ByteArray): ByteArray {
        val out = ByteArrayOutputStream(5 + payload.size)
        out.write(contentType)
        out.write(0x03)
        out.write(0x03)
        out.write((payload.size ushr 8) and 0xFF)
        out.write(payload.size and 0xFF)
        out.write(payload)
        return out.toByteArray()
    }

    private fun handshakeMsg(type: Int, body: ByteArray): ByteArray {
        val out = ByteArrayOutputStream(4 + body.size)
        out.write(type)
        out.write((body.size ushr 16) and 0xFF)
        out.write((body.size ushr 8) and 0xFF)
        out.write(body.size and 0xFF)
        out.write(body)
        return out.toByteArray()
    }

    private fun clientHello(sessionId: ByteArray): ByteArray {
        val body = ByteArrayOutputStream()
        body.write(0x03); body.write(0x03) // legacy_version = TLS 1.2
        body.write(ByteArray(32) { 0x01 }) // random
        body.write(sessionId.size)
        body.write(sessionId)
        body.write(0x00); body.write(0x02) // cipher_suites len
        body.write(0x13); body.write(0x01) // TLS_AES_128_GCM_SHA256
        body.write(0x01); body.write(0x00) // compression_methods
        return handshakeMsg(0x01, body.toByteArray())
    }

    private fun serverHello(
        legacyVersion: Int,
        sessionId: ByteArray,
        cipherSuite: Int,
        random: ByteArray = ByteArray(32) { 0x02 },
        extensions: List<ByteArray> = emptyList()
    ): ByteArray {
        val body = ByteArrayOutputStream()
        body.write((legacyVersion ushr 8) and 0xFF)
        body.write(legacyVersion and 0xFF)
        body.write(random)
        body.write(sessionId.size)
        body.write(sessionId)
        body.write((cipherSuite ushr 8) and 0xFF)
        body.write(cipherSuite and 0xFF)
        body.write(0x00) // compression_method
        if (extensions.isNotEmpty()) {
            val extBuf = ByteArrayOutputStream()
            extensions.forEach { extBuf.write(it) }
            val extBytes = extBuf.toByteArray()
            body.write((extBytes.size ushr 8) and 0xFF)
            body.write(extBytes.size and 0xFF)
            body.write(extBytes)
        }
        return handshakeMsg(0x02, body.toByteArray())
    }

    private fun extSupportedVersions(version: Int): ByteArray =
        ext(0x002B, byteArrayOf(((version ushr 8) and 0xFF).toByte(), (version and 0xFF).toByte()))

    private fun ext(type: Int, data: ByteArray): ByteArray {
        val out = ByteArrayOutputStream(4 + data.size)
        out.write((type ushr 8) and 0xFF)
        out.write(type and 0xFF)
        out.write((data.size ushr 8) and 0xFF)
        out.write(data.size and 0xFF)
        out.write(data)
        return out.toByteArray()
    }

    private fun concat(vararg arrays: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        arrays.forEach { out.write(it) }
        return out.toByteArray()
    }
}
