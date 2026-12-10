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

/**
 * High-level resumption verdict observed from the TLS handshake wire bytes.
 */
enum class ResumptionStatus(val logValue: String) {
    RESUMED("true"),
    NOT_RESUMED("false"),
    UNKNOWN("unknown")
}

/**
 * Resumption mechanism observed from the TLS handshake wire bytes.
 */
enum class ResumptionMethod(val logValue: String) {
    PSK("psk"),
    SESSION_ID("session_id"),
    NONE("none"),
    UNKNOWN("unknown")
}

/**
 * Parsed resumption outcome for a single TLS connection.
 */
data class ResumptionResult(
    val status: ResumptionStatus,
    val method: ResumptionMethod,
    val selectedVersion: Int? = null,
    val cipherSuite: Int? = null,
    val extensionTypes: Set<Int> = emptySet()
)

/**
 * Passive, bounded, pure-Kotlin TLS handshake sniffer that observes raw TCP
 * byte streams below the TLS layer to determine whether a connection resumed
 * a prior TLS session (TLS 1.3 PSK or TLS 1.2 session ID / ticket echo).
 *
 * Guarantees:
 * - Never alters, delays, or swallows bytes.
 * - Never throws into the caller's I/O path (parse problems yield [ResumptionStatus.UNKNOWN]).
 * - Bounds inspected bytes per direction ([MAX_INSPECT_BYTES]) and becomes a
 *   zero-overhead pass-through once the ClientHello session ID / first real
 *   ServerHello has been parsed or the bound is reached.
 */
class TlsHandshakeSniffer {

    private data class ServerHelloInfo(
        val selectedVersion: Int,
        val cipherSuite: Int,
        val sessionIdEcho: ByteArray,
        val extensionTypes: Set<Int>
    )

    // Published results (written once by outbound/inbound parsers, read by result())
    @Volatile private var clientSessionId: ByteArray? = null
    @Volatile private var serverHello: ServerHelloInfo? = null

    @Volatile var isOutboundDone: Boolean = false
        private set
    @Volatile var isInboundDone: Boolean = false
        private set

    // Outbound parser state (Client -> Server)
    private var outTotalBytes = 0
    private val outRecHeader = ByteArray(5)
    private var outRecHeaderPos = 0
    private var outRecRemaining = 0
    private val outHsHeader = ByteArray(4)
    private var outHsHeaderPos = 0
    private var outHsLen = 0
    private var outHsHeaderDone = false
    private var outChBuf: ByteArray? = ByteArray(MAX_CLIENT_HELLO_PREFIX)
    private var outChPos = 0

    // Inbound parser state (Server -> Client)
    private var inTotalBytes = 0
    private val inRecHeader = ByteArray(5)
    private var inRecHeaderPos = 0
    private var inRecType = 0
    private var inRecRemaining = 0
    private var inSeenHrr = false
    private val inHsHeader = ByteArray(4)
    private var inHsHeaderPos = 0
    private var inHsType = 0
    private var inHsLen = 0
    private var inHsBody: ByteArray? = null
    private var inHsBodyPos = 0

    fun onOutboundByte(b: Int) {
        if (isOutboundDone) return
        val single = byteArrayOf(b.toByte())
        onOutbound(single, 0, 1)
    }

    fun onOutbound(data: ByteArray, off: Int, len: Int) {
        if (isOutboundDone || len <= 0) return
        try {
            feedOutbound(data, off, len)
        } catch (_: Throwable) {
            stopOutbound()
        }
    }

    fun onInboundByte(b: Int) {
        if (isInboundDone) return
        val single = byteArrayOf(b.toByte())
        onInbound(single, 0, 1)
    }

    fun onInbound(data: ByteArray, off: Int, len: Int) {
        if (isInboundDone || len <= 0) return
        try {
            feedInbound(data, off, len)
        } catch (_: Throwable) {
            stopInbound()
        }
    }

    fun result(): ResumptionResult {
        val sh = serverHello ?: return ResumptionResult(
            status = ResumptionStatus.UNKNOWN,
            method = ResumptionMethod.UNKNOWN
        )
        return if (sh.selectedVersion >= TLS_1_3) {
            if (EXT_PRE_SHARED_KEY in sh.extensionTypes) {
                ResumptionResult(
                    status = ResumptionStatus.RESUMED,
                    method = ResumptionMethod.PSK,
                    selectedVersion = sh.selectedVersion,
                    cipherSuite = sh.cipherSuite,
                    extensionTypes = sh.extensionTypes
                )
            } else {
                ResumptionResult(
                    status = ResumptionStatus.NOT_RESUMED,
                    method = ResumptionMethod.NONE,
                    selectedVersion = sh.selectedVersion,
                    cipherSuite = sh.cipherSuite,
                    extensionTypes = sh.extensionTypes
                )
            }
        } else {
            if (sh.sessionIdEcho.isEmpty()) {
                ResumptionResult(
                    status = ResumptionStatus.NOT_RESUMED,
                    method = ResumptionMethod.NONE,
                    selectedVersion = sh.selectedVersion,
                    cipherSuite = sh.cipherSuite,
                    extensionTypes = sh.extensionTypes
                )
            } else {
                val clientSid = clientSessionId
                if (clientSid == null) {
                    ResumptionResult(
                        status = ResumptionStatus.UNKNOWN,
                        method = ResumptionMethod.UNKNOWN,
                        selectedVersion = sh.selectedVersion,
                        cipherSuite = sh.cipherSuite,
                        extensionTypes = sh.extensionTypes
                    )
                } else if (sh.sessionIdEcho.contentEquals(clientSid)) {
                    ResumptionResult(
                        status = ResumptionStatus.RESUMED,
                        method = ResumptionMethod.SESSION_ID,
                        selectedVersion = sh.selectedVersion,
                        cipherSuite = sh.cipherSuite,
                        extensionTypes = sh.extensionTypes
                    )
                } else {
                    ResumptionResult(
                        status = ResumptionStatus.NOT_RESUMED,
                        method = ResumptionMethod.NONE,
                        selectedVersion = sh.selectedVersion,
                        cipherSuite = sh.cipherSuite,
                        extensionTypes = sh.extensionTypes
                    )
                }
            }
        }
    }

    private fun feedOutbound(data: ByteArray, off: Int, len: Int) {
        if (off < 0 || off + len > data.size) {
            stopOutbound()
            return
        }
        var i = off
        val end = off + len
        while (i < end && !isOutboundDone) {
            if (outTotalBytes >= MAX_INSPECT_BYTES) {
                stopOutbound()
                return
            }
            if (outRecRemaining == 0) {
                val take = minOf(5 - outRecHeaderPos, end - i)
                System.arraycopy(data, i, outRecHeader, outRecHeaderPos, take)
                outRecHeaderPos += take
                outTotalBytes += take
                i += take
                if (outRecHeaderPos == 5) {
                    outRecHeaderPos = 0
                    val recType = outRecHeader[0].toInt() and 0xFF
                    val recLen = u16(outRecHeader, 3)
                    if (recType != RECORD_HANDSHAKE || recLen !in 1..MAX_RECORD_LEN) {
                        stopOutbound()
                        return
                    }
                    outRecRemaining = recLen
                }
            } else {
                val chunk = minOf(outRecRemaining, end - i)
                feedOutboundHandshake(data, i, chunk)
                outTotalBytes += chunk
                i += chunk
                outRecRemaining -= chunk
            }
        }
    }

    private fun feedOutboundHandshake(data: ByteArray, off: Int, len: Int) {
        var i = off
        val end = off + len
        while (i < end && !isOutboundDone) {
            if (!outHsHeaderDone) {
                val take = minOf(4 - outHsHeaderPos, end - i)
                System.arraycopy(data, i, outHsHeader, outHsHeaderPos, take)
                outHsHeaderPos += take
                i += take
                if (outHsHeaderPos == 4) {
                    val hsType = outHsHeader[0].toInt() and 0xFF
                    val hsLen = u24(outHsHeader, 1)
                    if (hsType != HS_CLIENT_HELLO || hsLen < 35) {
                        stopOutbound()
                        return
                    }
                    outHsLen = hsLen
                    outHsHeaderDone = true
                }
            } else {
                val buf = outChBuf ?: run {
                    stopOutbound()
                    return
                }
                val needed = if (outChPos < 35) {
                    35 - outChPos
                } else {
                    val sidLen = buf[34].toInt() and 0xFF
                    if (sidLen > 32 || 35 + sidLen > outHsLen) {
                        stopOutbound()
                        return
                    }
                    (35 + sidLen) - outChPos
                }
                if (needed <= 0) {
                    val sidLen = buf[34].toInt() and 0xFF
                    clientSessionId = buf.copyOfRange(35, 35 + sidLen)
                    stopOutbound()
                    return
                }
                val take = minOf(needed, end - i)
                System.arraycopy(data, i, buf, outChPos, take)
                outChPos += take
                i += take
                if (outChPos >= 35) {
                    val sidLen = buf[34].toInt() and 0xFF
                    if (sidLen > 32 || 35 + sidLen > outHsLen) {
                        stopOutbound()
                        return
                    }
                    if (outChPos == 35 + sidLen) {
                        clientSessionId = buf.copyOfRange(35, 35 + sidLen)
                        stopOutbound()
                        return
                    }
                }
            }
        }
    }

    private fun feedInbound(data: ByteArray, off: Int, len: Int) {
        if (off < 0 || off + len > data.size) {
            stopInbound()
            return
        }
        var i = off
        val end = off + len
        while (i < end && !isInboundDone) {
            if (inTotalBytes >= MAX_INSPECT_BYTES) {
                stopInbound()
                return
            }
            if (inRecRemaining == 0) {
                val take = minOf(5 - inRecHeaderPos, end - i)
                System.arraycopy(data, i, inRecHeader, inRecHeaderPos, take)
                inRecHeaderPos += take
                inTotalBytes += take
                i += take
                if (inRecHeaderPos == 5) {
                    inRecHeaderPos = 0
                    inRecType = inRecHeader[0].toInt() and 0xFF
                    val recLen = u16(inRecHeader, 3)
                    when (inRecType) {
                        RECORD_HANDSHAKE -> {
                            if (recLen !in 1..MAX_RECORD_LEN) {
                                stopInbound()
                                return
                            }
                            inRecRemaining = recLen
                        }
                        RECORD_CHANGE_CIPHER_SPEC -> {
                            // Middlebox compatibility mode sends a 1-byte CCS after HelloRetryRequest.
                            if (!inSeenHrr || recLen != 1) {
                                stopInbound()
                                return
                            }
                            inRecRemaining = recLen
                        }
                        else -> {
                            stopInbound()
                            return
                        }
                    }
                }
            } else {
                val chunk = minOf(inRecRemaining, end - i)
                if (inRecType == RECORD_HANDSHAKE) {
                    feedInboundHandshake(data, i, chunk)
                }
                inTotalBytes += chunk
                i += chunk
                inRecRemaining -= chunk
            }
        }
    }

    private fun feedInboundHandshake(data: ByteArray, off: Int, len: Int) {
        var i = off
        val end = off + len
        while (i < end && !isInboundDone) {
            val body = inHsBody
            if (body == null) {
                val take = minOf(4 - inHsHeaderPos, end - i)
                System.arraycopy(data, i, inHsHeader, inHsHeaderPos, take)
                inHsHeaderPos += take
                i += take
                if (inHsHeaderPos == 4) {
                    inHsHeaderPos = 0
                    inHsType = inHsHeader[0].toInt() and 0xFF
                    inHsLen = u24(inHsHeader, 1)
                    if (inHsType != HS_SERVER_HELLO || inHsLen < 38 || inHsLen > MAX_INSPECT_BYTES) {
                        stopInbound()
                        return
                    }
                    inHsBody = ByteArray(inHsLen)
                    inHsBodyPos = 0
                }
            } else {
                val take = minOf(inHsLen - inHsBodyPos, end - i)
                System.arraycopy(data, i, body, inHsBodyPos, take)
                inHsBodyPos += take
                i += take
                if (inHsBodyPos == inHsLen) {
                    inHsBody = null
                    inHsBodyPos = 0
                    parseServerHello(body)
                }
            }
        }
    }

    private fun parseServerHello(body: ByteArray) {
        if (body.size < 38) {
            stopInbound()
            return
        }
        val legacyVersion = u16(body, 0)
        val isHrr = matchesHrrRandom(body, 2)
        val sidLen = body[34].toInt() and 0xFF
        val cipherOff = 35 + sidLen
        var pos = cipherOff + 3
        if (sidLen > 32 || pos > body.size) {
            stopInbound()
            return
        }
        val sessionIdEcho = body.copyOfRange(35, 35 + sidLen)
        val cipherSuite = u16(body, cipherOff)

        val extensionTypes = HashSet<Int>()
        var supportedVersion: Int? = null
        if (pos < body.size) {
            if (pos + 2 > body.size) {
                stopInbound()
                return
            }
            val extTotal = u16(body, pos)
            pos += 2
            if (pos + extTotal != body.size) {
                stopInbound()
                return
            }
            while (pos < body.size) {
                if (pos + 4 > body.size) {
                    stopInbound()
                    return
                }
                val extType = u16(body, pos)
                val extLen = u16(body, pos + 2)
                pos += 4
                if (pos + extLen > body.size) {
                    stopInbound()
                    return
                }
                extensionTypes.add(extType)
                if (extType == EXT_SUPPORTED_VERSIONS) {
                    if (extLen != 2) {
                        stopInbound()
                        return
                    }
                    supportedVersion = u16(body, pos)
                }
                pos += extLen
            }
        }

        if (isHrr) {
            inSeenHrr = true
            return
        }

        serverHello = ServerHelloInfo(
            selectedVersion = supportedVersion ?: legacyVersion,
            cipherSuite = cipherSuite,
            sessionIdEcho = sessionIdEcho,
            extensionTypes = extensionTypes
        )
        stopInbound()
    }

    private fun stopOutbound() {
        isOutboundDone = true
        outChBuf = null
    }

    private fun stopInbound() {
        isInboundDone = true
        inHsBody = null
    }

    companion object {
        internal const val MAX_INSPECT_BYTES = 65536
        private const val MAX_RECORD_LEN = 18432
        private const val MAX_CLIENT_HELLO_PREFIX = 67 // 2 (version) + 32 (random) + 1 (sidLen) + 32 (max sid)

        private const val RECORD_CHANGE_CIPHER_SPEC = 0x14
        private const val RECORD_HANDSHAKE = 0x16

        private const val HS_CLIENT_HELLO = 0x01
        private const val HS_SERVER_HELLO = 0x02

        internal const val EXT_PRE_SHARED_KEY = 0x0029
        internal const val EXT_SUPPORTED_VERSIONS = 0x002B
        internal const val TLS_1_2 = 0x0303
        internal const val TLS_1_3 = 0x0304

        // RFC 8446 SHA-256("HelloRetryRequest")
        internal val HRR_RANDOM = byteArrayOf(
            0xCF.toByte(), 0x21, 0xAD.toByte(), 0x74, 0xE5.toByte(), 0x9A.toByte(), 0x61, 0x11,
            0xBE.toByte(), 0x1D, 0x8C.toByte(), 0x02, 0x1E, 0x65, 0xB8.toByte(), 0x91.toByte(),
            0xC2.toByte(), 0xA2.toByte(), 0x11, 0x16, 0x7A, 0xBB.toByte(), 0x8C.toByte(), 0x5E,
            0x07, 0x9E.toByte(), 0x09, 0xE2.toByte(), 0xC8.toByte(), 0xA8.toByte(), 0x33, 0x9C.toByte()
        )

        private fun matchesHrrRandom(buf: ByteArray, off: Int): Boolean {
            for (i in 0 until 32) {
                if (buf[off + i] != HRR_RANDOM[i]) return false
            }
            return true
        }

        private fun u16(b: ByteArray, off: Int): Int =
            ((b[off].toInt() and 0xFF) shl 8) or (b[off + 1].toInt() and 0xFF)

        private fun u24(b: ByteArray, off: Int): Int =
            ((b[off].toInt() and 0xFF) shl 16) or
                ((b[off + 1].toInt() and 0xFF) shl 8) or
                (b[off + 2].toInt() and 0xFF)
    }
}
