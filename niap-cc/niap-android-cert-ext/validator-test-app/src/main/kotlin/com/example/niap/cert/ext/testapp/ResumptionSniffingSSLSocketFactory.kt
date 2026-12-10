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

import java.io.FilterInputStream
import java.io.FilterOutputStream
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.Socket
import java.net.SocketAddress
import java.nio.channels.SocketChannel
import javax.net.ssl.SSLSocketFactory

/**
 * Delegating [Socket] wrapper that passively tees raw TCP input and output
 * bytes into a [TlsHandshakeSniffer] without altering, delaying, or swallowing
 * any bytes. Uses public SDK APIs only.
 */
internal class ResumptionSniffingSocket(
    private val delegate: Socket,
    val sniffer: TlsHandshakeSniffer
) : Socket() {

    private val teeIn: InputStream by lazy {
        object : FilterInputStream(delegate.getInputStream()) {
            override fun read(): Int {
                val b = `in`.read()
                if (b != -1 && !sniffer.isInboundDone) {
                    sniffer.onInboundByte(b)
                }
                return b
            }

            override fun read(b: ByteArray, off: Int, len: Int): Int {
                val n = `in`.read(b, off, len)
                if (n > 0 && !sniffer.isInboundDone) {
                    sniffer.onInbound(b, off, n)
                }
                return n
            }
        }
    }

    private val teeOut: OutputStream by lazy {
        object : FilterOutputStream(delegate.getOutputStream()) {
            override fun write(b: Int) {
                if (!sniffer.isOutboundDone) {
                    sniffer.onOutboundByte(b)
                }
                out.write(b)
            }

            override fun write(b: ByteArray, off: Int, len: Int) {
                if (len > 0 && !sniffer.isOutboundDone) {
                    sniffer.onOutbound(b, off, len)
                }
                out.write(b, off, len)
            }

            override fun flush() {
                out.flush()
            }

            override fun close() {
                out.close()
            }
        }
    }

    override fun getInputStream(): InputStream = teeIn
    override fun getOutputStream(): OutputStream = teeOut
    override fun getChannel(): SocketChannel? = null

    override fun connect(endpoint: SocketAddress?) = delegate.connect(endpoint)
    override fun connect(endpoint: SocketAddress?, timeout: Int) = delegate.connect(endpoint, timeout)
    override fun bind(bindpoint: SocketAddress?) = delegate.bind(bindpoint)
    override fun getInetAddress(): InetAddress? = delegate.inetAddress
    override fun getLocalAddress(): InetAddress = delegate.localAddress
    override fun getPort(): Int = delegate.port
    override fun getLocalPort(): Int = delegate.localPort
    override fun getRemoteSocketAddress(): SocketAddress? = delegate.remoteSocketAddress
    override fun getLocalSocketAddress(): SocketAddress? = delegate.localSocketAddress
    override fun setTcpNoDelay(on: Boolean) { delegate.tcpNoDelay = on }
    override fun getTcpNoDelay(): Boolean = delegate.tcpNoDelay
    override fun setSoLinger(on: Boolean, linger: Int) = delegate.setSoLinger(on, linger)
    override fun getSoLinger(): Int = delegate.soLinger
    override fun sendUrgentData(data: Int) = delegate.sendUrgentData(data)
    override fun setOOBInline(on: Boolean) { delegate.oobInline = on }
    override fun getOOBInline(): Boolean = delegate.oobInline
    override fun setSoTimeout(timeout: Int) { delegate.soTimeout = timeout }
    override fun getSoTimeout(): Int = delegate.soTimeout
    override fun setSendBufferSize(size: Int) { delegate.sendBufferSize = size }
    override fun getSendBufferSize(): Int = delegate.sendBufferSize
    override fun setReceiveBufferSize(size: Int) { delegate.receiveBufferSize = size }
    override fun getReceiveBufferSize(): Int = delegate.receiveBufferSize
    override fun setKeepAlive(on: Boolean) { delegate.keepAlive = on }
    override fun getKeepAlive(): Boolean = delegate.keepAlive
    override fun setTrafficClass(tc: Int) { delegate.trafficClass = tc }
    override fun getTrafficClass(): Int = delegate.trafficClass
    override fun setReuseAddress(on: Boolean) { delegate.reuseAddress = on }
    override fun getReuseAddress(): Boolean = delegate.reuseAddress
    @Synchronized override fun close() = delegate.close()
    override fun shutdownInput() = delegate.shutdownInput()
    override fun shutdownOutput() = delegate.shutdownOutput()
    override fun isConnected(): Boolean = delegate.isConnected
    override fun isBound(): Boolean = delegate.isBound
    override fun isClosed(): Boolean = delegate.isClosed
    override fun isInputShutdown(): Boolean = delegate.isInputShutdown
    override fun isOutputShutdown(): Boolean = delegate.isOutputShutdown
    override fun setPerformancePreferences(connectionTime: Int, latency: Int, bandwidth: Int) =
        delegate.setPerformancePreferences(connectionTime, latency, bandwidth)
}

/**
 * Delegating [SSLSocketFactory] that wraps the plain TCP socket passed into
 * [createSocket] with a [ResumptionSniffingSocket] before delegating to the
 * library-provided [SSLSocketFactory].
 */
internal class ResumptionSniffingSSLSocketFactory(
    private val delegate: SSLSocketFactory,
    private val onSnifferCreated: (TlsHandshakeSniffer) -> Unit
) : SSLSocketFactory() {

    override fun getDefaultCipherSuites(): Array<String> = delegate.defaultCipherSuites

    override fun getSupportedCipherSuites(): Array<String> = delegate.supportedCipherSuites

    override fun createSocket(s: Socket?, host: String?, port: Int, autoClose: Boolean): Socket {
        requireNotNull(s) { "Underlying socket must not be null" }
        val sniffer = TlsHandshakeSniffer()
        onSnifferCreated(sniffer)
        val wrapped = ResumptionSniffingSocket(s, sniffer)
        return delegate.createSocket(wrapped, host, port, autoClose)
    }

    override fun createSocket(host: String?, port: Int): Socket =
        createLayered({ Socket(host, port) }, host, port)

    override fun createSocket(
        host: String?,
        port: Int,
        localHost: InetAddress?,
        localPort: Int
    ): Socket = createLayered({ Socket(host, port, localHost, localPort) }, host, port)

    override fun createSocket(host: InetAddress?, port: Int): Socket =
        createLayered({ Socket(host, port) }, host?.hostAddress, port)

    override fun createSocket(
        address: InetAddress?,
        port: Int,
        localAddress: InetAddress?,
        localPort: Int
    ): Socket = createLayered({ Socket(address, port, localAddress, localPort) }, address?.hostAddress, port)

    private inline fun createLayered(
        rawFactory: () -> Socket,
        host: String?,
        port: Int
    ): Socket {
        val raw = rawFactory()
        return try {
            createSocket(raw, host, port, true)
        } catch (t: Throwable) {
            runCatching { raw.close() }
            throw t
        }
    }
}
