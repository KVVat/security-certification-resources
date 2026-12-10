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

import android.content.Context
import android.security.KeyChain
import android.util.Base64
import android.util.Log
import androidx.work.Data
import androidx.work.Worker
import androidx.work.WorkerParameters
import com.android.niap.cert.validator.NiapCertHelper
import com.android.niap.cert.validator.NiapTlsPolicy
import java.io.ByteArrayInputStream
import java.io.File
import java.io.InputStream
import java.net.URL
import java.security.KeyStore
import java.security.cert.X509Certificate
import java.util.concurrent.atomic.AtomicReference
import javax.net.ssl.HostnameVerifier
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLSession
import javax.net.ssl.X509KeyManager
import okhttp3.OkHttpClient
import okhttp3.Request

class NetworkWorker(context: Context, params: WorkerParameters) : Worker(context, params) {

    private data class SessionSnapshot(
        val protocol: String,
        val cipher: String,
        val sessionIdHex: String,
        val creationTime: Long
    )

    override fun doWork(): Result {
        val urlString = inputData.getString(ValidatorTestConfig.KEY_URL) ?: return Result.failure()
        val type = inputData.getString(ValidatorTestConfig.KEY_TYPE) ?: TestRequestConfig.TYPE_HTTP
        val caB64 = inputData.getString(ValidatorTestConfig.KEY_CA_B64)
        val caPath = inputData.getString(ValidatorTestConfig.KEY_CA_PATH)
        val clientP12B64 = inputData.getString(ValidatorTestConfig.KEY_CLIENT_P12_B64)
        val clientP12Path = inputData.getString(ValidatorTestConfig.KEY_CLIENT_P12_PATH)
        val clientP12Pass = inputData.getString(ValidatorTestConfig.KEY_CLIENT_P12_PASS) ?: DEFAULT_P12_PASSWORD
        val clientKeyChainAlias = inputData.getString(ValidatorTestConfig.KEY_CLIENT_KEYCHAIN_ALIAS)
            ?.trim()
            ?.takeIf { it.isNotEmpty() }
        val repeat = inputData.getInt(ValidatorTestConfig.KEY_REPEAT, 1).coerceAtLeast(1)
        val forceTls12Wire = inputData.getBoolean(ValidatorTestConfig.KEY_FORCE_TLS12_WIRE, false)
        Log.d(
            "NetworkWorker",
            "Starting request to $urlString using $type (repeat=$repeat, forceTls12Wire=$forceTls12Wire)"
        )

        val requestSummaries = mutableListOf<String>()

        try {
            if (forceTls12Wire) {
                Log.w("NetworkWorker", "TEST MODE: forcing TLS 1.2 wire-capture OCSP path")
                NiapTlsPolicy.setForceTls12WireCaptureForTesting(applicationContext, true)
            } else if (NiapTlsPolicy.isForceTls12WireCaptureEnabled) {
                NiapTlsPolicy.setForceTls12WireCaptureForTesting(applicationContext, false)
            }
            val helper = NiapCertHelper.getInstance(applicationContext)
            Log.d("NetworkWorker", "Calling validateUrl")
            helper.validateUrl(urlString)
            Log.d("NetworkWorker", "validateUrl passed")

            val caBytes = loadCredentialBytes(caB64, caPath, "CA")
            val newTrustAnchors: () -> Map<String, InputStream>? = {
                caBytes?.let { mapOf("test_ca" to ByteArrayInputStream(it)) }
            }

            val clientKeyManager = if (clientKeyChainAlias != null) {
                loadKeyChainKeyManager(clientKeyChainAlias)
            } else {
                val clientP12Bytes = loadCredentialBytes(clientP12B64, clientP12Path, "PKCS#12")
                clientP12Bytes?.let { loadClientKeyManager(it, clientP12Pass) }
            }

            var lastResponseCode = -1

            if (type == TestRequestConfig.TYPE_OKHTTP3) {
                Log.d("NetworkWorker", "Configuring OkHttp")
                val capturedSession = AtomicReference<SSLSession?>(null)
                val lastSniffer = AtomicReference<TlsHandshakeSniffer?>(null)
                val baseClient = helper.configureOkHttp(
                    builder = OkHttpClient.Builder(),
                    trustAnchors = newTrustAnchors(),
                    keyManager = clientKeyManager
                ).hostnameVerifier { hostname, session ->
                    Log.d("NetworkWorker", "Verifying hostname: $hostname")
                    helper.checkHostname(hostname, session)
                    capturedSession.set(session)
                    true
                }.build()
                val trustManager = checkNotNull(baseClient.x509TrustManager) {
                    "OkHttp X509TrustManager was not configured"
                }
                val client = baseClient.newBuilder()
                    .sslSocketFactory(
                        ResumptionSniffingSSLSocketFactory(baseClient.sslSocketFactory) { sniffer ->
                            lastSniffer.set(sniffer)
                        },
                        trustManager
                    )
                    .build()
                Log.d("NetworkWorker", "OkHttp configured")

                for (i in 1..repeat) {
                    capturedSession.set(null)
                    lastSniffer.set(null)
                    val request = Request.Builder()
                        .url(urlString)
                        .header("Connection", "close")
                        .build()

                    Log.d("NetworkWorker", "Executing OkHttp call $i/$repeat")
                    client.newCall(request).execute().use { response ->
                        lastResponseCode = response.code
                        // Drain body so TLS 1.3 post-handshake NewSessionTicket records are processed.
                        response.body?.bytes()
                        val resumption = lastSniffer.get()?.result() ?: UNKNOWN_RESUMPTION
                        recordRequestResult(
                            index = i,
                            total = repeat,
                            responseCode = lastResponseCode,
                            session = capturedSession.get(),
                            resumption = resumption,
                            summaries = requestSummaries
                        )
                    }
                    client.connectionPool.evictAll()
                }
                Log.d("NetworkWorker", "OkHttp Response Code: $lastResponseCode")
                val output = buildResultOutput(requestSummaries, lastResponseCode, error = null)
                return Result.success(output)
            } else {
                val url = URL(urlString)
                for (i in 1..repeat) {
                    var capturedSession: SSLSession? = null
                    val lastSniffer = AtomicReference<TlsHandshakeSniffer?>(null)
                    val connection = helper.openConnection(
                        url = url,
                        trustAnchors = newTrustAnchors(),
                        keyManager = clientKeyManager
                    )
                    connection.sslSocketFactory = ResumptionSniffingSSLSocketFactory(
                        connection.sslSocketFactory
                    ) { sniffer ->
                        lastSniffer.set(sniffer)
                    }
                    connection.hostnameVerifier = HostnameVerifier { hostname, session ->
                        Log.d("NetworkWorker", "Verifying hostname: $hostname")
                        helper.checkHostname(hostname, session)
                        capturedSession = session
                        true
                    }
                    connection.setRequestProperty("Connection", "close")
                    connection.connectTimeout = 5000
                    connection.readTimeout = 5000

                    try {
                        connection.connect()
                        lastResponseCode = connection.responseCode
                        // Drain response stream so TLS 1.3 post-handshake NewSessionTicket records are processed.
                        val stream = if (lastResponseCode < 400) {
                            connection.inputStream
                        } else {
                            connection.errorStream
                        }
                        try {
                            stream?.use { it.readBytes() }
                        } catch (_: Exception) {
                            // Ignore body read errors once status code is obtained.
                        }
                        val resumption = lastSniffer.get()?.result() ?: UNKNOWN_RESUMPTION
                        recordRequestResult(
                            index = i,
                            total = repeat,
                            responseCode = lastResponseCode,
                            session = capturedSession,
                            resumption = resumption,
                            summaries = requestSummaries
                        )
                    } finally {
                        connection.disconnect()
                    }
                }
                Log.d("NetworkWorker", "Response Code: $lastResponseCode")
                val output = buildResultOutput(requestSummaries, lastResponseCode, error = null)
                return Result.success(output)
            }
        } catch (e: Exception) {
            Log.e("NetworkWorker", "Connection failed", e)
            val errorText = ValidatorTestConfig.formatExceptionMessage(e)
            val output = buildResultOutput(requestSummaries, lastResponseCode = -1, error = errorText)
            return Result.failure(output)
        }
    }

    private fun loadCredentialBytes(b64: String?, path: String?, label: String): ByteArray? {
        if (!b64.isNullOrEmpty()) {
            return Base64.decode(b64, Base64.DEFAULT)
        }
        if (!path.isNullOrEmpty()) {
            val baseDir = applicationContext.filesDir.canonicalFile
            val target = File(path).canonicalFile
            if (!target.path.startsWith(baseDir.path + File.separator)) {
                throw SecurityException("Refusing to read $label file outside app-private storage")
            }
            if (!target.isFile) {
                throw IllegalStateException("Imported $label file not found")
            }
            return target.readBytes()
        }
        return null
    }

    private fun loadClientKeyManager(p12Bytes: ByteArray, password: String): X509KeyManager {
        val passChars = password.toCharArray()
        val keyStore = KeyStore.getInstance("PKCS12")
        ByteArrayInputStream(p12Bytes).use { input ->
            keyStore.load(input, passChars)
        }
        val kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm())
        kmf.init(keyStore, passChars)
        val keyManager = kmf.keyManagers.filterIsInstance<X509KeyManager>().firstOrNull()
            ?: throw IllegalStateException("No X509KeyManager found in PKCS#12 keystore")

        val subjects = keyStore.aliases().toList()
            .filter { keyStore.isKeyEntry(it) }
            .mapNotNull { alias -> (keyStore.getCertificate(alias) as? X509Certificate)?.subjectX500Principal?.name }
        val subjectInfo = if (subjects.isNotEmpty()) subjects.joinToString("; ") else "unknown"
        Log.d("NetworkWorker", "Loaded client certificate from PKCS#12: subject=$subjectInfo")
        return keyManager
    }

    private fun loadKeyChainKeyManager(alias: String): X509KeyManager {
        val privateKey = KeyChain.getPrivateKey(applicationContext, alias)
        val chain = KeyChain.getCertificateChain(applicationContext, alias)
        if (privateKey == null || chain.isNullOrEmpty()) {
            throw IllegalStateException(
                "KeyChain alias '$alias' is not available to this app (not installed or access not granted)"
            )
        }
        val subject = chain.first().subjectX500Principal?.name ?: "unknown"
        Log.d("NetworkWorker", "Using client certificate from KeyChain: alias=$alias subject=$subject")
        return KeyChainX509KeyManager(alias, privateKey, chain)
    }

    private fun recordRequestResult(
        index: Int,
        total: Int,
        responseCode: Int,
        session: SSLSession?,
        resumption: ResumptionResult,
        summaries: MutableList<String>
    ) {
        val snapshot = captureSessionSnapshot(session)
        Log.d(
            "NetworkWorker",
            "Request $index/$total: Response Code: $responseCode " +
                "protocol=${snapshot.protocol} cipher=${snapshot.cipher} " +
                "sessionId=${snapshot.sessionIdHex} created=${snapshot.creationTime} " +
                "resumed=${resumption.status.logValue} resumption=${resumption.method.logValue}"
        )
        summaries.add(
            ValidatorTestConfig.formatUiRequestSummary(
                index = index,
                total = total,
                responseCode = responseCode,
                protocol = snapshot.protocol,
                cipher = snapshot.cipher,
                sessionIdHex = snapshot.sessionIdHex,
                resumption = resumption
            )
        )
        setProgressAsync(
            Data.Builder()
                .putStringArray(ValidatorTestConfig.KEY_RESULTS, boundedResults(summaries))
                .build()
        )
    }

    private fun buildResultOutput(
        summaries: List<String>,
        lastResponseCode: Int,
        error: String?
    ): Data {
        val builder = Data.Builder()
            .putStringArray(ValidatorTestConfig.KEY_RESULTS, boundedResults(summaries))
        if (lastResponseCode >= 0) {
            builder.putInt(ValidatorTestConfig.KEY_LAST_RESPONSE_CODE, lastResponseCode)
        }
        if (error != null) {
            builder.putString(ValidatorTestConfig.KEY_ERROR, error.take(MAX_ERROR_CHARS))
        }
        return builder.build()
    }

    private fun boundedResults(summaries: List<String>): Array<String> {
        val kept = ArrayList<String>(summaries.size)
        var chars = 0
        for (line in summaries) {
            if (chars + line.length > MAX_RESULTS_CHARS) {
                kept.add("... (${summaries.size - kept.size} more omitted)")
                break
            }
            kept.add(line)
            chars += line.length
        }
        return kept.toTypedArray()
    }

    private fun captureSessionSnapshot(session: SSLSession?): SessionSnapshot {
        if (session == null) {
            return SessionSnapshot("unknown", "unknown", "", 0L)
        }
        val idHex = session.id?.joinToString("") { "%02x".format(it) } ?: ""
        return SessionSnapshot(
            protocol = session.protocol ?: "unknown",
            cipher = session.cipherSuite ?: "unknown",
            sessionIdHex = idHex,
            creationTime = session.creationTime
        )
    }

    companion object {
        private const val DEFAULT_P12_PASSWORD = TestRequestConfig.DEFAULT_P12_PASSWORD
        private const val MAX_RESULTS_CHARS = 6000
        private const val MAX_ERROR_CHARS = 2000
        private val UNKNOWN_RESUMPTION = ResumptionResult(
            status = ResumptionStatus.UNKNOWN,
            method = ResumptionMethod.UNKNOWN
        )
    }
}
