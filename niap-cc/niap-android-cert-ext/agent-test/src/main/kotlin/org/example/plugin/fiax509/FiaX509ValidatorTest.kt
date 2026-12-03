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

package org.example.plugin.fiax509

import com.malinskiy.adam.AndroidDebugBridgeClient
import com.malinskiy.adam.request.shell.v1.ShellCommandRequest
import kotlinx.coroutines.runBlocking
import org.example.plugin.utils.ADSRPTestWatcher
import org.example.plugin.utils.AdamUtils
import org.example.plugin.utils.SFR
import org.example.plugin.utils.SFRCheckList
import org.example.plugin.utils.TestAssertLogger
import org.example.plugin.utils.logd
import org.example.plugin.utils.loge
import org.example.plugin.utils.logi
import org.example.plugin.utils.logp
import org.example.plugin.utils.logw
import org.example.project.JUnitBridge
import org.example.project.adb.rules.AdbDeviceRule
import org.hamcrest.core.IsEqual
import org.junit.After
import org.junit.AfterClass
import org.junit.Assert
import org.junit.BeforeClass
import org.junit.Rule
import org.junit.Test
import org.junit.rules.ErrorCollector
import org.junit.rules.TestName
import org.junit.rules.TestWatcher
import java.io.File
import java.net.InetSocketAddress
import java.net.Socket
import java.nio.file.Files
import java.util.concurrent.TimeUnit

@SFR("FIA_X509_EXT", "Verify NiapCertValidator TLS and X.509 enforcement", category = "network")
class NiapValidatorTest {

    companion object {
        private const val TEST_APP_PKG = "com.example.niap.cert.ext.testapp"
        private const val TEST_APP_ACTIVITY = "$TEST_APP_PKG/.MainActivity"
        private const val SERVER_PORT = 9443
        private const val P12_PASS = "changeit"
        private const val LOG_TIMEOUT_MS = 20_000L
        private const val POLL_INTERVAL_MS = 300L

        private lateinit var opensslBin: String
        private lateinit var adbBin: String
        private lateinit var pkiDir: File
        private lateinit var caB64: String
        private lateinit var clientP12B64: String

        private var installedFlavor: String? = null
        private var lastSerial: String? = null

        @BeforeClass
        @JvmStatic
        fun setupSuite() {
            SFRCheckList.register("FIA_X509_EXT.1.1", "Verify certificate and OCSP signature algorithm constraints (SHA-384)")
            SFRCheckList.register("FIA_X509_EXT.1.3", "Verify OCSP revocation validation")
            SFRCheckList.register("FIA_X509_EXT.1.4", "Verify OCSP stapling (RFC 6066)")
            SFRCheckList.register("FIA_X509_EXT.2.2", "Verify rejection when revocation status is unavailable")
            SFRCheckList.register("FCS_TLSC_EXT.1", "Verify NIAP TLS cipher allowlist, mTLS, and session resumption")

            opensslBin = resolveOpenSslBinary()
            adbBin = resolveAdbBinary()
            pkiDir = Files.createTempDirectory("niap-validator-pki-").toFile()

            logi("Using OpenSSL: $opensslBin")
            logi("Using ADB: $adbBin")
            logi("Generating deterministic test PKI in ${pkiDir.absolutePath}")

            generateTestPki(pkiDir)
            caB64 = File(pkiDir, "ca.b64").readText().trim()
            clientP12B64 = File(pkiDir, "client.p12.b64").readText().trim()
            installedFlavor = null
        }

        @AfterClass
        @JvmStatic
        fun tearDownSuite() {
            lastSerial?.let { serial ->
                removeAdbReverse(serial, SERVER_PORT)
            }
            if (::pkiDir.isInitialized && pkiDir.exists()) {
                pkiDir.deleteRecursively()
            }
        }

        private fun resolveOpenSslBinary(): String {
            val env = System.getenv("OPENSSL")
            if (!env.isNullOrBlank() && File(env).canExecute()) return env
            val homebrew = "/opt/homebrew/bin/openssl"
            if (File(homebrew).canExecute()) return homebrew
            return "openssl"
        }

        private fun resolveAdbBinary(): String {
            val env = System.getenv("ADB")
            if (!env.isNullOrBlank() && File(env).canExecute()) return env
            val candidates = listOfNotNull(
                System.getenv("ANDROID_HOME")?.let { "$it/platform-tools/adb" },
                System.getenv("ANDROID_SDK_ROOT")?.let { "$it/platform-tools/adb" },
                "${System.getProperty("user.home")}/Library/Android/sdk/platform-tools/adb",
                "/opt/homebrew/bin/adb",
                "/usr/local/bin/adb"
            )
            return candidates.firstOrNull { File(it).canExecute() } ?: "adb"
        }

        private fun findGenPkiScript(): File? {
            val candidates = mutableListOf<File>()
            System.getenv("NIAP_REPO_DIR")?.takeIf { it.isNotBlank() }?.let {
                candidates.add(File(it, "tools/tls-lab-repro/gen_pki.sh"))
            }
            val resourceDir = File(JUnitBridge.resourceDir)
            val workspaceParent = resourceDir.canonicalFile.parentFile?.parentFile?.parentFile
            if (workspaceParent != null) {
                candidates.add(File(workspaceParent, "niap-android-cert-ext-submission/tools/tls-lab-repro/gen_pki.sh"))
                candidates.add(File(workspaceParent, "niap-android-cert-ext/tools/tls-lab-repro/gen_pki.sh"))
            }
            candidates.add(File("tools/tls-lab-repro/gen_pki.sh"))
            return candidates.firstOrNull { it.isFile }
        }

        private fun runHostCommand(
            cmd: List<String>,
            workDir: File? = null,
            env: Map<String, String> = emptyMap(),
            timeoutSec: Long = 30
        ): String {
            val pb = ProcessBuilder(cmd)
            if (workDir != null) pb.directory(workDir)
            pb.environment().putAll(env)
            pb.redirectErrorStream(true)
            val proc = pb.start()
            val output = proc.inputStream.bufferedReader().readText()
            val finished = proc.waitFor(timeoutSec, TimeUnit.SECONDS)
            if (!finished) {
                proc.destroyForcibly()
                throw IllegalStateException("Command timed out after ${timeoutSec}s: ${cmd.joinToString(" ")}\n$output")
            }
            if (proc.exitValue() != 0) {
                throw IllegalStateException("Command failed (exit ${proc.exitValue()}): ${cmd.joinToString(" ")}\n$output")
            }
            return output
        }

        private fun generateTestPki(outDir: File) {
            val genScript = findGenPkiScript()
                ?: throw IllegalStateException(
                    "Could not locate tools/tls-lab-repro/gen_pki.sh (set NIAP_REPO_DIR if repo is outside workspace root)"
                )

            val genOut = runHostCommand(
                cmd = listOf("bash", genScript.absolutePath, outDir.absolutePath),
                env = mapOf("OPENSSL" to opensslBin, "P12_PASS" to P12_PASS, "OCSP_DAYS" to "30"),
                timeoutSec = 60
            )
            logi("gen_pki.sh: ${genOut.trim()}")

            // Extra SHA-256-signed server certificate (P-384 key, ecdsa-with-SHA256 signature)
            // plus a valid SHA-384-signed OCSP staple so strict vs relaxed signature-algorithm checks
            // are isolated from OCSP stapling enforcement.
            runHostCommand(
                listOf(opensslBin, "ecparam", "-name", "secp384r1", "-genkey", "-noout", "-out", "server-sha256.key"),
                workDir = outDir
            )
            runHostCommand(
                listOf(opensslBin, "req", "-new", "-key", "server-sha256.key", "-subj", "/CN=localhost", "-out", "server-sha256.csr"),
                workDir = outDir
            )
            runHostCommand(
                listOf(
                    opensslBin, "x509", "-req",
                    "-in", "server-sha256.csr",
                    "-CA", "ca.crt", "-CAkey", "ca.key", "-CAcreateserial",
                    "-sha256", "-days", "365",
                    "-extfile", "server.ext",
                    "-out", "server-sha256.crt"
                ),
                workDir = outDir
            )
            val serialLine = runHostCommand(
                listOf(opensslBin, "x509", "-in", "server-sha256.crt", "-noout", "-serial"),
                workDir = outDir
            ).trim()
            val serialHex = serialLine.substringAfter("=")
            File(outDir, "index-sha256-good.txt").writeText("V\t301231235959Z\t\t$serialHex\tunknown\t/CN=localhost\n")
            runHostCommand(
                listOf(
                    opensslBin, "ocsp",
                    "-issuer", "ca.crt",
                    "-cert", "server-sha256.crt",
                    "-no_nonce",
                    "-reqout", "req-sha256.der"
                ),
                workDir = outDir
            )
            runHostCommand(
                listOf(
                    opensslBin, "ocsp",
                    "-reqin", "req-sha256.der",
                    "-index", "index-sha256-good.txt",
                    "-CA", "ca.crt",
                    "-rsigner", "ca.crt", "-rkey", "ca.key",
                    "-rmd", "sha384", "-ndays", "30",
                    "-respout", "good-sha256-cert.der"
                ),
                workDir = outDir
            )
            logi("Generated SHA-256 server cert (serial=$serialHex) with valid SHA-384 OCSP staple")
        }

        private fun setupAdbReverse(serial: String, port: Int) {
            runHostCommand(listOf(adbBin, "-s", serial, "reverse", "tcp:$port", "tcp:$port"), timeoutSec = 10)
        }

        private fun removeAdbReverse(serial: String, port: Int) {
            runCatching {
                runHostCommand(listOf(adbBin, "-s", serial, "reverse", "--remove", "tcp:$port"), timeoutSec = 10)
            }
        }
    }

    @get:Rule
    val adb = AdbDeviceRule()
    private val client: AndroidDebugBridgeClient by lazy { adb.adb }

    @get:Rule
    val watcher: TestWatcher by lazy { ADSRPTestWatcher(adb) }

    @get:Rule
    val testname: TestName = TestName()

    private val a: TestAssertLogger by lazy { TestAssertLogger(testname) }

    @get:Rule
    val errs: ErrorCollector = ErrorCollector()

    private var activeServer: OpenSslServerHandle? = null

    @After
    fun tearDownEach() {
        activeServer?.close()
        activeServer = null
    }

    // -------------------------------------------------------------------------
    // FIA_X509_EXT.1.1: Signature algorithms (strict vs relaxed, OCSP SHA-256)
    // -------------------------------------------------------------------------

    @Test
    fun testStrictRejectsSha256ServerCertHttp() {
        logi("Starting testStrictRejectsSha256ServerCertHttp (FIA_X509_EXT.1.1)")
        val res = runLocalTlsCase(
            flavor = "strict",
            type = "http",
            certFile = File(pkiDir, "server-sha256.crt"),
            keyFile = File(pkiDir, "server-sha256.key"),
            serverArgs = listOf("-status_file", File(pkiDir, "good-sha256-cert.der").absolutePath)
        )
        assertNoHiddenApiDenials(res)
        errs.checkThat(
            a.msg("Strict mode (HttpsURLConnection) must reject SHA-256-signed server certificate"),
            res.workerLogs.contains("Signature algorithm must use SHA-384"),
            IsEqual(true)
        )
        logp("Strict mode (http) rejected SHA-256 server certificate as required")
        SFRCheckList.pass("FIA_X509_EXT.1.1")
    }

    @Test
    fun testStrictRejectsSha256ServerCertOkHttp() {
        logi("Starting testStrictRejectsSha256ServerCertOkHttp (FIA_X509_EXT.1.1)")
        val res = runLocalTlsCase(
            flavor = "strict",
            type = "okhttp3",
            certFile = File(pkiDir, "server-sha256.crt"),
            keyFile = File(pkiDir, "server-sha256.key"),
            serverArgs = listOf("-status_file", File(pkiDir, "good-sha256-cert.der").absolutePath)
        )
        assertNoHiddenApiDenials(res)
        errs.checkThat(
            a.msg("Strict mode (OkHttp) must reject SHA-256-signed server certificate"),
            res.workerLogs.contains("Signature algorithm must use SHA-384"),
            IsEqual(true)
        )
        logp("Strict mode (okhttp3) rejected SHA-256 server certificate as required")
        SFRCheckList.pass("FIA_X509_EXT.1.1")
    }

    @Test
    fun testRelaxedAcceptsSha256ServerCert() {
        logi("Starting testRelaxedAcceptsSha256ServerCert (FIA_X509_EXT.1.1 relaxed flavor)")
        val res = runLocalTlsCase(
            flavor = "relaxed",
            type = "http",
            certFile = File(pkiDir, "server-sha256.crt"),
            keyFile = File(pkiDir, "server-sha256.key"),
            serverArgs = listOf("-status_file", File(pkiDir, "good-sha256-cert.der").absolutePath)
        )
        assertNoHiddenApiDenials(res)
        errs.checkThat(
            a.msg("Relaxed mode must accept SHA-256-signed server certificate when valid SHA-384 OCSP staple is present"),
            res.succeededWith200,
            IsEqual(true)
        )
        logp("Relaxed mode accepted SHA-256 server cert with valid SHA-384 OCSP staple (HTTP 200)")
    }

    @Test
    fun testSha256OcspStapleRejected() {
        logi("Starting testSha256OcspStapleRejected (FIA_X509_EXT.1.1 OCSP signature algorithm)")
        val res = runLocalTlsCase(
            flavor = "strict",
            type = "http",
            serverArgs = listOf("-status_file", File(pkiDir, "good-sha256.der").absolutePath)
        )
        assertNoHiddenApiDenials(res)
        errs.checkThat(
            a.msg("SHA-256-signed stapled OCSP response must be rejected"),
            res.failed && res.workerLogs.contains("not permitted by FIA_X509_EXT.1.1"),
            IsEqual(true)
        )
        logp("SHA-256 stapled OCSP response rejected per FIA_X509_EXT.1.1")
    }

    // -------------------------------------------------------------------------
    // FIA_X509_EXT.1.3 / 1.4 / 2.2: Compliant baseline, revoked, missing staple
    // -------------------------------------------------------------------------

    @Test
    fun testCompliantServerSucceeds() {
        val sdk = queryDeviceSdk()
        val expectedProtocol = if (sdk >= 37) "TLSv1.3" else "TLSv1.2"
        logi("Starting testCompliantServerSucceeds (device SDK=$sdk, expected protocol=$expectedProtocol)")

        for (stack in listOf("http", "okhttp3")) {
            val res = runLocalTlsCase(
                flavor = "strict",
                type = stack,
                serverArgs = listOf("-status_file", File(pkiDir, "good.der").absolutePath)
            )
            assertNoHiddenApiDenials(res)
            errs.checkThat(
                a.msg("Compliant NIAP server ($stack) should succeed with HTTP 200"),
                res.succeededWith200,
                IsEqual(true)
            )
            errs.checkThat(
                a.msg("Compliant NIAP server ($stack) should negotiate $expectedProtocol on API $sdk"),
                res.workerLogs.contains("protocol=$expectedProtocol"),
                IsEqual(true)
            )
        }
        logp("Compliant P-384/SHA-384 server with SHA-384 OCSP staple succeeded on http and okhttp3 ($expectedProtocol)")
        SFRCheckList.pass("FIA_X509_EXT.1.3")
        SFRCheckList.pass("FIA_X509_EXT.1.4")
    }

    @Test
    fun testRevokedOcspStapleRejected() {
        logi("Starting testRevokedOcspStapleRejected (FIA_X509_EXT.1.3 / 1.4)")
        val res = runLocalTlsCase(
            flavor = "strict",
            type = "http",
            serverArgs = listOf("-status_file", File(pkiDir, "revoked.der").absolutePath)
        )
        assertNoHiddenApiDenials(res)
        val hasRevokedReason = res.workerLogs.contains("CertificateRevokedException") ||
            res.workerLogs.contains("revoked", ignoreCase = true)
        errs.checkThat(
            a.msg("Revoked stapled OCSP response must be rejected"),
            res.failed && hasRevokedReason,
            IsEqual(true)
        )
        logp("Revoked stapled OCSP response rejected as required")
    }

    @Test
    fun testMissingOcspStapleRejected() {
        logi("Starting testMissingOcspStapleRejected (FIA_X509_EXT.2.2)")
        val res = runLocalTlsCase(
            flavor = "strict",
            type = "http",
            serverArgs = emptyList()
        )
        assertNoHiddenApiDenials(res)
        errs.checkThat(
            a.msg("Server without OCSP staple must be rejected fail-closed"),
            res.failed && res.workerLogs.contains("Revocation status unavailable"),
            IsEqual(true)
        )
        logp("Missing OCSP staple rejected fail-closed per FIA_X509_EXT.2.2")
        SFRCheckList.pass("FIA_X509_EXT.2.2")
    }

    // -------------------------------------------------------------------------
    // FCS_TLSC_EXT.1: Non-allowlisted cipher suite, mTLS, and session resumption
    // -------------------------------------------------------------------------

    @Test
    fun testNonAllowlistedCipherSuiteRejected() {
        val sdk = queryDeviceSdk()
        logi("Starting testNonAllowlistedCipherSuiteRejected (device SDK=$sdk)")

        // 1. TLS 1.2 ChaCha20-Poly1305 must be rejected on all API levels
        val tls12Res = runLocalTlsCase(
            flavor = "strict",
            type = "http",
            serverArgs = listOf(
                "-no_tls1_3",
                "-cipher", "ECDHE-ECDSA-CHACHA20-POLY1305",
                "-status_file", File(pkiDir, "good.der").absolutePath
            )
        )
        assertNoHiddenApiDenials(tls12Res)
        errs.checkThat(
            a.msg("Unapproved TLS 1.2 ChaCha20 cipher suite must be rejected"),
            tls12Res.failed,
            IsEqual(true)
        )

        // 2. TLS 1.3 ChaCha20-Poly1305:
        //    - API >= 37: rejected by NIAP allowlist check after ServerHello
        //    - API <= 36: rejected with protocol_version (TLS-1.2-only mode)
        val tls13Res = runLocalTlsCase(
            flavor = "strict",
            type = "okhttp3",
            serverArgs = listOf(
                "-tls1_3",
                "-ciphersuites", "TLS_CHACHA20_POLY1305_SHA256",
                "-status_file", File(pkiDir, "good.der").absolutePath
            )
        )
        assertNoHiddenApiDenials(tls13Res)
        val expectedTls13Reason = if (sdk >= 37) {
            tls13Res.workerLogs.contains("not in the NIAP allowlist")
        } else {
            tls13Res.workerLogs.contains("PROTOCOL_VERSION", ignoreCase = true) ||
                tls13Res.workerLogs.contains("SSLHandshakeException")
        }
        errs.checkThat(
            a.msg("TLS 1.3 ChaCha20-only server must be rejected (API $sdk)"),
            tls13Res.failed && expectedTls13Reason,
            IsEqual(true)
        )
        logp("Non-allowlisted cipher suites rejected (TLS 1.2 ChaCha20 + TLS 1.3 ChaCha20 on API $sdk)")
    }

    @Test
    fun testMtlsWithClientCertSucceeds() {
        logi("Starting testMtlsWithClientCertSucceeds (mTLS with PKCS#12 client cert)")
        val res = runLocalTlsCase(
            flavor = "strict",
            type = "http",
            serverArgs = listOf(
                "-Verify", "1",
                "-CAfile", File(pkiDir, "client-ca.crt").absolutePath,
                "-status_file", File(pkiDir, "good.der").absolutePath
            ),
            extraIntentArgs = listOf(
                "-e", "client_p12_b64", clientP12B64,
                "-e", "client_p12_pass", P12_PASS
            )
        )
        assertNoHiddenApiDenials(res)
        errs.checkThat(
            a.msg("mTLS connection with valid client certificate must return HTTP 200"),
            res.succeededWith200,
            IsEqual(true)
        )
        errs.checkThat(
            a.msg("Server must verify presented client certificate CN=niap-test-client"),
            res.serverOutput.contains("niap-test-client"),
            IsEqual(true)
        )
        logp("mTLS succeeded with verified client certificate CN=niap-test-client")
    }

    @Test
    fun testSessionResumptionObserved() {
        val sdk = queryDeviceSdk()
        logi("Starting testSessionResumptionObserved (repeat=2, device SDK=$sdk)")
        val res = runLocalTlsCase(
            flavor = "strict",
            type = "http",
            serverArgs = listOf(
                "-status_file", File(pkiDir, "good.der").absolutePath
            ),
            extraIntentArgs = listOf("-e", "repeat", "2"),
            enableTrace = true,
            expectedRequestCount = 2
        )
        assertNoHiddenApiDenials(res)
        val req1Ok = res.workerLogs.contains("Request 1/2: Response Code: 200")
        val req2Ok = res.workerLogs.contains("Request 2/2: Response Code: 200")
        val resumedObserved = if (sdk >= 37) {
            // TLS 1.3 PSK resumption: server trace reports extension_type=psk(41) or Reused
            res.serverOutput.contains("extension_type=psk(41)") ||
                res.serverOutput.contains("pre_shared_key") ||
                res.serverOutput.contains("Reused") ||
                res.workerLogs.contains("resumed=true")
        } else {
            // TLS 1.2 resumption: NetworkWorker logs resumed=true and server trace shows Reused / session ticket
            res.workerLogs.contains("resumed=true") ||
                res.serverOutput.contains("Reused")
        }
        errs.checkThat(
            a.msg("Both requests in repeat=2 must succeed with HTTP 200"),
            res.succeededWith200 && req1Ok && req2Ok,
            IsEqual(true)
        )
        errs.checkThat(
            a.msg("TLS session resumption must be observed on second request (API $sdk)"),
            resumedObserved,
            IsEqual(true)
        )
        logp("TLS session resumption observed on repeat=2 (API $sdk)")
        SFRCheckList.pass("FCS_TLSC_EXT.1")
    }

    // -------------------------------------------------------------------------
    // Helpers
    // -------------------------------------------------------------------------

    private fun queryDeviceSdk(): Int {
        val serial = adb.deviceSerial
        val out = runBlocking {
            String(client.execute(ShellCommandRequest("getprop ro.build.version.sdk"), serial).stdout).trim()
        }
        return out.toIntOrNull() ?: 36
    }

    private fun assertNoHiddenApiDenials(res: ValidatorRunResult) {
        if (res.hiddenApiDenials.isNotEmpty()) {
            loge("Hidden-API denials detected:\n${res.hiddenApiDenials.joinToString("\n")}")
        }
        errs.checkThat(
            a.msg("App-level code must have zero hiddenapi denials on stock-policy device"),
            res.hiddenApiDenials.isEmpty(),
            IsEqual(true)
        )
    }

    private fun ensureFlavorInstalled(serial: String, flavor: String) {
        if (installedFlavor == flavor) return
        val apkName = "validator-test-app-$flavor-debug.apk"
        val appApk = File(JUnitBridge.resourceDir, apkName)
        Assert.assertTrue("Missing APK in TestBed resources: ${appApk.absolutePath}", appApk.isFile)
        logi("Installing $apkName on $serial")
        runBlocking {
            val ret = AdamUtils.installApk(client, serial, appApk, true)
            Assert.assertTrue("Failed to install $apkName: $ret", ret.startsWith("Success"))
        }
        installedFlavor = flavor
    }

    private fun runLocalTlsCase(
        flavor: String,
        type: String,
        certFile: File = File(pkiDir, "server.crt"),
        keyFile: File = File(pkiDir, "server.key"),
        serverArgs: List<String>,
        extraIntentArgs: List<String> = emptyList(),
        enableTrace: Boolean = false,
        expectedRequestCount: Int = 1
    ): ValidatorRunResult {
        val serial = adb.deviceSerial
        lastSerial = serial
        ensureFlavorInstalled(serial, flavor)

        val server = OpenSslServerHandle.start(
            opensslBin = opensslBin,
            port = SERVER_PORT,
            certFile = certFile,
            keyFile = keyFile,
            extraArgs = serverArgs,
            trace = enableTrace
        )
        activeServer = server

        return try {
            setupAdbReverse(serial, SERVER_PORT)

            var workerLogs = ""
            var hiddenApiDenials: List<String> = emptyList()

            runBlocking {
                client.execute(ShellCommandRequest("am force-stop $TEST_APP_PKG"), serial)
                client.execute(ShellCommandRequest("logcat -c"), serial)

                val intentParts = mutableListOf(
                    "am", "start", "-S", "-W",
                    "-n", TEST_APP_ACTIVITY,
                    "-e", "openurl", "https://localhost:$SERVER_PORT/",
                    "-e", "type", type,
                    "-e", "ca_b64", caB64
                )
                intentParts.addAll(extraIntentArgs)
                val startCmd = intentParts.joinToString(" ") { shellQuote(it) }
                client.execute(ShellCommandRequest(startCmd), serial)

                val deadline = System.currentTimeMillis() + LOG_TIMEOUT_MS
                var fullLogcat = ""
                var completed = false
                while (System.currentTimeMillis() < deadline) {
                    Thread.sleep(POLL_INTERVAL_MS)
                    fullLogcat = String(client.execute(ShellCommandRequest("logcat -d"), serial).stdout)
                    val lines = fullLogcat.lineSequence()
                        .filter { it.contains("NetworkWorker") }
                        .toList()
                    val joined = lines.joinToString("\n")
                    val hasFailure = joined.contains("Connection failed")
                    val hasSuccess = joined.contains("Response Code:") || joined.contains("OkHttp Response Code:")
                    val requestMatches = Regex("Request \\d+/$expectedRequestCount:").findAll(joined).count()
                    if (hasFailure || (hasSuccess && (expectedRequestCount <= 1 || requestMatches >= expectedRequestCount))) {
                        completed = true
                        break
                    }
                }
                if (!completed) {
                    logw("Timed out waiting for NetworkWorker completion (${LOG_TIMEOUT_MS}ms)")
                }

                workerLogs = fullLogcat.lineSequence()
                    .filter {
                        it.contains("NetworkWorker") ||
                            it.contains("NiapX509TrustManager") ||
                            it.contains("NiapCertValidator") ||
                            it.contains("OcspStapleValidator") ||
                            it.contains("NiapTlsPolicy")
                    }
                    .joinToString("\n")

                hiddenApiDenials = fullLogcat.lineSequence()
                    .filter {
                        it.contains("hiddenapi", ignoreCase = true) &&
                            it.contains("denied", ignoreCase = true) &&
                            (it.contains("com.example.niap") || it.contains("com.android.niap") || it.contains("ert.ext.testapp"))
                    }
                    .toList()
            }

            // Give s_server a brief moment to flush final trace lines before closing
            Thread.sleep(250)
            val serverOutput = server.stopAndReadOutput()
            activeServer = null

            logd("Worker logs:\n$workerLogs")
            ValidatorRunResult(
                workerLogs = workerLogs,
                serverOutput = serverOutput,
                hiddenApiDenials = hiddenApiDenials
            )
        } finally {
            server.close()
            if (activeServer === server) activeServer = null
            removeAdbReverse(serial, SERVER_PORT)
        }
    }

    private fun shellQuote(arg: String): String {
        return "'" + arg.replace("'", "'\"'\"'") + "'"
    }

    private data class ValidatorRunResult(
        val workerLogs: String,
        val serverOutput: String,
        val hiddenApiDenials: List<String>
    ) {
        val failed: Boolean
            get() = workerLogs.contains("Connection failed")
        val succeededWith200: Boolean
            get() = !failed && (
                workerLogs.contains("Response Code: 200") ||
                    workerLogs.contains("OkHttp Response Code: 200")
                )
    }

    private class OpenSslServerHandle private constructor(
        private val process: Process,
        private val logFile: File
    ) : AutoCloseable {

        fun stopAndReadOutput(): String {
            terminate()
            return if (logFile.isFile) logFile.readText() else ""
        }

        override fun close() {
            terminate()
            runCatching { logFile.delete() }
        }

        private fun terminate() {
            if (process.isAlive) {
                process.descendants().forEach { runCatching { it.destroy() } }
                process.destroy()
                if (!process.waitFor(2, TimeUnit.SECONDS)) {
                    process.descendants().forEach { runCatching { it.destroyForcibly() } }
                    process.destroyForcibly()
                    process.waitFor(2, TimeUnit.SECONDS)
                }
            }
        }

        companion object {
            fun start(
                opensslBin: String,
                port: Int,
                certFile: File,
                keyFile: File,
                extraArgs: List<String>,
                trace: Boolean
            ): OpenSslServerHandle {
                val logFile = Files.createTempFile("niap-sserver-", ".log").toFile()
                val baseCmd = mutableListOf(
                    opensslBin, "s_server",
                    "-accept", "127.0.0.1:$port",
                    "-cert", certFile.absolutePath,
                    "-key", keyFile.absolutePath,
                    "-www"
                )
                if (trace) {
                    baseCmd.add("-trace")
                }
                baseCmd.addAll(extraArgs)

                // On macOS, wrap trace mode in `script -q /dev/null` to avoid 4 KB stdout block buffering.
                val fullCmd = if (trace && File("/usr/bin/script").canExecute() &&
                    System.getProperty("os.name").contains("Mac", ignoreCase = true)
                ) {
                    listOf("/usr/bin/script", "-q", "/dev/null") + baseCmd
                } else {
                    baseCmd
                }

                val pb = ProcessBuilder(fullCmd)
                pb.redirectErrorStream(true)
                pb.redirectOutput(logFile)
                val proc = pb.start()
                // Close stdin so s_server doesn't block on EOF/input handling
                runCatching { proc.outputStream.close() }

                val handle = OpenSslServerHandle(proc, logFile)
                val deadline = System.currentTimeMillis() + 5_000L
                while (System.currentTimeMillis() < deadline) {
                    if (!proc.isAlive) {
                        val out = handle.stopAndReadOutput()
                        throw IllegalStateException("openssl s_server exited early on port $port:\n$out")
                    }
                    if (isPortListening(port)) {
                        return handle
                    }
                    Thread.sleep(100)
                }
                val out = handle.stopAndReadOutput()
                throw IllegalStateException("Timed out waiting for openssl s_server on port $port:\n$out")
            }

            private fun isPortListening(port: Int): Boolean {
                return try {
                    Socket().use { s ->
                        s.connect(InetSocketAddress("127.0.0.1", port), 200)
                        true
                    }
                } catch (_: Exception) {
                    false
                }
            }
        }
    }
}
