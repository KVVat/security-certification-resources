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
import org.junit.Assume
import org.junit.BeforeClass
import org.junit.Rule
import org.junit.Test
import org.junit.rules.ErrorCollector
import org.junit.rules.TestName
import org.junit.rules.TestWatcher
import java.io.File
import java.net.HttpURLConnection
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URL
import java.nio.file.Files
import java.util.concurrent.TimeUnit

@SFR("FIA_XCU_EXT", "Verify NiapCertManager EST enrollment and mTLS workflow", category = "network")
class CertManagerTest {

    companion object {
        private const val MANAGER_PKG = "com.example.niap.cert.ext.manager"
        private const val MANAGER_ACTIVITY = "$MANAGER_PKG/com.android.niap.cert.service.ManagerActivity"
        private const val ALIAS = "test_client_cert"

        private const val PORT_HTTP_CA = 8080
        private const val PORT_EST = 8443
        private const val PORT_MTLS_STAPLED = 8081
        private const val PORT_MTLS_NO_STAPLE = 8083

        private const val ENROLL_TIMEOUT_MS = 35_000L
        private const val MTLS_TIMEOUT_MS = 20_000L
        private const val POLL_INTERVAL_MS = 300L

        private lateinit var adbBin: String
        private lateinit var opensslBin: String

        private var managedServerProcess: Process? = null
        private var managedServerLog: File? = null
        private var noStaplePortAvailable: Boolean = false
        private var managerInstalled: Boolean = false
        private var lastSerial: String? = null

        @BeforeClass
        @JvmStatic
        fun setupSuite() {
            SFRCheckList.register("FIA_XCU_EXT.2.1", "Verify certificate acquisition via EST")
            SFRCheckList.register("FIA_XCU_EXT.2.2", "Verify mTLS client authentication with enrolled certificate")
            SFRCheckList.register("FIA_X509_EXT.2.2", "Verify mTLS rejects missing OCSP staple fail-closed")

            adbBin = resolveAdbBinary()
            opensslBin = resolveOpenSslBinary()
            managerInstalled = false

            ensureNativeEstServerReady()
        }

        @AfterClass
        @JvmStatic
        fun tearDownSuite() {
            lastSerial?.let { serial ->
                removeAllReverses(serial)
            }
            stopManagedServer()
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

        private fun findRunNativeScript(): File? {
            val candidates = mutableListOf<File>()
            System.getenv("NIAP_REPO_DIR")?.takeIf { it.isNotBlank() }?.let {
                candidates.add(File(it, "est-server/run_native.sh"))
            }
            val resourceDir = File(JUnitBridge.resourceDir)
            val workspaceParent = resourceDir.canonicalFile.parentFile?.parentFile?.parentFile
            if (workspaceParent != null) {
                candidates.add(File(workspaceParent, "niap-android-cert-ext-submission/est-server/run_native.sh"))
                candidates.add(File(workspaceParent, "niap-android-cert-ext/est-server/run_native.sh"))
            }
            candidates.add(File("est-server/run_native.sh"))
            return candidates.firstOrNull { it.isFile }
        }

        private fun ensureNativeEstServerReady() {
            if (isHealthOk() && isPortListening(PORT_EST) && isPortListening(PORT_MTLS_STAPLED)) {
                noStaplePortAvailable = isPortListening(PORT_MTLS_NO_STAPLE)
                logi(
                    "Detected running EST/mTLS server (8080/8443/8081 reachable; " +
                        "no-staple port $PORT_MTLS_NO_STAPLE available=$noStaplePortAvailable)"
                )
                return
            }

            val runScript = findRunNativeScript()
                ?: Assert.fail(
                    "EST server is not reachable on ports $PORT_HTTP_CA/$PORT_EST/$PORT_MTLS_STAPLED " +
                        "and est-server/run_native.sh was not found. Start it manually with: " +
                        "NO_STAPLE_PORT=$PORT_MTLS_NO_STAPLE ./est-server/run_native.sh"
                ).let { return }

            val estDir = runScript.parentFile
            val estBinaryCandidates = listOf(
                File(estDir, "build/libest/example/server/.libs/estserver"),
                File(estDir, "build/libest/example/server/estserver")
            )
            if (estBinaryCandidates.none { it.canExecute() }) {
                Assert.fail(
                    "EST server is not running and native libest binary is not built in ${estDir.absolutePath}. " +
                        "Run ./est-server/build_native.sh first, or start the server externally before running CertManagerTest."
                )
            }

            logi("Starting native EST/mTLS server via ${runScript.absolutePath} (NO_STAPLE_PORT=$PORT_MTLS_NO_STAPLE)")
            val logFile = Files.createTempFile("niap-est-native-", ".log").toFile()
            val pb = ProcessBuilder("bash", runScript.absolutePath)
            pb.directory(estDir)
            pb.environment()["OPENSSL"] = opensslBin
            pb.environment()["NO_STAPLE_PORT"] = PORT_MTLS_NO_STAPLE.toString()
            pb.redirectErrorStream(true)
            pb.redirectOutput(logFile)

            val proc = pb.start()
            runCatching { proc.outputStream.close() }
            managedServerProcess = proc
            managedServerLog = logFile

            val deadline = System.currentTimeMillis() + 15_000L
            while (System.currentTimeMillis() < deadline) {
                if (!proc.isAlive) {
                    val out = if (logFile.isFile) logFile.readText() else ""
                    stopManagedServer()
                    Assert.fail("est-server/run_native.sh exited early (code ${proc.exitValue()}):\n$out")
                }
                if (isHealthOk() &&
                    isPortListening(PORT_EST) &&
                    isPortListening(PORT_MTLS_STAPLED) &&
                    isPortListening(PORT_MTLS_NO_STAPLE)
                ) {
                    noStaplePortAvailable = true
                    logi("Native EST/mTLS server ready on ports $PORT_HTTP_CA, $PORT_EST, $PORT_MTLS_STAPLED, $PORT_MTLS_NO_STAPLE")
                    return
                }
                Thread.sleep(250)
            }

            val out = if (logFile.isFile) logFile.readText() else ""
            stopManagedServer()
            Assert.fail(
                "Timed out waiting for native EST/mTLS server on ports " +
                    "$PORT_HTTP_CA/$PORT_EST/$PORT_MTLS_STAPLED/$PORT_MTLS_NO_STAPLE:\n$out"
            )
        }

        private fun stopManagedServer() {
            val proc = managedServerProcess
            managedServerProcess = null
            if (proc != null) {
                logi("Stopping managed native EST/mTLS server...")
                proc.descendants().forEach { runCatching { it.destroy() } }
                runCatching { proc.destroy() }
                if (!proc.waitFor(3, TimeUnit.SECONDS)) {
                    proc.descendants().forEach { runCatching { it.destroyForcibly() } }
                    runCatching { proc.destroyForcibly() }
                    proc.waitFor(2, TimeUnit.SECONDS)
                }
            }
            managedServerLog?.let { runCatching { it.delete() } }
            managedServerLog = null
        }

        private fun isHealthOk(): Boolean {
            return try {
                val conn = URL("http://127.0.0.1:$PORT_HTTP_CA/health").openConnection() as HttpURLConnection
                conn.connectTimeout = 500
                conn.readTimeout = 500
                conn.responseCode == 200
            } catch (_: Exception) {
                false
            }
        }

        private fun isPortListening(port: Int): Boolean {
            return try {
                Socket().use { s ->
                    s.connect(InetSocketAddress("127.0.0.1", port), 300)
                    true
                }
            } catch (_: Exception) {
                false
            }
        }

        private fun runHostCommand(cmd: List<String>, timeoutSec: Long = 10): String {
            val pb = ProcessBuilder(cmd)
            pb.redirectErrorStream(true)
            val proc = pb.start()
            val out = proc.inputStream.bufferedReader().readText()
            if (!proc.waitFor(timeoutSec, TimeUnit.SECONDS)) {
                proc.destroyForcibly()
                throw IllegalStateException("Command timed out: ${cmd.joinToString(" ")}\n$out")
            }
            if (proc.exitValue() != 0) {
                throw IllegalStateException("Command failed (${proc.exitValue()}): ${cmd.joinToString(" ")}\n$out")
            }
            return out
        }

        private fun setupReverses(serial: String) {
            val ports = mutableListOf(PORT_HTTP_CA, PORT_EST, PORT_MTLS_STAPLED)
            if (noStaplePortAvailable) ports.add(PORT_MTLS_NO_STAPLE)
            for (port in ports) {
                runHostCommand(listOf(adbBin, "-s", serial, "reverse", "tcp:$port", "tcp:$port"))
            }
            logi("Configured adb reverse for ports: ${ports.joinToString(", ")}")
        }

        private fun removeAllReverses(serial: String) {
            for (port in listOf(PORT_HTTP_CA, PORT_EST, PORT_MTLS_STAPLED, PORT_MTLS_NO_STAPLE)) {
                runCatching {
                    runHostCommand(listOf(adbBin, "-s", serial, "reverse", "--remove", "tcp:$port"))
                }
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

    @After
    fun tearDownEach() {
        val serial = adb.deviceSerial
        runBlocking {
            runCatching {
                client.execute(ShellCommandRequest("am force-stop $MANAGER_PKG"), serial)
            }
        }
    }

    @Test
    fun testEstEnrollmentFlow() {
        logi("Starting testEstEnrollmentFlow (FIA_XCU_EXT.2.1 / FIA_X509_EXT.3.1-3.2)")
        val serial = adb.deviceSerial
        lastSerial = serial
        ensureManagerInstalled(serial)
        setupReverses(serial)

        val result = runEnrollment(serial)
        assertNoHiddenApiDenials(result.hiddenApiDenials)
        errs.checkThat(
            a.msg("EST enrollment workflow should complete and enter READY state"),
            result.logs.contains("Enrollment succeeded: READY"),
            IsEqual(true)
        )
        logp("EST enrollment completed with state READY")
        SFRCheckList.pass("FIA_XCU_EXT.2.1")
    }

    @Test
    fun testEnrollAndVerifyMtls() {
        logi("Starting testEnrollAndVerifyMtls (FIA_XCU_EXT.2.2 + OCSP stapling on port $PORT_MTLS_STAPLED)")
        val serial = adb.deviceSerial
        lastSerial = serial
        ensureManagerInstalled(serial)
        setupReverses(serial)

        val enrollRes = runEnrollment(serial)
        assertNoHiddenApiDenials(enrollRes.hiddenApiDenials)
        Assert.assertTrue(
            "Enrollment must succeed before mTLS verification.\nLogs:\n${enrollRes.logs}",
            enrollRes.logs.contains("Enrollment succeeded: READY")
        )
        logi("Enrollment confirmed: READY; running verifyMtls against https://localhost:$PORT_MTLS_STAPLED/protected/")

        val mtlsRes = runVerifyMtls(serial, "https://localhost:$PORT_MTLS_STAPLED/protected/")
        assertNoHiddenApiDenials(mtlsRes.hiddenApiDenials)
        errs.checkThat(
            a.msg("mTLS against OCSP-stapled endpoint (:$PORT_MTLS_STAPLED) should return HTTP 200"),
            mtlsRes.logs.contains("MTLS_RESULT: HTTP 200"),
            IsEqual(true)
        )
        logp("mTLS verified with HTTP 200 against OCSP-stapled endpoint (:$PORT_MTLS_STAPLED)")
        SFRCheckList.pass("FIA_XCU_EXT.2.2")
    }

    @Test
    fun testVerifyMtlsRejectsMissingOcspStaple() {
        Assume.assumeTrue(
            "No-staple mTLS endpoint on port $PORT_MTLS_NO_STAPLE is not running; " +
                "start est-server/run_native.sh with NO_STAPLE_PORT=$PORT_MTLS_NO_STAPLE to run this check.",
            noStaplePortAvailable
        )
        logi("Starting testVerifyMtlsRejectsMissingOcspStaple (FIA_X509_EXT.2.2 on port $PORT_MTLS_NO_STAPLE)")
        val serial = adb.deviceSerial
        lastSerial = serial
        ensureManagerInstalled(serial)
        setupReverses(serial)

        val enrollRes = runEnrollment(serial)
        assertNoHiddenApiDenials(enrollRes.hiddenApiDenials)
        Assert.assertTrue(
            "Enrollment must succeed before negative mTLS verification.\nLogs:\n${enrollRes.logs}",
            enrollRes.logs.contains("Enrollment succeeded: READY")
        )

        val mtlsRes = runVerifyMtls(serial, "https://localhost:$PORT_MTLS_NO_STAPLE/protected/")
        assertNoHiddenApiDenials(mtlsRes.hiddenApiDenials)
        errs.checkThat(
            a.msg("mTLS without OCSP staple (:$PORT_MTLS_NO_STAPLE) must fail with MTLS_RESULT: ERROR"),
            mtlsRes.logs.contains("MTLS_RESULT: ERROR"),
            IsEqual(true)
        )
        errs.checkThat(
            a.msg("mTLS without OCSP staple must fail closed with 'Revocation status unavailable'"),
            mtlsRes.logs.contains("Revocation status unavailable"),
            IsEqual(true)
        )
        logp("mTLS without OCSP staple (:$PORT_MTLS_NO_STAPLE) rejected fail-closed per FIA_X509_EXT.2.2")
        SFRCheckList.pass("FIA_X509_EXT.2.2")
    }

    // -------------------------------------------------------------------------
    // Helpers
    // -------------------------------------------------------------------------

    private fun ensureManagerInstalled(serial: String) {
        if (managerInstalled) return
        val serviceApk = File(JUnitBridge.resourceDir, "cert-manager-debug.apk")
        Assert.assertTrue("Missing APK in TestBed resources: ${serviceApk.absolutePath}", serviceApk.isFile)
        logi("Installing cert-manager-debug.apk on $serial")
        runBlocking {
            val ret = AdamUtils.installApk(client, serial, serviceApk, true)
            Assert.assertTrue("Failed to install cert-manager-debug.apk: $ret", ret.startsWith("Success"))
        }
        managerInstalled = true
    }

    private fun runEnrollment(serial: String): ManagerRunResult {
        return runBlocking {
            client.execute(ShellCommandRequest("am force-stop $MANAGER_PKG"), serial)
            client.execute(ShellCommandRequest("logcat -c"), serial)

            val enrollCmd = "am start -a android.intent.action.MAIN --activity-clear-task " +
                "-n $MANAGER_ACTIVITY " +
                "-e action enroll " +
                "-e alias $ALIAS " +
                "-e estUrl https://localhost:$PORT_EST/.well-known/est/ " +
                "-e authToken estuser:estpwd " +
                "-e subjectDn CN=TestUser " +
                "-e caPemUrl http://localhost:$PORT_HTTP_CA/cacert.pem"
            client.execute(ShellCommandRequest(enrollCmd), serial)

            pollManagerLogcat(
                serial = serial,
                timeoutMs = ENROLL_TIMEOUT_MS,
                doneMarkers = listOf("Enrollment succeeded: READY", "Enrollment failed:")
            )
        }
    }

    private fun runVerifyMtls(serial: String, protectedUrl: String): ManagerRunResult {
        return runBlocking {
            client.execute(ShellCommandRequest("am force-stop $MANAGER_PKG"), serial)
            client.execute(ShellCommandRequest("logcat -c"), serial)

            val mtlsCmd = "am start -a android.intent.action.MAIN --activity-clear-task " +
                "-n $MANAGER_ACTIVITY " +
                "-e action verifyMtls " +
                "-e alias $ALIAS " +
                "-e protectedUrl $protectedUrl " +
                "-e caPemUrl http://localhost:$PORT_HTTP_CA/cacert.pem"
            client.execute(ShellCommandRequest(mtlsCmd), serial)

            pollManagerLogcat(
                serial = serial,
                timeoutMs = MTLS_TIMEOUT_MS,
                doneMarkers = listOf("MTLS_RESULT:")
            )
        }
    }

    private suspend fun pollManagerLogcat(
        serial: String,
        timeoutMs: Long,
        doneMarkers: List<String>
    ): ManagerRunResult {
        val deadline = System.currentTimeMillis() + timeoutMs
        var fullLogcat = ""
        var completed = false
        while (System.currentTimeMillis() < deadline) {
            Thread.sleep(POLL_INTERVAL_MS)
            fullLogcat = String(client.execute(ShellCommandRequest("logcat -d"), serial).stdout)
            if (doneMarkers.any { fullLogcat.contains(it) }) {
                completed = true
                break
            }
        }
        if (!completed) {
            logw("Timed out waiting for ManagerActivity completion (${timeoutMs}ms)")
        }

        val relevant = fullLogcat.lineSequence()
            .filter {
                it.contains("ManagerActivity") ||
                    it.contains("EstClient") ||
                    it.contains("NiapCertOrchestrator") ||
                    it.contains("NiapCertService") ||
                    it.contains("NiapCertManager") ||
                    it.contains("NiapX509TrustManager") ||
                    it.contains("NiapCertValidator") ||
                    it.contains("CertValidator")
            }
            .joinToString("\n")

        val hiddenApiDenials = fullLogcat.lineSequence()
            .filter {
                it.contains("hiddenapi", ignoreCase = true) &&
                    it.contains("denied", ignoreCase = true) &&
                    (it.contains("com.example.niap") || it.contains("com.android.niap") || it.contains("ert.ext.manager"))
            }
            .toList()

        logd("Manager logs:\n$relevant")
        return ManagerRunResult(relevant, hiddenApiDenials)
    }

    private fun assertNoHiddenApiDenials(denials: List<String>) {
        if (denials.isNotEmpty()) {
            loge("Hidden-API denials detected:\n${denials.joinToString("\n")}")
        }
        errs.checkThat(
            a.msg("cert-manager must have zero hiddenapi denials on stock-policy device"),
            denials.isEmpty(),
            IsEqual(true)
        )
    }

    private data class ManagerRunResult(
        val logs: String,
        val hiddenApiDenials: List<String>
    )
}
