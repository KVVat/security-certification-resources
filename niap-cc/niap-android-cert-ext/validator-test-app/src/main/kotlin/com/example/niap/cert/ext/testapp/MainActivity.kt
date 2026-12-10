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

import android.content.pm.ApplicationInfo
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.provider.OpenableColumns
import android.security.KeyChain
import android.util.Log
import android.view.View
import android.widget.AdapterView
import android.widget.ArrayAdapter
import android.widget.TextView
import androidx.activity.ComponentActivity
import androidx.activity.result.contract.ActivityResultContracts
import androidx.work.OneTimeWorkRequest
import androidx.work.WorkInfo
import androidx.work.WorkManager
import com.android.niap.cert.validator.NiapTlsPolicy
import com.example.niap.cert.ext.testapp.databinding.ActivityMainBinding
import java.io.File
import java.util.UUID
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors

class MainActivity : ComponentActivity() {

    private var binding: ActivityMainBinding? = null
    private val ioExecutor: ExecutorService = Executors.newSingleThreadExecutor()

    private var activeWorkId: UUID? = null
    private var importedCaPath: String? = null
    private var importedCaName: String? = null
    private var clientCredential: ClientCredentialState = ClientCredentialState()
    private var lastResultsText: String? = null
    private var suppressNextSpinnerSelection: Boolean = false
    private var isAutomationMode: Boolean = false

    private val pickCaLauncher =
        registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri: Uri? ->
            if (uri != null) {
                importDocument(uri, IMPORTED_CA_FILE, isCa = true)
            }
        }

    private val pickP12Launcher =
        registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri: Uri? ->
            if (uri != null) {
                importDocument(uri, IMPORTED_P12_FILE, isCa = false)
            }
        }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val buildId =
            "v${BuildConfig.VERSION_NAME} (${BuildConfig.FLAVOR}, ${BuildConfig.GIT_SHA}, ${BuildConfig.BUILD_TIME})"
        Log.i(TAG, "Build: $buildId")
        Log.d(TAG, "Build Time: ${BuildConfig.BUILD_TIME}")

        val openUrlExtra = intent?.getStringExtra("openurl")
        isAutomationMode = !openUrlExtra.isNullOrBlank()

        if (isAutomationMode) {
            runAutomationMode(openUrlExtra!!, buildId, savedInstanceState)
        } else {
            setupInteractiveMode(buildId, savedInstanceState)
        }
    }

    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        activeWorkId?.let { outState.putString(STATE_ACTIVE_WORK_ID, it.toString()) }
        importedCaPath?.let { outState.putString(STATE_CA_PATH, it) }
        importedCaName?.let { outState.putString(STATE_CA_NAME, it) }
        clientCredential.p12Path?.let { outState.putString(STATE_P12_PATH, it) }
        clientCredential.p12Name?.let { outState.putString(STATE_P12_NAME, it) }
        clientCredential.keyChainAlias?.let { outState.putString(STATE_KEYCHAIN_ALIAS, it) }
        lastResultsText?.let { outState.putString(STATE_RESULTS_TEXT, it) }
    }

    override fun onDestroy() {
        super.onDestroy()
        ioExecutor.shutdown()
    }

    // -------------------------------------------------------------------------
    // Automation mode: preserves exact adb/intent behavior when `openurl` is set
    // -------------------------------------------------------------------------

    private fun runAutomationMode(url: String, buildId: String, savedInstanceState: Bundle?) {
        setContentView(android.R.layout.simple_list_item_1)
        val textView = findViewById<TextView>(android.R.id.text1)

        val type = intent.getStringExtra("type") ?: TestRequestConfig.TYPE_HTTP
        val caB64 = intent.getStringExtra("ca_b64")
        val clientP12B64 = intent.getStringExtra("client_p12_b64")
        val clientP12Pass =
            intent.getStringExtra("client_p12_pass") ?: TestRequestConfig.DEFAULT_P12_PASSWORD
        val clientKeyChainAlias =
            intent.getStringExtra(ValidatorTestConfig.KEY_CLIENT_KEYCHAIN_ALIAS)
        val repeat = (intent.getStringExtra("repeat")?.toIntOrNull()
            ?: intent.getIntExtra("repeat", 1)).coerceAtLeast(1)
        val forceTls12Wire = intent.getBooleanExtra("force_tls12_wire", false) ||
            intent.getStringExtra("force_tls12_wire")?.let {
                it.equals("true", ignoreCase = true) || it == "1"
            } == true

        if (forceTls12Wire) {
            Log.w(TAG, "TEST MODE: forcing TLS 1.2 wire-capture OCSP path")
        }
        Log.d(
            TAG,
            "URL to test: $url with type: $type repeat=$repeat " +
                "forceTls12Wire=$forceTls12Wire " +
                "hasCa=${!caB64.isNullOrEmpty()} " +
                "hasClientCert=${!clientP12B64.isNullOrEmpty() || !clientKeyChainAlias.isNullOrBlank()}"
        )

        val modeBanner =
            if (forceTls12Wire) "\nTEST MODE: forcing TLS 1.2 wire-capture OCSP path" else ""
        textView.text = "Build: $buildId$modeBanner\nTesting $url using $type (repeat=$repeat)..."

        val workManager = WorkManager.getInstance(applicationContext)
        val restoredId = savedInstanceState?.getString(STATE_ACTIVE_WORK_ID)?.let {
            runCatching { UUID.fromString(it) }.getOrNull()
        }

        val workId = if (restoredId != null) {
            restoredId
        } else {
            val config = TestRequestConfig(
                url = url,
                type = type,
                repeat = repeat,
                forceTls12Wire = forceTls12Wire,
                caB64 = caB64,
                clientP12B64 = clientP12B64,
                clientP12Pass = clientP12Pass,
                clientKeyChainAlias = clientKeyChainAlias
            )
            val workRequest = OneTimeWorkRequest.Builder(NetworkWorker::class.java)
                .setInputData(ValidatorTestConfig.buildWorkData(config))
                .build()
            Log.d(TAG, "Enqueuing NetworkWorker...")
            workManager.cancelAllWork()
            workManager.enqueue(workRequest)
            workRequest.id
        }
        activeWorkId = workId

        workManager.getWorkInfoByIdLiveData(workId)
            .observe(this) { workInfo ->
                if (workInfo != null && workInfo.state.isFinished) {
                    val status = workInfo.state.name
                    val results = workInfo.outputData.getStringArray(ValidatorTestConfig.KEY_RESULTS)
                    val error = workInfo.outputData.getString(ValidatorTestConfig.KEY_ERROR)
                    textView.text = buildString {
                        append("Build: ")
                        append(buildId)
                        append(modeBanner)
                        append("\nResult: ")
                        append(status)
                        if (!results.isNullOrEmpty()) {
                            append("\n\n")
                            append(results.joinToString("\n\n"))
                        }
                        if (error != null) {
                            append("\n\nError: ")
                            append(error)
                        }
                    }
                }
            }
    }

    // -------------------------------------------------------------------------
    // Interactive mode: manual evaluation UI when launched without `openurl`
    // -------------------------------------------------------------------------

    private fun setupInteractiveMode(buildId: String, savedInstanceState: Bundle?) {
        val ui = ActivityMainBinding.inflate(layoutInflater)
        binding = ui
        setContentView(ui.root)

        ui.headerBuildInfo.text = buildId
        refreshCapabilityHeader()

        // Debuggable-only test hook checkbox
        val isDebuggable = (applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE) != 0
        ui.forceTls12WireCheckbox.visibility = if (isDebuggable) View.VISIBLE else View.GONE

        // Restore imported credential state (from instance state or persisted app-private files)
        restoreCredentialState(savedInstanceState)

        // Populate target preset spinner
        val presetLabels = ValidatorTestConfig.TARGET_PRESETS.map { it.label }
        val adapter = ArrayAdapter(this, android.R.layout.simple_spinner_item, presetLabels)
        adapter.setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item)
        ui.presetSpinner.adapter = adapter

        if (savedInstanceState != null) {
            suppressNextSpinnerSelection = true
            lastResultsText = savedInstanceState.getString(STATE_RESULTS_TEXT)
            if (!lastResultsText.isNullOrEmpty()) {
                ui.resultsTextView.text = lastResultsText
            }
        } else {
            val defaultPreset = ValidatorTestConfig.TARGET_PRESETS.first()
            ui.urlEditText.setText(defaultPreset.url)
            ui.presetNoteText.text = defaultPreset.note
        }

        ui.presetSpinner.onItemSelectedListener = object : AdapterView.OnItemSelectedListener {
            override fun onItemSelected(
                parent: AdapterView<*>?,
                view: View?,
                position: Int,
                id: Long
            ) {
                val preset = ValidatorTestConfig.TARGET_PRESETS.getOrNull(position) ?: return
                ui.presetNoteText.text = preset.note
                if (suppressNextSpinnerSelection) {
                    suppressNextSpinnerSelection = false
                    return
                }
                if (preset.url.isNotEmpty()) {
                    ui.urlEditText.setText(preset.url)
                }
            }

            override fun onNothingSelected(parent: AdapterView<*>?) = Unit
        }

        // SAF import & clear buttons
        ui.importCaButton.setOnClickListener {
            pickCaLauncher.launch(arrayOf("*/*"))
        }
        ui.clearCaButton.setOnClickListener {
            clearImportedCredential(isCa = true)
        }
        ui.importP12Button.setOnClickListener {
            pickP12Launcher.launch(arrayOf("*/*"))
        }
        ui.chooseKeyChainButton.setOnClickListener {
            KeyChain.choosePrivateKeyAlias(
                this,
                { alias ->
                    if (!alias.isNullOrEmpty()) {
                        onKeyChainAliasSelected(alias)
                    }
                },
                arrayOf("EC", "RSA"),
                null,
                null as Uri?,
                null
            )
        }
        ui.clearP12Button.setOnClickListener {
            clearImportedCredential(isCa = false)
        }

        // Run & cancel buttons
        ui.runButton.setOnClickListener {
            startInteractiveRun()
        }
        ui.cancelButton.setOnClickListener {
            activeWorkId?.let { id ->
                WorkManager.getInstance(applicationContext).cancelWorkById(id)
            }
        }

        // Re-observe any in-flight worker across configuration changes
        val restoredWorkId = savedInstanceState?.getString(STATE_ACTIVE_WORK_ID)?.let {
            runCatching { UUID.fromString(it) }.getOrNull()
        }
        if (restoredWorkId != null) {
            activeWorkId = restoredWorkId
            observeInteractiveWork(restoredWorkId)
        }
    }

    private fun refreshCapabilityHeader() {
        val ui = binding ?: return
        ui.headerCapabilityInfo.text = ValidatorTestConfig.formatCapabilitySummary(
            sdkInt = Build.VERSION.SDK_INT,
            isPublicStapleApiAvailable = NiapTlsPolicy.isPublicStapleApiAvailable,
            isForceTls12WireEnabled = NiapTlsPolicy.isForceTls12WireCaptureEnabled
        )
    }

    private fun restoreCredentialState(savedInstanceState: Bundle?) {
        val prefs = getSharedPreferences(PREFS_NAME, MODE_PRIVATE)
        val caPath = savedInstanceState?.getString(STATE_CA_PATH)
            ?: prefs.getString(STATE_CA_PATH, null)
        val caName = savedInstanceState?.getString(STATE_CA_NAME)
            ?: prefs.getString(STATE_CA_NAME, null)
        if (!caPath.isNullOrEmpty() && File(caPath).isFile) {
            importedCaPath = caPath
            importedCaName = caName ?: File(caPath).name
        }

        val keyChainAlias = savedInstanceState?.getString(STATE_KEYCHAIN_ALIAS)
            ?: prefs.getString(STATE_KEYCHAIN_ALIAS, null)
        val p12Path = savedInstanceState?.getString(STATE_P12_PATH)
            ?: prefs.getString(STATE_P12_PATH, null)
        val p12Name = savedInstanceState?.getString(STATE_P12_NAME)
            ?: prefs.getString(STATE_P12_NAME, null)
        clientCredential = when {
            !keyChainAlias.isNullOrEmpty() -> ClientCredentialState(keyChainAlias = keyChainAlias)
            !p12Path.isNullOrEmpty() && File(p12Path).isFile -> ClientCredentialState(
                p12Path = p12Path,
                p12Name = p12Name ?: File(p12Path).name
            )
            else -> ClientCredentialState()
        }

        updateCredentialViews()
    }

    private fun updateCredentialViews() {
        val ui = binding ?: return
        if (importedCaPath != null) {
            ui.caStatusText.text = getString(R.string.imported_label, importedCaName ?: IMPORTED_CA_FILE)
            ui.clearCaButton.isEnabled = true
        } else {
            ui.caStatusText.setText(R.string.ca_none)
            ui.clearCaButton.isEnabled = false
        }

        when {
            clientCredential.keyChainAlias != null -> {
                ui.p12StatusText.text = getString(R.string.keychain_label, clientCredential.keyChainAlias)
                ui.clearP12Button.isEnabled = true
            }
            clientCredential.p12Path != null -> {
                ui.p12StatusText.text = getString(
                    R.string.imported_label,
                    clientCredential.p12Name ?: IMPORTED_P12_FILE
                )
                ui.clearP12Button.isEnabled = true
            }
            else -> {
                ui.p12StatusText.setText(R.string.p12_none)
                ui.clearP12Button.isEnabled = false
            }
        }
    }

    private fun onKeyChainAliasSelected(alias: String) {
        runOnUiThread {
            val previousP12Path = clientCredential.p12Path
            clientCredential = clientCredential.withKeyChainAlias(alias)
            val prefs = getSharedPreferences(PREFS_NAME, MODE_PRIVATE)
            prefs.edit()
                .putString(STATE_KEYCHAIN_ALIAS, alias)
                .remove(STATE_P12_PATH)
                .remove(STATE_P12_NAME)
                .apply()
            updateCredentialViews()

            if (!previousP12Path.isNullOrEmpty()) {
                ioExecutor.execute {
                    runCatching { File(previousP12Path).delete() }
                }
            }
        }
    }

    private fun importDocument(uri: Uri, targetFileName: String, isCa: Boolean) {
        val displayName = queryDisplayName(uri) ?: targetFileName
        ioExecutor.execute {
            try {
                val destFile = File(filesDir, targetFileName)
                contentResolver.openInputStream(uri)?.use { input ->
                    destFile.outputStream().use { output ->
                        val buffer = ByteArray(8192)
                        var total = 0L
                        while (true) {
                            val n = input.read(buffer)
                            if (n < 0) break
                            total += n
                            if (total > MAX_IMPORT_BYTES) {
                                throw IllegalArgumentException("File exceeds maximum size (${MAX_IMPORT_BYTES / 1024} KiB)")
                            }
                            output.write(buffer, 0, n)
                        }
                    }
                } ?: throw IllegalStateException("Unable to open selected document")

                val prefs = getSharedPreferences(PREFS_NAME, MODE_PRIVATE)
                prefs.edit().apply {
                    if (isCa) {
                        putString(STATE_CA_PATH, destFile.absolutePath)
                        putString(STATE_CA_NAME, displayName)
                    } else {
                        putString(STATE_P12_PATH, destFile.absolutePath)
                        putString(STATE_P12_NAME, displayName)
                        remove(STATE_KEYCHAIN_ALIAS)
                    }
                }.apply()

                runOnUiThread {
                    if (isCa) {
                        importedCaPath = destFile.absolutePath
                        importedCaName = displayName
                    } else {
                        clientCredential = clientCredential.withPkcs12(destFile.absolutePath, displayName)
                    }
                    updateCredentialViews()
                }
            } catch (e: Exception) {
                Log.e(TAG, "Failed to import document", e)
                runOnUiThread {
                    setResultsText(getString(R.string.import_failed, e.message ?: e.javaClass.simpleName))
                }
            }
        }
    }

    private fun clearImportedCredential(isCa: Boolean) {
        val pathToDelete = if (isCa) importedCaPath else clientCredential.p12Path
        if (isCa) {
            importedCaPath = null
            importedCaName = null
        } else {
            clientCredential = clientCredential.cleared()
        }
        val prefs = getSharedPreferences(PREFS_NAME, MODE_PRIVATE)
        prefs.edit().apply {
            if (isCa) {
                remove(STATE_CA_PATH)
                remove(STATE_CA_NAME)
            } else {
                remove(STATE_P12_PATH)
                remove(STATE_P12_NAME)
                remove(STATE_KEYCHAIN_ALIAS)
            }
        }.apply()
        updateCredentialViews()

        if (!pathToDelete.isNullOrEmpty()) {
            ioExecutor.execute {
                runCatching { File(pathToDelete).delete() }
            }
        }
    }

    private fun queryDisplayName(uri: Uri): String? {
        return runCatching {
            contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)
                ?.use { cursor ->
                    if (cursor.moveToFirst()) {
                        val idx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                        if (idx >= 0) cursor.getString(idx) else null
                    } else {
                        null
                    }
                }
        }.getOrNull()
    }

    private fun startInteractiveRun() {
        val ui = binding ?: return
        val url = ui.urlEditText.text?.toString()?.trim().orEmpty()
        if (url.isEmpty()) {
            setResultsText(getString(R.string.error_empty_url))
            return
        }

        val type = if (ui.radioOkHttp.isChecked) {
            TestRequestConfig.TYPE_OKHTTP3
        } else {
            TestRequestConfig.TYPE_HTTP
        }
        val repeat = ValidatorTestConfig.parseRepeatCount(ui.repeatEditText.text?.toString(), fallback = 1)
        ui.repeatEditText.setText(repeat.toString())

        val isDebuggable = (applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE) != 0
        val forceTls12Wire = isDebuggable && ui.forceTls12WireCheckbox.isChecked
        val p12Pass = ui.p12PasswordEditText.text?.toString()
            ?.takeIf { it.isNotEmpty() }
            ?: TestRequestConfig.DEFAULT_P12_PASSWORD

        val config = TestRequestConfig(
            url = url,
            type = type,
            repeat = repeat,
            forceTls12Wire = forceTls12Wire,
            caPath = importedCaPath,
            clientP12Path = clientCredential.p12Path,
            clientP12Pass = p12Pass,
            clientKeyChainAlias = clientCredential.keyChainAlias
        )

        val workRequest = OneTimeWorkRequest.Builder(NetworkWorker::class.java)
            .setInputData(ValidatorTestConfig.buildWorkData(config))
            .build()

        val workManager = WorkManager.getInstance(applicationContext)
        workManager.cancelAllWork()
        workManager.enqueue(workRequest)

        activeWorkId = workRequest.id
        ui.runButton.isEnabled = false
        ui.cancelButton.isEnabled = true
        setResultsText(getString(R.string.status_running, url, type, repeat))

        observeInteractiveWork(workRequest.id)
    }

    private fun observeInteractiveWork(workId: UUID) {
        val workManager = WorkManager.getInstance(applicationContext)
        workManager.getWorkInfoByIdLiveData(workId)
            .observe(this) { workInfo ->
                if (workInfo == null || workInfo.id != activeWorkId) return@observe
                renderWorkInfo(workInfo)
            }
    }

    private fun renderWorkInfo(workInfo: WorkInfo) {
        val ui = binding ?: return
        val progressLines = workInfo.progress.getStringArray(ValidatorTestConfig.KEY_RESULTS)
        val outputLines = workInfo.outputData.getStringArray(ValidatorTestConfig.KEY_RESULTS)
        val error = workInfo.outputData.getString(ValidatorTestConfig.KEY_ERROR)

        when (workInfo.state) {
            WorkInfo.State.ENQUEUED, WorkInfo.State.RUNNING, WorkInfo.State.BLOCKED -> {
                ui.runButton.isEnabled = false
                ui.cancelButton.isEnabled = true
                if (!progressLines.isNullOrEmpty()) {
                    setResultsText(
                        "Running…\n\n" + progressLines.joinToString("\n\n")
                    )
                }
            }
            WorkInfo.State.SUCCEEDED -> {
                ui.runButton.isEnabled = true
                ui.cancelButton.isEnabled = false
                refreshCapabilityHeader()
                val body = outputLines?.joinToString("\n\n").orEmpty()
                setResultsText(
                    buildString {
                        append(getString(R.string.status_succeeded))
                        if (body.isNotEmpty()) {
                            append("\n\n")
                            append(body)
                        }
                    }
                )
            }
            WorkInfo.State.FAILED -> {
                ui.runButton.isEnabled = true
                ui.cancelButton.isEnabled = false
                refreshCapabilityHeader()
                val body = outputLines?.joinToString("\n\n").orEmpty()
                setResultsText(
                    buildString {
                        append(getString(R.string.status_failed))
                        if (body.isNotEmpty()) {
                            append("\n\n")
                            append(body)
                        }
                        if (!error.isNullOrEmpty()) {
                            append("\n\nError:\n")
                            append(error)
                        }
                    }
                )
            }
            WorkInfo.State.CANCELLED -> {
                ui.runButton.isEnabled = true
                ui.cancelButton.isEnabled = false
                refreshCapabilityHeader()
                setResultsText(getString(R.string.status_cancelled))
            }
        }
    }

    private fun setResultsText(text: String) {
        lastResultsText = text
        binding?.resultsTextView?.text = text
    }

    companion object {
        private const val TAG = "TestApp"
        private const val PREFS_NAME = "validator_ui_prefs"
        private const val IMPORTED_CA_FILE = "imported_ca.bin"
        private const val IMPORTED_P12_FILE = "imported_client.p12"
        private const val MAX_IMPORT_BYTES = 2L * 1024L * 1024L

        private const val STATE_ACTIVE_WORK_ID = "active_work_id"
        private const val STATE_CA_PATH = "ca_path"
        private const val STATE_CA_NAME = "ca_name"
        private const val STATE_P12_PATH = "p12_path"
        private const val STATE_P12_NAME = "p12_name"
        private const val STATE_KEYCHAIN_ALIAS = "keychain_alias"
        private const val STATE_RESULTS_TEXT = "results_text"
    }
}
