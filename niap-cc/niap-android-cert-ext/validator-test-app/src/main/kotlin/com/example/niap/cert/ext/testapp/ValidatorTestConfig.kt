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

import androidx.work.Data

data class TargetPreset(
    val label: String,
    val url: String,
    val note: String
)

data class ClientCredentialState(
    val p12Path: String? = null,
    val p12Name: String? = null,
    val keyChainAlias: String? = null
) {
    val hasCredential: Boolean
        get() = !p12Path.isNullOrEmpty() || !keyChainAlias.isNullOrEmpty()

    fun withPkcs12(path: String, displayName: String): ClientCredentialState =
        ClientCredentialState(p12Path = path, p12Name = displayName, keyChainAlias = null)

    fun withKeyChainAlias(alias: String): ClientCredentialState =
        ClientCredentialState(p12Path = null, p12Name = null, keyChainAlias = alias)

    fun cleared(): ClientCredentialState = ClientCredentialState()
}

data class TestRequestConfig(
    val url: String,
    val type: String = TYPE_HTTP,
    val repeat: Int = 1,
    val forceTls12Wire: Boolean = false,
    val caB64: String? = null,
    val caPath: String? = null,
    val clientP12B64: String? = null,
    val clientP12Path: String? = null,
    val clientP12Pass: String = DEFAULT_P12_PASSWORD,
    val clientKeyChainAlias: String? = null
) {
    companion object {
        const val TYPE_HTTP = "http"
        const val TYPE_OKHTTP3 = "okhttp3"
        const val DEFAULT_P12_PASSWORD = "changeit"
        const val MAX_REPEAT = 100
    }
}

object ValidatorTestConfig {

    const val KEY_URL = "url"
    const val KEY_TYPE = "type"
    const val KEY_REPEAT = "repeat"
    const val KEY_FORCE_TLS12_WIRE = "force_tls12_wire"
    const val KEY_CA_B64 = "ca_b64"
    const val KEY_CA_PATH = "ca_path"
    const val KEY_CLIENT_P12_B64 = "client_p12_b64"
    const val KEY_CLIENT_P12_PATH = "client_p12_path"
    const val KEY_CLIENT_P12_PASS = "client_p12_pass"
    const val KEY_CLIENT_KEYCHAIN_ALIAS = "client_keychain_alias"

    const val KEY_ERROR = "error"
    const val KEY_RESULTS = "results"
    const val KEY_LAST_RESPONSE_CODE = "last_response_code"

    private const val PUBLIC_SITE_NOTE =
        "Public example: expected to succeed only if the server meets the NIAP TLS/X.509 profile " +
            "and staples a compliant OCSP response."

    val TARGET_PRESETS: List<TargetPreset> = listOf(
        TargetPreset(
            label = "Local TLS repro (localhost:9443)",
            url = "https://localhost:9443/",
            note = "tools/tls-lab-repro OpenSSL server; requires `adb reverse tcp:9443 tcp:9443` " +
                "and importing the test CA."
        ),
        TargetPreset(
            label = "Local EST server (localhost:8443)",
            url = "https://localhost:8443/.well-known/est/cacerts",
            note = "Local mock EST server; requires `adb reverse tcp:8443 tcp:8443` and importing the EST CA."
        ),
        TargetPreset(
            label = "Local mTLS endpoint (localhost:8081)",
            url = "https://localhost:8081/protected/",
            note = "Local mTLS test endpoint; requires `adb reverse tcp:8081 tcp:8081`, " +
                "server CA, and client PKCS#12."
        ),
        TargetPreset(
            label = "NIST CSRC (csrc.nist.gov)",
            url = "https://csrc.nist.gov",
            note = PUBLIC_SITE_NOTE
        ),
        TargetPreset(
            label = "White House (www.whitehouse.gov)",
            url = "https://www.whitehouse.gov",
            note = PUBLIC_SITE_NOTE
        ),
        TargetPreset(
            label = "Google (www.google.com)",
            url = "https://www.google.com",
            note = PUBLIC_SITE_NOTE
        ),
        TargetPreset(
            label = "Wikipedia (www.wikipedia.org)",
            url = "https://www.wikipedia.org",
            note = PUBLIC_SITE_NOTE
        ),
        TargetPreset(
            label = "Example (example.com)",
            url = "https://example.com",
            note = PUBLIC_SITE_NOTE
        ),
        TargetPreset(
            label = "Custom URL",
            url = "",
            note = "Enter any target HTTPS URL below."
        )
    )

    fun normalizeType(raw: String?): String =
        if (raw.equals(TestRequestConfig.TYPE_OKHTTP3, ignoreCase = true)) {
            TestRequestConfig.TYPE_OKHTTP3
        } else {
            TestRequestConfig.TYPE_HTTP
        }

    fun parseRepeatCount(raw: String?, fallback: Int = 1): Int {
        val parsed = raw?.trim()?.toIntOrNull() ?: fallback
        return parsed.coerceIn(1, TestRequestConfig.MAX_REPEAT)
    }

    fun buildWorkData(config: TestRequestConfig): Data {
        val builder = Data.Builder()
            .putString(KEY_URL, config.url.trim())
            .putString(KEY_TYPE, normalizeType(config.type))
            .putInt(KEY_REPEAT, config.repeat.coerceIn(1, TestRequestConfig.MAX_REPEAT))
            .putBoolean(KEY_FORCE_TLS12_WIRE, config.forceTls12Wire)

        if (!config.caB64.isNullOrEmpty()) {
            builder.putString(KEY_CA_B64, config.caB64)
        } else if (!config.caPath.isNullOrEmpty()) {
            builder.putString(KEY_CA_PATH, config.caPath)
        }

        if (!config.clientKeyChainAlias.isNullOrBlank()) {
            builder.putString(KEY_CLIENT_KEYCHAIN_ALIAS, config.clientKeyChainAlias.trim())
        } else if (!config.clientP12B64.isNullOrEmpty()) {
            builder.putString(KEY_CLIENT_P12_B64, config.clientP12B64)
            builder.putString(KEY_CLIENT_P12_PASS, config.clientP12Pass)
        } else if (!config.clientP12Path.isNullOrEmpty()) {
            builder.putString(KEY_CLIENT_P12_PATH, config.clientP12Path)
            builder.putString(KEY_CLIENT_P12_PASS, config.clientP12Pass)
        }

        return builder.build()
    }

    fun formatCapabilitySummary(
        sdkInt: Int,
        isPublicStapleApiAvailable: Boolean,
        isForceTls12WireEnabled: Boolean
    ): String {
        val capability = when {
            isForceTls12WireEnabled ->
                "TLS 1.2 only (wire-capture test hook active)"
            isPublicStapleApiAvailable ->
                "Public stapled-OCSP API available -> TLS 1.2 + TLS 1.3"
            else ->
                "Public stapled-OCSP API unavailable -> TLS 1.2 only (wire capture)"
        }
        return "SDK API $sdkInt | $capability"
    }

    fun formatUiRequestSummary(
        index: Int,
        total: Int,
        responseCode: Int,
        protocol: String,
        cipher: String,
        sessionIdHex: String,
        resumption: ResumptionResult
    ): String {
        val sid = sessionIdHex.ifEmpty { "(none)" }
        val resumedDisplay = when (resumption.status) {
            ResumptionStatus.RESUMED -> when (resumption.method) {
                ResumptionMethod.PSK -> "true (TLS 1.3 PSK)"
                ResumptionMethod.SESSION_ID -> "true (TLS 1.2 session ID)"
                else -> "true"
            }
            ResumptionStatus.NOT_RESUMED -> "false"
            ResumptionStatus.UNKNOWN -> "unknown"
        }
        return "[$index/$total] HTTP $responseCode\n" +
            "  protocol=$protocol\n" +
            "  cipher=$cipher\n" +
            "  sessionId=$sid\n" +
            "  resumed=$resumedDisplay"
    }

    fun formatExceptionMessage(error: Throwable): String {
        val primary = buildString {
            append(error.javaClass.simpleName)
            if (!error.message.isNullOrBlank()) {
                append(": ")
                append(error.message)
            }
        }
        var root: Throwable = error
        var depth = 0
        while (root.cause != null && root.cause !== root && depth < 8) {
            root = root.cause!!
            depth++
        }
        if (root === error) {
            return primary
        }
        val rootDesc = buildString {
            append(root.javaClass.simpleName)
            if (!root.message.isNullOrBlank()) {
                append(": ")
                append(root.message)
            }
        }
        return if (primary.contains(root.message ?: root.javaClass.simpleName)) {
            primary
        } else {
            "$primary\nCaused by: $rootDesc"
        }
    }
}
