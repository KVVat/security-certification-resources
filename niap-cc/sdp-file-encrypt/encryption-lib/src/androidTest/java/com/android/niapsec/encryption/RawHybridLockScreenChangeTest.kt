/*
 * Copyright (C) 2026 The Android Open Source Project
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
package com.android.niapsec.encryption

import android.app.KeyguardManager
import android.content.Context
import android.os.Build
import android.util.Log
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.android.niapsec.encryption.api.EncryptionManager
import com.android.niapsec.encryption.api.KeyProviderType
import com.android.niapsec.encryption.api.RawHybridKeyPolicy
import com.android.niapsec.encryption.tools.RawHybridDiagnostics
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File
import java.security.KeyStore

/**
 * What happens to RAW_HYBRID files when the user removes the secure lock screen and sets it again.
 * Host-driven (`-e lockScreenChange true`); each step only records what it observes (tag
 * `LockScreenChange`), so the outcome can be compared with the platform documentation:
 *
 *   A. lock screen set:      ...RawHybridLockScreenChangeTest#stepA_prepareWithLockScreen
 *   (user removes the screen lock: Settings > Security > Screen lock > None)
 *   B. no lock screen:       ...RawHybridLockScreenChangeTest#stepB_withoutLockScreen
 *   (user sets a PIN again, then locks and unlocks once with it)
 *   C. lock screen set again: ...RawHybridLockScreenChangeTest#stepC_afterSettingLockScreenAgain
 */
@RunWith(AndroidJUnit4::class)
class RawHybridLockScreenChangeTest {

    companion object {
        private const val TAG = "LockScreenChange"
        private const val ALIAS_UDR = "lockscreen_change_udr"
        private const val ALIAS_AUTH = "lockscreen_change_auth"
        private const val FORMAT_OFFSET = 4
        private val AUTH_POLICY = RawHybridKeyPolicy.UserAuthentication(300)
    }

    private val context: Context get() = InstrumentationRegistry.getInstrumentation().targetContext
    private val keyguard: KeyguardManager get() = context.getSystemService(Context.KEYGUARD_SERVICE) as KeyguardManager
    private val dir: File get() = File(context.filesDir, "lockscreen_change").apply { mkdirs() }
    private val keyStore: KeyStore get() = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

    private fun requireHostDriven() = assumeTrue(
        "Host-driven test (-e lockScreenChange true)",
        InstrumentationRegistry.getArguments().getString("lockScreenChange") == "true"
    )

    private fun manager(alias: String, policy: RawHybridKeyPolicy = RawHybridKeyPolicy.UnlockedDeviceRequired) =
        EncryptionManager(
            context = context,
            masterKeyUri = "android-keystore://$alias",
            providerType = KeyProviderType.RAW_HYBRID,
            unlockedDeviceRequired = true,
            lockStatePollCount = 1,
            lockStatePollIntervalMs = 0L,
            rewrapOnRead = false,
            keyPolicy = policy
        )

    private fun log(msg: String) = Log.i(TAG, msg)

    private fun formatOf(name: String): String =
        "0x%02x".format(File(dir, name).readBytes()[FORMAT_OFFSET].toInt() and 0xFF)

    private fun write(m: EncryptionManager, name: String, locked: Boolean) {
        RawHybridDiagnostics.forceLockedWritePath = locked
        try {
            m.encryptToFile(File(dir, name)).use { it.write("content of $name".toByteArray()) }
        } finally {
            RawHybridDiagnostics.forceLockedWritePath = false
        }
        log("  wrote $name as ${formatOf(name)}")
    }

    private fun tryRead(m: EncryptionManager, name: String) {
        if (!File(dir, name).exists()) return
        try {
            val text = m.decryptFromFile(File(dir, name)).use { String(it.readBytes()) }
            log("  read $name (${formatOf(name)}): OK${if (text == "content of $name") "" else " BUT CONTENT DIFFERS"}")
        } catch (e: Exception) {
            log("  read $name (${formatOf(name)}): FAILED ${e.javaClass.simpleName}: ${e.message} / cause ${e.cause?.javaClass?.simpleName}")
        }
    }

    private fun logState(step: String) {
        log("== $step: API ${Build.VERSION.SDK_INT}, isDeviceSecure=${keyguard.isDeviceSecure}, isDeviceLocked=${keyguard.isDeviceLocked}")
        for (alias in listOf(ALIAS_UDR, "${ALIAS_UDR}_aes_udr", "${ALIAS_AUTH}_auth", "${ALIAS_AUTH}_aes_udr_auth")) {
            log("  keystore alias $alias exists=${keyStore.containsAlias(alias)}")
        }
    }

    private fun tryAuthManager(): EncryptionManager? = try {
        manager(ALIAS_AUTH, AUTH_POLICY).also { log("  user-authentication manager: created") }
    } catch (e: Exception) {
        log("  user-authentication manager: FAILED ${e.javaClass.simpleName}: ${e.message} / cause ${e.cause?.javaClass?.simpleName}: ${e.cause?.message}")
        null
    }

    private val existingFiles = listOf("udr_sym.enc", "udr_asym.enc", "auth_sym.enc", "auth_asym.enc")

    @Test
    fun stepA_prepareWithLockScreen() {
        requireHostDriven()
        assumeTrue("Run step A with a secure lock screen", keyguard.isDeviceSecure && !keyguard.isDeviceLocked)
        try { manager(ALIAS_UDR).destroy() } catch (_: Exception) {}
        try { manager(ALIAS_AUTH, AUTH_POLICY).destroy() } catch (_: Exception) {}
        dir.deleteRecursively()
        logState("A (before writing)")
        val udr = manager(ALIAS_UDR)
        write(udr, "udr_sym.enc", locked = false)
        write(udr, "udr_asym.enc", locked = true)
        val auth = manager(ALIAS_AUTH, AUTH_POLICY)
        write(auth, "auth_sym.enc", locked = false) // 0x43 within the authentication window, else 0x42
        write(auth, "auth_asym.enc", locked = true)
        logState("A (after writing)")
        existingFiles.forEach { tryRead(if (it.startsWith("udr")) udr else auth, it) }
    }

    @Test
    fun stepB_withoutLockScreen() {
        requireHostDriven()
        assumeTrue("Run step B without a secure lock screen", !keyguard.isDeviceSecure)
        logState("B")
        val udr = manager(ALIAS_UDR)
        log("  policy 00 manager: created")
        existingFiles.filter { it.startsWith("udr") }.forEach { tryRead(udr, it) }
        // A policy 00 manager of the other alias reads files of either policy (the user-authentication
        // manager cannot be created without a lock screen).
        val authAsUdr = manager(ALIAS_AUTH)
        existingFiles.filter { it.startsWith("auth") }.forEach { tryRead(authAsUdr, it) }
        val auth = tryAuthManager()
        if (auth != null) {
            existingFiles.filter { it.startsWith("auth") }.forEach { tryRead(auth, it) }
            try {
                write(auth, "auth_written_without_lockscreen.enc", locked = false)
            } catch (e: Exception) {
                log("  write with the user-authentication manager: FAILED ${e.javaClass.simpleName}: ${e.message}")
            }
        }
        write(udr, "udr_written_without_lockscreen.enc", locked = false)
        tryRead(udr, "udr_written_without_lockscreen.enc")
        log("  sweep by the policy 00 manager of the user-authentication alias: ${authAsUdr.sweepAndRewrapDirectory(dir, 0L)}")
        logState("B (end)")
    }

    @Test
    fun stepC_afterSettingLockScreenAgain() {
        requireHostDriven()
        assumeTrue("Run step C with a secure lock screen", keyguard.isDeviceSecure && !keyguard.isDeviceLocked)
        logState("C")
        val udr = manager(ALIAS_UDR)
        (existingFiles + "udr_written_without_lockscreen.enc").filter { it.startsWith("udr") }.forEach { tryRead(udr, it) }
        val auth = tryAuthManager()
        if (auth != null) {
            (existingFiles + "auth_written_without_lockscreen.enc").filter { it.startsWith("auth") }.forEach { tryRead(auth, it) }
            write(auth, "auth_written_after_lockscreen_again.enc", locked = false)
            tryRead(auth, "auth_written_after_lockscreen_again.enc")
        }
        logState("C (end)")
    }

    @Test
    fun stepD_cleanUp() {
        requireHostDriven()
        // A policy 00 manager can be created without a lock screen; destroy() deletes the keys of both policies.
        try { manager(ALIAS_UDR).destroy() } catch (_: Exception) {}
        try { manager(ALIAS_AUTH).destroy() } catch (_: Exception) {}
        dir.deleteRecursively()
        logState("D (cleaned up)")
    }
}
