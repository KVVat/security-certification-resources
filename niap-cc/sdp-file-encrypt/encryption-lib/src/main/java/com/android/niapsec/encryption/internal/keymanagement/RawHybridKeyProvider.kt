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

package com.android.niapsec.encryption.internal.keymanagement

import android.app.KeyguardManager
import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.security.keystore.UserNotAuthenticatedException
import android.util.Base64
import android.util.Log
import com.android.niapsec.encryption.api.ProtectedDataKeyLostException
import com.android.niapsec.encryption.api.ProtectedDataUnavailableException
import com.android.niapsec.encryption.api.RawHybridEnvelopeMode
import com.android.niapsec.encryption.api.RawHybridKeyPolicy
import com.android.niapsec.encryption.internal.HeapResidueSweeper
import com.android.niapsec.encryption.internal.SegmentedDecryptInputStream
import com.android.niapsec.encryption.internal.SegmentedEncryptOutputStream
import com.android.niapsec.encryption.internal.SegmentedGcm
import com.android.niapsec.encryption.internal.clearCipherState
import com.android.niapsec.encryption.tools.CleanSecretKeySpec
import com.android.niapsec.encryption.tools.RawHybridDiagnostics
import com.android.niapsec.encryption.tools.SafeHkdf
import com.android.niapsec.encryption.tools.SecurityAuditLogger
import com.google.crypto.tink.Aead
import com.google.crypto.tink.StreamingAead
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.InputStream
import java.io.OutputStream
import java.nio.channels.ReadableByteChannel
import java.nio.channels.SeekableByteChannel
import java.nio.channels.WritableByteChannel
import java.security.GeneralSecurityException
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.PublicKey
import java.security.SecureRandom
import java.security.spec.ECGenParameterSpec
import java.security.spec.X509EncodedKeySpec
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import javax.crypto.Cipher
import javax.crypto.KeyAgreement
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * [Security Component: Raw JCA Hybrid Encryption]
 * * Custom implementation using Java Cryptography Architecture (JCA) primitives.
 * * This class provides direct control over key material life-cycle and memory management.
 *
 * ## Envelope formats
 * The first byte after the 4-byte provider header (`EHBR`) identifies the envelope
 * ([RawHybridFormat]): bits 5-0 are the algorithm suite and bits 7-6 the key policy. In every
 * envelope the content is encrypted in the app with a random per-file AES-256 DEK using
 * AES-256-GCM over 64 KiB segments ([SegmentedGcm]), so that the stream API uses constant memory;
 * only the wrapping of the DEK differs.
 *
 * | Suite | Name                | Written                                       | DEK wrapping                                                                 |
 * |-------|---------------------|-----------------------------------------------|------------------------------------------------------------------------------|
 * | 0x02  | [FORMAT_ASYMMETRIC] | device locked / before the first unlock (both modes); also unlocked in [RawHybridEnvelopeMode.ECDH_ONLY] | AES-256-GCM under a KEK from ECDH P-521 (software ephemeral key, DE-cached public key) + HKDF-SHA-512 with a random 32-byte salt |
 * | 0x03  | [FORMAT_SYMMETRIC]  | device unlocked; re-wrap target ([RawHybridEnvelopeMode.SYMMETRIC_AFTER_UNLOCK] only) | AES-256-GCM by an UnlockedDeviceRequired AES-256 key inside Android Keystore |
 *
 * | Policy bits | [RawHybridKeyPolicy]                      | Format bytes | Keystore keys |
 * |-------------|-------------------------------------------|--------------|---------------|
 * | `00`        | [RawHybridKeyPolicy.UnlockedDeviceRequired] (default) | 0x02, 0x03 | `<alias>`, `<alias>_aes_udr` |
 * | `01`        | [RawHybridKeyPolicy.UserAuthentication]   | 0x42, 0x43   | `<alias>_auth`, `<alias>_aes_udr_auth` (also need a user authentication within the timeout) |
 *
 * New envelopes use the configured policy. Files of the other policy stay readable with that
 * policy's keys. In [RawHybridEnvelopeMode.SYMMETRIC_AFTER_UNLOCK] (default), asymmetric files and
 * files of the other policy are re-wrapped to the symmetric envelope of the configured policy after
 * unlock: by a directory sweep, by [rewrapKeyToSymmetricUdr], or on the first read. Only the DEK
 * wrapping changes; the content ciphertext is kept. Other format bytes are rejected.
 *
 * Memory residue (OS layers, not fixable by the app): for the symmetric envelope the DEK itself is
 * sent to and returned from Keystore, so it can remain in keystore2 / the KeyMint HAL until the OS
 * zeroizes those buffers. For the asymmetric envelope, Keystore only returns the ECDH shared secret
 * on read. After every Keystore operation that carries secret material, the library runs a residue
 * flush (dummy operations of the same shape) to overwrite the freed buffers. Copies in the app's
 * Java heap that the library cannot zeroize (inside the Keystore JCA provider, or the software
 * ephemeral key objects) are released by one explicit GC shortly after the operation
 * ([HeapResidueSweeper]).
 *
 * [Compliance Note]
 * * **FCS_STG_EXT.2 (Encrypted Key Storage):**
 * - The EC P-521 key-agreement private keys and the AES-256 wrapping keys are generated and stored
 * in Android Keystore and are never exported to the application.
 *
 * * **FCS_CKM.2/LOCKED (Key Establishment while locked):**
 * - Data received while the device is locked is protected with ECDH P-521 (NIST SP 800-56A Rev. 3)
 * against the DE-cached public key. The private key is not needed to encrypt.
 *
 * * **FCS_CKM_EXT.6 (Salt Generation):**
 * - Each asymmetric file gets a fresh 32-byte salt from [SecureRandom] for its KEK derivation (HKDF).
 *
 * * **FCS_CKM_EXT.4 (Key Destruction):**
 * - DEKs, KEKs and shared secrets are overwritten with zeros in `finally` blocks right after use.
 * - Java-heap copies made outside the library are released by an explicit GC shortly after each
 * seal or unseal ([HeapResidueSweeper]).
 * - Persistent keys of both policies are destroyed with `KeyStore.deleteEntry()`. The cached public
 * keys are cleared from SharedPreferences ([destroy]).
 *
 * * **FDP_DAR_EXT.2 (Sensitive Data Encryption):**
 * - While locked, new data is encrypted with the asymmetric scheme. In the default mode it is
 * re-wrapped with the symmetric scheme after unlock, whose key can only be used while the device is
 * unlocked (FDP_DAR_EXT.2.4).
 *
 * * **FIA_UAU_EXT.1 (Authentication for Cryptographic Operation):**
 * - The AES wrapping keys always have `setUnlockedDeviceRequired(true)`. The EC master keys use the
 * `unlockedDeviceRequired` constructor flag (default `true` in EncryptionManager).
 * - With [RawHybridKeyPolicy.UserAuthentication], all keys of policy `01` also require a user
 * authentication (device credential or strong biometric; unlocking counts) within the configured
 * timeout. A key that cannot be used now is reported as [ProtectedDataUnavailableException].
 */
class RawHybridKeyProvider(
    private val context: Context,
    private val masterKeyUri: String,
    _unlockedDeviceRequired: Boolean,
    private val keysetPrefName: String,
    private val lockStatePollCount: Int = 5,
    private val lockStatePollIntervalMs: Long = 100,
    private val envelopeMode: RawHybridEnvelopeMode = RawHybridEnvelopeMode.SYMMETRIC_AFTER_UNLOCK,
    private val keyPolicy: RawHybridKeyPolicy = RawHybridKeyPolicy.UnlockedDeviceRequired
) : KeyProvider {

    private val masterKeyAlias = masterKeyUri.removePrefix("android-keystore://")

    /**
     * [FIA_UAU_EXT.1] Keystore keys and the DE public-key cache of one key policy (format byte bits
     * 7-6). Key attributes cannot change after creation, so each policy has its own keys:
     * policy `00` keeps the original aliases, policy `01` adds `_auth`.
     */
    private inner class KeySet(val policyBits: Int) {
        private val userAuth = policyBits == RawHybridFormat.POLICY_USER_AUTH
        /** EC P-521 key-agreement key pair (0x02 / 0x42). */
        val ecAlias = if (userAuth) "${masterKeyAlias}_auth" else masterKeyAlias
        /** AES-256-GCM key that wraps 0x03 / 0x43 DEKs inside Keystore (always UnlockedDeviceRequired). */
        val aesAlias = if (userAuth) "${masterKeyAlias}_aes_udr_auth" else "${masterKeyAlias}_aes_udr"
        /** Device-protected cache of the EC public key, for writes while locked. */
        val publicKeyPref = if (userAuth) "${KEY_PUBLIC_KEY_PREF}_auth" else KEY_PUBLIC_KEY_PREF
        /** [B-18] Random identifier of the current AES key, written when the key is created. */
        val aesKeyIdPref = if (userAuth) "${KEY_AES_KEY_ID_PREF}_auth" else KEY_AES_KEY_ID_PREF
    }

    private val udrKeySet = KeySet(RawHybridFormat.POLICY_UDR)
    private val authKeySet = KeySet(RawHybridFormat.POLICY_USER_AUTH)

    /** Policy bits of new envelopes, from [keyPolicy]. */
    private val writePolicyBits = when (keyPolicy) {
        is RawHybridKeyPolicy.UnlockedDeviceRequired -> RawHybridFormat.POLICY_UDR
        is RawHybridKeyPolicy.UserAuthentication -> RawHybridFormat.POLICY_USER_AUTH
    }

    /** Authentication validity for creating keys of the user-authentication policy (null if not configured). */
    private val authTimeoutSeconds: Int? = (keyPolicy as? RawHybridKeyPolicy.UserAuthentication)?.timeoutSeconds

    private fun keySetFor(policyBits: Int): KeySet =
        if (policyBits == RawHybridFormat.POLICY_USER_AUTH) authKeySet else udrKeySet

    /** Keys of the configured policy, used for every new envelope and as the re-wrap target. */
    private val writeKeySet: KeySet get() = keySetFor(writePolicyBits)

    private val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
    val unlockedDeviceRequired: Boolean = _unlockedDeviceRequired

    private val storageContext: Context = context.createDeviceProtectedStorageContext()

    private val prefs = storageContext.getSharedPreferences(keysetPrefName, Context.MODE_PRIVATE)

    private val secureRandom = SecureRandom()
    private val symmetricKeyLock = Any()
    private val keyPairLock = Any()

    companion object {
        private const val TAG = "RawHybridKeyProvider"
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val KEY_PUBLIC_KEY_PREF = "master_public_key"
        private const val KEY_AES_KEY_ID_PREF = "aes_key_id"

        /** [B-18] Size of the key identifier in the envelope header. */
        const val KEY_ID_SIZE = 8

        private val KEY_ID_LABEL = "RawHybrid/key-id".toByteArray(Charsets.US_ASCII)

        /** [B-18] Identifier of an EC key pair: the first 8 bytes of SHA-256(label || X.509 public key). */
        internal fun keyIdOfPublicKey(encodedPublicKey: ByteArray): ByteArray {
            val digest = MessageDigest.getInstance("SHA-256")
            digest.update(KEY_ID_LABEL)
            return digest.digest(encodedPublicKey).copyOf(KEY_ID_SIZE)
        }
        private const val EC_KEY_ALGORITHM = KeyProperties.KEY_ALGORITHM_EC
        private const val EC_CURVE = "secp521r1"
        private const val KEY_AGREEMENT_ALGORITHM = "ECDH"
        private const val DEK_ALGORITHM = "AES"
        private const val DEK_WRAPPING_CIPHER = "AES/GCM/NoPadding"
        private const val DEK_SIZE_BITS = 256
        private const val DEK_SIZE_BYTES = DEK_SIZE_BITS / 8
        private const val KEK_SIZE_BYTES = 32
        private const val GCM_TAG_LENGTH_BITS = 128

        /** Size of the random per-file salt of the 0x02 KEK derivation (FCS_CKM_EXT.6). */
        const val SALT_SIZE_BYTES = 32

        // ---- Envelope format identifiers (first byte after the provider header) ----
        // Bits 7-6 are the key policy and bits 5-0 the algorithm suite (see RawHybridFormat).
        // The constants below are the values with key policy 00 (UnlockedDeviceRequired only).

        /**
         * Asymmetric envelope: ECDH P-521 (software ephemeral key against the DE-cached public key)
         * + HKDF-SHA-512 with a random 32-byte salt stored in the header. Written while the device
         * is locked or before the first unlock (and always in [RawHybridEnvelopeMode.ECDH_ONLY]).
         * With the user-authentication key policy the byte is 0x42.
         */
        const val FORMAT_ASYMMETRIC: Byte = 0x02

        /**
         * Symmetric envelope: the DEK is wrapped with AES-256-GCM by an UnlockedDeviceRequired
         * AES-256 key inside Android Keystore. Written while unlocked and used as the re-wrap target
         * ([RawHybridEnvelopeMode.SYMMETRIC_AFTER_UNLOCK]). With the user-authentication key policy
         * the byte is 0x43.
         */
        const val FORMAT_SYMMETRIC: Byte = 0x03

        /** HKDF "info" prefix of the 0x02 KEK derivation; the ephemeral public key follows it. */
        private val HKDF_INFO_PREFIX_ASYMMETRIC = "RawHybrid/asym/kek".toByteArray(Charsets.US_ASCII)

        /** AAD of the residue-flush dummy AES operations (never used for real data). */
        private val AES_FLUSH_AAD = "RawHybrid/flush".toByteArray(Charsets.US_ASCII)

        // Residue flush: dummy Keystore operations fanned out across Binder threads.
        // Shape (default 6 threads x 2 rounds) comes from RawHybridDiagnostics.
        private const val FLUSH_TIMEOUT_SECONDS = 5L

        val dummyPubKey: PublicKey by lazy {
            val kpg = KeyPairGenerator.getInstance("EC")
            kpg.initialize(ECGenParameterSpec(EC_CURVE))
            kpg.generateKeyPair().public
        }

        fun isKnownFormat(format: Byte): Boolean = RawHybridFormat.isKnown(format)

        /** Files written while the device was locked (asymmetric, public key only), any key policy. */
        fun isLockedWriteFormat(format: Byte): Boolean =
            RawHybridFormat.isKnown(format) && RawHybridFormat.suiteOf(format) == RawHybridFormat.SUITE_ASYMMETRIC

        /** Files whose wrapping key can only be used while the device is unlocked, any key policy. */
        fun isUnlockedOnlyFormat(format: Byte): Boolean =
            RawHybridFormat.isKnown(format) && RawHybridFormat.suiteOf(format) == RawHybridFormat.SUITE_SYMMETRIC

        /** True if the format byte carries the user-authentication key policy (0x42, 0x43). */
        fun isUserAuthenticationFormat(format: Byte): Boolean =
            RawHybridFormat.isKnown(format) && RawHybridFormat.policyOf(format) == RawHybridFormat.POLICY_USER_AUTH

        fun formatName(format: Byte): String = RawHybridFormat.name(format)
    }

    init {
        generateAndStoreKeyPairIfNeeded(writeKeySet)
        if (envelopeMode == RawHybridEnvelopeMode.SYMMETRIC_AFTER_UNLOCK) {
            try {
                symmetricKeyFor(writeKeySet, create = true)
            } catch (e: Exception) {
                // For example, first use before the first unlock. Retried on the next unlocked
                // write; until then, writes use the asymmetric format (0x02 / 0x42).
                Log.w(TAG, "Symmetric wrapping key not available yet: ${e.message}")
            }
        }
    }

    private fun generateAndStoreKeyPairIfNeeded(keySet: KeySet) {

        if (keyStore.containsAlias(keySet.ecAlias)) {
            if (!prefs.contains(keySet.publicKeyPref)) {
                try {
                    val entry = keyStore.getEntry(keySet.ecAlias, null) as? KeyStore.PrivateKeyEntry
                    entry?.certificate?.publicKey?.let { publicKey ->
                        savePublicKey(keySet, publicKey)
                    }
                } catch (e: Exception) {
                    // Key might be broken!, only record the log in this time.
                }
            }
        } else {
            // New key generation
            val kpg = KeyPairGenerator.getInstance(EC_KEY_ALGORITHM, ANDROID_KEYSTORE)
            val builder = KeyGenParameterSpec.Builder(
                keySet.ecAlias,
                KeyProperties.PURPOSE_AGREE_KEY
            )
                .setAlgorithmParameterSpec(ECGenParameterSpec(EC_CURVE))
                .setDigests(KeyProperties.DIGEST_SHA512)
                // [FIA_UAU_EXT.1] Authentication for Cryptographic Operation
                // * ENFORCEMENT: Configures the TSF (Android Keystore) to reject key agreement operations
                //   if the user has not authenticated (device locked).
                .setUnlockedDeviceRequired(unlockedDeviceRequired)
            applyUserAuthentication(builder, keySet)

            kpg.initialize(builder.build())
            val keyPair = kpg.generateKeyPair()

            savePublicKey(keySet, keyPair.public)
        }
    }

    /**
     * [FIA_UAU_EXT.1] Key policy 01: the key is usable only within the configured time after the
     * user authenticated with the device credential or a strong biometric (unlocking counts).
     * Keys of that policy can only be created while it is the configured policy.
     */
    private fun applyUserAuthentication(builder: KeyGenParameterSpec.Builder, keySet: KeySet) {
        if (keySet.policyBits != RawHybridFormat.POLICY_USER_AUTH) return
        val timeout = authTimeoutSeconds
            ?: throw GeneralSecurityException("Keys of the user-authentication policy are missing and cannot be created under the current policy")
        builder.setUserAuthenticationRequired(true)
            .setUserAuthenticationParameters(timeout, KeyProperties.AUTH_DEVICE_CREDENTIAL or KeyProperties.AUTH_BIOMETRIC_STRONG)
    }

    /**
     * Returns the AES-256-GCM key of [keySet] that wraps 0x03 / 0x43 DEKs inside Keystore; with
     * [create] it is created on first use (only for the configured policy). It is always
     * UnlockedDeviceRequired, so symmetric envelopes cannot be read while the device is locked,
     * whatever the master key policy.
     */
    private fun symmetricKeyFor(keySet: KeySet, create: Boolean): SecretKey = synchronized(symmetricKeyLock) {
        (keyStore.getKey(keySet.aesAlias, null) as? SecretKey)?.let { return it }
        if (!create) throw GeneralSecurityException(
            "Symmetric wrapping key not found in Keystore: ${keySet.aesAlias} (it may have been deleted, for example " +
                "when the secure lock screen was removed); the file cannot be decrypted"
        )
        val keyGenerator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
        val builder = KeyGenParameterSpec.Builder(keySet.aesAlias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            // [FDP_DAR_EXT.2.4] ALWAYS UDR: the symmetric envelope is unlocked-only.
            .setUnlockedDeviceRequired(true)
        applyUserAuthentication(builder, keySet)
        keyGenerator.init(builder.build())
        val key = keyGenerator.generateKey()
        storeNewAesKeyId(keySet)
        key
    }

    /** [B-18] Gives a newly created AES key of [keySet] a new random identifier. */
    private fun storeNewAesKeyId(keySet: KeySet): ByteArray {
        val id = ByteArray(KEY_ID_SIZE).also { secureRandom.nextBytes(it) }
        prefs.edit().putString(keySet.aesKeyIdPref, Base64.encodeToString(id, Base64.NO_WRAP)).commit()
        return id
    }

    private fun storedAesKeyId(keySet: KeySet): ByteArray? =
        prefs.getString(keySet.aesKeyIdPref, null)?.let { Base64.decode(it, Base64.NO_WRAP) }

    /**
     * [B-18] Identifier of the current AES key of [keySet] for a new envelope. A key that has no
     * stored identifier (created before identifiers existed, or after the app's data was cleared)
     * gets one now.
     */
    private fun aesKeyIdForWrite(keySet: KeySet): ByteArray = synchronized(symmetricKeyLock) {
        storedAesKeyId(keySet) ?: storeNewAesKeyId(keySet)
    }

    /**
     * [B-18] Throws [ProtectedDataKeyLostException] if the key of [header] certainly no longer exists:
     * the key pair is missing or is a different key pair (its identifier is derived from the public
     * key), or the AES key is missing. Runs before any Keystore operation, so that such files cost
     * no operations and no residue flushes. A replaced AES key is detected after a failed unwrap
     * ([isAesKeyReplaced]), because its identifier is not derived from the key.
     */
    private fun checkKeyOfFileExists(header: EnvelopeHeader, keySet: KeySet) {
        if (RawHybridFormat.suiteOf(header.format) == RawHybridFormat.SUITE_SYMMETRIC) {
            if (!keyStore.containsAlias(keySet.aesAlias)) {
                throw ProtectedDataKeyLostException("The AES key of this file no longer exists on this device (${keySet.aesAlias})")
            }
        } else {
            val certificate = keyStore.getCertificate(keySet.ecAlias)
                ?: throw ProtectedDataKeyLostException("The key pair of this file no longer exists on this device (${keySet.ecAlias})")
            if (!keyIdOfPublicKey(certificate.publicKey.encoded).contentEquals(header.keyId)) {
                throw ProtectedDataKeyLostException(
                    "This file was encrypted for a key pair that no longer exists on this device (${keySet.ecAlias} was created again)"
                )
            }
        }
    }

    /** [B-18] True if the AES key of [keySet] has a known identifier that differs from the file's. */
    private fun isAesKeyReplaced(header: EnvelopeHeader, keySet: KeySet): Boolean {
        val current = storedAesKeyId(keySet) ?: return false
        return !current.contentEquals(header.keyId)
    }

    private fun savePublicKey(keySet: KeySet, publicKey: PublicKey) {
        val encodedKey = Base64.encodeToString(publicKey.encoded, Base64.NO_WRAP)
        prefs.edit().putString(keySet.publicKeyPref, encodedKey).apply()
    }

    private fun loadRecipientPublicKey(keySet: KeySet): PublicKey {
        val encodedKey = prefs.getString(keySet.publicKeyPref, null)
            ?: throw GeneralSecurityException("Master public key not found in SharedPreferences.")
        val bytes = Base64.decode(encodedKey, Base64.NO_WRAP)
        val spec = X509EncodedKeySpec(bytes)
        return KeyFactory.getInstance(EC_KEY_ALGORITHM).generatePublic(spec)
    }

    private fun loadRecipientPrivateKey(keySet: KeySet): PrivateKey {
        val entry = keyStore.getEntry(keySet.ecAlias, null)
            ?: throw GeneralSecurityException(
                "Master key alias not found in Keystore: ${keySet.ecAlias} (it may have been deleted, for example " +
                    "when the secure lock screen was removed); the file cannot be decrypted"
            )
        if (entry !is KeyStore.PrivateKeyEntry) {
            throw GeneralSecurityException("Keystore entry is not a private key: ${keySet.ecAlias}")
        }
        return entry.privateKey
    }

    /**
     * Runs a Keystore operation of a key of [policyBits] and reports a key that cannot be used now
     * as [ProtectedDataUnavailableException] (see [unavailableReason]). Other failures are rethrown
     * unchanged.
     */
    private inline fun <T> keystoreCall(policyBits: Int, block: () -> T): T {
        try {
            return block()
        } catch (e: GeneralSecurityException) {
            if (e is ProtectedDataUnavailableException) throw e
            val reason = unavailableReason(e, policyBits) ?: throw e
            throw ProtectedDataUnavailableException(reason, e)
        }
    }

    /**
     * Why a Keystore operation failed because its key cannot be used now, or null for other failures.
     * Android Keystore reports the two cases differently:
     * - device locked (UnlockedDeviceRequired): `InvalidKeyException` caused by
     *   `android.security.KeyStoreException` (KeyMint `DEVICE_LOCKED`, a system error that requires
     *   user authentication);
     * - no recent user authentication (policy `01`): `UserNotAuthenticatedException`.
     * The current lock state decides when the error alone does not: on API 31-32, which have no
     * public error details, and when the device locked between the operation and the check.
     */
    private fun unavailableReason(e: Throwable, policyBits: Int): ProtectedDataUnavailableException.Reason? {
        var userNotAuthenticated = false
        var deviceLockedError = false
        var undetailedKeystoreError = false
        var t: Throwable? = e
        var depth = 0
        while (t != null && depth++ < 8) {
            if (t is UserNotAuthenticatedException) userNotAuthenticated = true
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                if (t is android.security.KeyStoreException && t.requiresUserAuthentication()) {
                    if (t.isSystemError) deviceLockedError = true else userNotAuthenticated = true
                }
            } else if (t.javaClass.name == "android.security.KeyStoreException") {
                undetailedKeystoreError = true
            }
            t = t.cause
        }
        if (!userNotAuthenticated && !deviceLockedError && !undetailedKeystoreError) return null
        val locked = isDeviceLockedNow()
        return when {
            deviceLockedError -> ProtectedDataUnavailableException.Reason.LOCKED
            userNotAuthenticated -> if (policyBits == RawHybridFormat.POLICY_USER_AUTH && !locked) {
                ProtectedDataUnavailableException.Reason.AUTHENTICATION_REQUIRED
            } else {
                ProtectedDataUnavailableException.Reason.LOCKED
            }
            locked -> ProtectedDataUnavailableException.Reason.LOCKED
            else -> null
        }
    }

    private fun newSalt(): ByteArray = ByteArray(SALT_SIZE_BYTES).also { secureRandom.nextBytes(it) }

    /** Random nonce prefix of the segmented content ([SegmentedGcm]). */
    private fun newNoncePrefix(): ByteArray = ByteArray(SegmentedGcm.NONCE_PREFIX_SIZE).also { secureRandom.nextBytes(it) }

    // ------------------------------------------------------------------------------------------
    // Residue flush (WORKAROUND [FCS_CKM_EXT.4])
    // ------------------------------------------------------------------------------------------

    /**
     * WORKAROUND [FCS_CKM_EXT.4]: keystore2 and the KeyMint HAL do not zero the heap buffers that
     * carry secret material (ECDH shared secrets, DEKs sent to or returned from an AES key). Right
     * after every such operation (never deferred or batched), this runs concurrent dummy operations
     * of the same shape. The kernel Binder driver spreads them across the worker threads of KeyMint
     * and keystore2. Their requests and responses reuse and overwrite the freed buffers in the
     * per-thread allocator caches. This reduces, but cannot guarantee to remove, the leftovers.
     * Failures are only logged.
     *
     * [prepare] runs on each worker thread before the start signal and returns the burst operation,
     * which performs `rounds` dummy operations and increments the counter once per completed one.
     */
    private fun runParallelResidueFlush(kind: String, prepare: (completed: AtomicInteger, rounds: Int) -> (() -> Unit)) {
        if (!RawHybridDiagnostics.residueFlushEnabled) return
        (if (kind == "ECDH") RawHybridDiagnostics.ecdhFlushRuns else RawHybridDiagnostics.aesFlushRuns).incrementAndGet()
        val threads = RawHybridDiagnostics.flushParallelThreads.coerceIn(1, 16)
        val rounds = RawHybridDiagnostics.flushRoundsPerThread.coerceIn(1, 16)
        val startTime = System.nanoTime()
        val startLatch = CountDownLatch(1)
        try {
            val completed = AtomicInteger(0)
            val doneLatch = CountDownLatch(threads)
            var started = 0
            try {
                repeat(threads) {
                    Thread {
                        try {
                            val burst = prepare(completed, rounds)
                            startLatch.await()
                            burst()
                        } catch (_: Throwable) {
                            // [B-6] Best effort: an error here (including OutOfMemoryError) must not
                            // become an uncaught exception that kills the app.
                        } finally {
                            doneLatch.countDown()
                        }
                    }.start()
                    started++
                }
            } finally {
                // Release the threads that did start, even if creating another one failed.
                startLatch.countDown()
                repeat(threads - started) { doneLatch.countDown() }
            }
            doneLatch.await(FLUSH_TIMEOUT_SECONDS, TimeUnit.SECONDS)
            val elapsedMs = (System.nanoTime() - startTime) / 1_000_000
            Log.d("KMD", "$kind residue flush: ${completed.get()}/${threads * rounds} dummy ops in ${elapsedMs}ms")
        } catch (t: Throwable) {
            Log.w("KMD", "$kind residue flush failed (ignored)", t)
        }
    }

    /** Overwrites leftover 66-byte P-521 shared secrets (CBOR responses) in keystore2 / KeyMint HAL. */
    private fun flushKeystoreEcdhResidue(keystorePrivateKey: PrivateKey) =
        runParallelResidueFlush("ECDH") { completed, rounds ->
            val dummyAgreement = KeyAgreement.getInstance(KEY_AGREEMENT_ALGORITHM, ANDROID_KEYSTORE)
            val burst: () -> Unit = {
                repeat(rounds) {
                    dummyAgreement.init(keystorePrivateKey)
                    dummyAgreement.doPhase(dummyPubKey, true)
                    dummyAgreement.generateSecret()?.fill(0)
                    completed.incrementAndGet()
                }
            }
            burst
        }

    /**
     * Overwrites leftover 32-byte DEKs in keystore2 / KeyMint HAL after a 0x03 wrap or unwrap: each
     * round encrypts 32 zero bytes (request side, like a wrap) and decrypts a fixed dummy ciphertext
     * back to 32 zero bytes (response side, like an unwrap).
     */
    private fun flushKeystoreAesResidue(aesKey: SecretKey) {
        if (!RawHybridDiagnostics.residueFlushEnabled) return
        // Dummy ciphertext of 32 zero bytes under the current key; decrypting it yields 32-byte responses.
        val sample = try {
            val enc = Cipher.getInstance(DEK_WRAPPING_CIPHER)
            enc.init(Cipher.ENCRYPT_MODE, aesKey)
            enc.updateAAD(AES_FLUSH_AAD)
            val iv = enc.iv
            iv to enc.doFinal(ByteArray(DEK_SIZE_BYTES))
        } catch (e: Exception) {
            null
        }
        runParallelResidueFlush("AES") { completed, rounds ->
            val burst: () -> Unit = {
                repeat(rounds) {
                    val enc = Cipher.getInstance(DEK_WRAPPING_CIPHER)
                    enc.init(Cipher.ENCRYPT_MODE, aesKey)
                    enc.updateAAD(AES_FLUSH_AAD)
                    enc.doFinal(ByteArray(DEK_SIZE_BYTES))
                    if (sample != null) {
                        val dec = Cipher.getInstance(DEK_WRAPPING_CIPHER)
                        dec.init(Cipher.DECRYPT_MODE, aesKey, GCMParameterSpec(GCM_TAG_LENGTH_BITS, sample.first))
                        dec.updateAAD(AES_FLUSH_AAD)
                        dec.doFinal(sample.second).fill(0)
                    }
                    completed.incrementAndGet()
                }
            }
            burst
        }
    }

    // ------------------------------------------------------------------------------------------
    // Lock state
    // ------------------------------------------------------------------------------------------

    /**
     * Polls the device lock state multiple times to ensure accuracy (write-path decision).
     */
    private fun isDeviceLockedReliably(): Boolean {
        if (RawHybridDiagnostics.forceLockedWritePath) return true
        val km = context.getSystemService(Context.KEYGUARD_SERVICE) as KeyguardManager
        for (i in 1..lockStatePollCount) {
            if (km.isDeviceLocked) return true
            if (i < lockStatePollCount) {
                try { Thread.sleep(lockStatePollIntervalMs) } catch (e: Exception) {}
            }
        }
        return false
    }

    /** Single, cheap lock-state check used by re-wrap on read (Keystore enforces the real policy). */
    private fun isDeviceLockedNow(): Boolean {
        val km = context.getSystemService(Context.KEYGUARD_SERVICE) as KeyguardManager
        return km.isDeviceLocked
    }

    // ------------------------------------------------------------------------------------------
    // KEK derivation (0x02)
    // ------------------------------------------------------------------------------------------

    /**
     * Format 0x02: KEK = HKDF-SHA-512(Z, salt, "RawHybrid/asym/kek" || ephemeral public key),
     * computed in the app by [SafeHkdf] (Z = ECDH shared secret).
     */
    private fun deriveAsymmetricKek(sharedSecret: ByteArray, ephemeralPublicKey: ByteArray, salt: ByteArray): ByteArray =
        SafeHkdf.computeHkdf(sharedSecret, salt, HKDF_INFO_PREFIX_ASYMMETRIC + ephemeralPublicKey, KEK_SIZE_BYTES)

    /** AAD of the DEK wrap: `format byte || key id` (symmetric) or `format byte || key id || salt` (asymmetric). */
    private fun wrapAad(format: Byte, keyId: ByteArray, salt: ByteArray?): ByteArray =
        if (salt == null) byteArrayOf(format) + keyId else byteArrayOf(format) + keyId + salt

    // ------------------------------------------------------------------------------------------
    // DEK sealing / unsealing
    // ------------------------------------------------------------------------------------------

    /**
     * [FDP_DAR_EXT.2] Uses the symmetric envelope (0x03 / 0x43) while unlocked in the default mode.
     * Uses the asymmetric envelope (0x02 / 0x42) while locked or before the first unlock, in
     * [RawHybridEnvelopeMode.ECDH_ONLY], or if the symmetric envelope fails (for example when the
     * user-authentication policy needs a new authentication). The key policy bits stay the same.
     */
    private fun sealDekForCurrentLockState(dek: ByteArray, noncePrefix: ByteArray, op: String): EnvelopeHeader {
        if (envelopeMode == RawHybridEnvelopeMode.SYMMETRIC_AFTER_UNLOCK && !isDeviceLockedReliably()) {
            try {
                return sealDekSymmetric(dek, noncePrefix, op)
            } catch (e: ProtectedDataUnavailableException) {
                // Expected with the user-authentication policy after the authentication timeout.
                Log.i(TAG, "$op: symmetric key unavailable (${e.reason}), using the asymmetric envelope")
            } catch (e: Exception) {
                Log.w(TAG, "$op: symmetric envelope unavailable, using the asymmetric one: ${e.javaClass.simpleName}")
            }
        }
        return sealDekAsymmetric(dek, noncePrefix, op)
    }

    /** A symmetric DEK wrap that Keystore has begun ([beginSymmetricWrap]); no secret has been sent yet. */
    private class BegunSymmetricWrap(val format: Byte, val policyBits: Int, val keyId: ByteArray, val aesKey: SecretKey, val cipher: Cipher)

    /**
     * Begins wrapping a DEK in a new symmetric envelope (0x03, or 0x43 with the user-authentication
     * policy) with the Keystore AES key of the configured policy. Keystore checks the key's
     * conditions here (device unlocked; for 0x43 also a recent user authentication) and generates
     * the IV. Throws [ProtectedDataUnavailableException] if the key cannot be used now. A begun wrap
     * must be finished ([finishSymmetricWrap]) or cancelled ([cancelSymmetricWrap]).
     */
    private fun beginSymmetricWrap(): BegunSymmetricWrap {
        val keySet = writeKeySet
        val format = RawHybridFormat.compose(RawHybridFormat.SUITE_SYMMETRIC, keySet.policyBits)
        val aesKey = symmetricKeyFor(keySet, create = true)
        val keyId = aesKeyIdForWrite(keySet)
        val wrapCipher = Cipher.getInstance(DEK_WRAPPING_CIPHER)
        keystoreCall(keySet.policyBits) {
            wrapCipher.init(Cipher.ENCRYPT_MODE, aesKey) // Keystore generates the IV
            wrapCipher.updateAAD(wrapAad(format, keyId, null))
        }
        return BegunSymmetricWrap(format, keySet.policyBits, keyId, aesKey, wrapCipher)
    }

    /**
     * Finishes [wrap] with [dek]: the DEK is sent to Keystore, and the residue flush runs right
     * after. [dek] is not modified.
     */
    private fun finishSymmetricWrap(wrap: BegunSymmetricWrap, dek: ByteArray, noncePrefix: ByteArray, op: String): EnvelopeHeader {
        try {
            val wrapIv = wrap.cipher.iv
            val wrappedDek = keystoreCall(wrap.policyBits) { wrap.cipher.doFinal(dek) }
            return EnvelopeHeader(wrap.format, wrap.keyId, null, null, wrappedDek, wrapIv, noncePrefix)
        } finally {
            SecurityAuditLogger.logLine("===== $op: seal DEK ${formatName(wrap.format)} =====")
            flushKeystoreAesResidue(wrap.aesKey)
            HeapResidueSweeper.schedule()
        }
    }

    /**
     * Wraps [dek] in a new symmetric envelope (0x03, or 0x43 with the user-authentication policy)
     * with the Keystore AES key of the configured policy. Needs the device unlocked (UDR) and, for
     * 0x43, a recent user authentication. [dek] is not modified.
     */
    private fun sealDekSymmetric(dek: ByteArray, noncePrefix: ByteArray, op: String): EnvelopeHeader =
        finishSymmetricWrap(beginSymmetricWrap(), dek, noncePrefix, op)

    /**
     * Wraps [dek] in a new asymmetric envelope (0x02, or 0x42 with the user-authentication policy)
     * with only the DE-cached public key of the configured policy. Works while locked and before
     * the first unlock, because no Keystore secret is used. [dek] is not modified.
     */
    /**
     * Never encrypts to a cached public key whose private key no longer exists. Android deletes the
     * keys of the user-authentication policy when the secure lock screen is removed (on Android 12
     * to 14 also the UnlockedDeviceRequired keys), while this provider may still hold the public key.
     * A missing key pair is created again: files of the deleted key stay unreadable, but new files
     * are readable. If it cannot be created now (user-authentication policy without a secure lock
     * screen), the write fails instead of producing a file that can never be decrypted.
     */
    private fun ensureKeyPairExists(keySet: KeySet) {
        synchronized(keyPairLock) {
            if (keyStore.containsAlias(keySet.ecAlias)) return
            Log.w(TAG, "Key pair ${keySet.ecAlias} no longer exists; creating a new one (files of the deleted key cannot be decrypted)")
            prefs.edit().remove(keySet.publicKeyPref).apply()
            try {
                generateAndStoreKeyPairIfNeeded(keySet)
            } catch (e: Exception) {
                throw GeneralSecurityException(
                    "The key pair of this key policy was deleted (for example, the secure lock screen was removed) " +
                        "and cannot be created now",
                    e
                )
            }
        }
    }

    private fun sealDekAsymmetric(dek: ByteArray, noncePrefix: ByteArray, op: String): EnvelopeHeader {
        val keySet = writeKeySet
        ensureKeyPairExists(keySet)
        val format = RawHybridFormat.compose(RawHybridFormat.SUITE_ASYMMETRIC, keySet.policyBits)
        val recipientPubKey = loadRecipientPublicKey(keySet)
        val keyId = keyIdOfPublicKey(recipientPubKey.encoded)
        val salt = newSalt()
        var ephemeralKeyPair: KeyPair? = null
        var sharedSecret: ByteArray? = null
        var kek: ByteArray? = null
        var kekSpec: CleanSecretKeySpec? = null
        var wrapCipher: Cipher? = null
        try {
            val ephemeralKpg = KeyPairGenerator.getInstance(EC_KEY_ALGORITHM).apply { initialize(ECGenParameterSpec(EC_CURVE)) }
            // The ephemeral private key is not stored; it lives only in this JVM object scope.
            val keyPair = ephemeralKpg.generateKeyPair()
            ephemeralKeyPair = keyPair

            val keyAgreement = KeyAgreement.getInstance(KEY_AGREEMENT_ALGORITHM)
            keyAgreement.init(keyPair.private)
            keyAgreement.doPhase(recipientPubKey, true)
            sharedSecret = keyAgreement.generateSecret()

            val ephemeralPublicKey = keyPair.public.encoded
            kek = deriveAsymmetricKek(sharedSecret!!, ephemeralPublicKey, salt)
            kekSpec = CleanSecretKeySpec(kek, DEK_ALGORITHM)

            wrapCipher = Cipher.getInstance(DEK_WRAPPING_CIPHER)
            wrapCipher.init(Cipher.ENCRYPT_MODE, kekSpec)
            val wrapIv = wrapCipher.iv
            wrapCipher.updateAAD(wrapAad(format, keyId, salt))
            val wrappedDek = wrapCipher.doFinal(dek)
            return EnvelopeHeader(format, keyId, ephemeralPublicKey, salt, wrappedDek, wrapIv, noncePrefix)
        } finally {
            SecurityAuditLogger.logLine("===== $op: seal DEK ${formatName(format)} =====")
            SecurityAuditLogger.logKeyMaterial("Ephemeral Key Pair Public Key", ephemeralKeyPair?.public?.encoded)
            // The PKCS#8 export of the ephemeral private key exists only for audit tooling: the export
            // leaves a copy in the native heap that the library cannot zeroize, so it runs only while a
            // key-material observer is attached (never in production).
            val ephPrivBytes = if (SecurityAuditLogger.keyMaterialObserver != null &&
                RawHybridDiagnostics.auditExportEphemeralPrivateKey
            ) ephemeralKeyPair?.private?.encoded else null
            SecurityAuditLogger.logKeyMaterial("Ephemeral Key Pair Private Key", ephPrivBytes)
            ephPrivBytes?.fill(0) // copy created only for audit logging
            SecurityAuditLogger.logKeyMaterial("Recipient UDR Key Pair (Public Key)", recipientPubKey.encoded)
            SecurityAuditLogger.logKeyMaterial("Shared Secret", sharedSecret)
            SecurityAuditLogger.logKeyMaterial("Asymmetric KEK", kek)
            // [FCS_CKM_EXT.4] Explicit zeroization
            sharedSecret?.fill(0)
            kek?.fill(0)
            kekSpec?.let { if (!it.isDestroyed) it.destroy() }
            wrapCipher?.let { clearCipherState(it) }
            // The software provider's ephemeral key objects can only be released by GC.
            HeapResidueSweeper.schedule()
        }
    }

    /**
     * Recovers the DEK from [header] with the keys of the policy in its format byte (ECDH for
     * 0x02 / 0x42, AES-GCM for 0x03 / 0x43), so files of either policy can be read. The key must be
     * usable: otherwise [ProtectedDataUnavailableException] tells whether the device is locked or a
     * new user authentication is needed. The caller must zeroize the returned DEK.
     */
    private fun unsealDek(header: EnvelopeHeader, op: String): ByteArray {
        val keySet = keySetFor(RawHybridFormat.policyOf(header.format))
        checkKeyOfFileExists(header, keySet)
        if (RawHybridFormat.suiteOf(header.format) != RawHybridFormat.SUITE_SYMMETRIC) {
            return unsealDekAsymmetric(header, keySet, op)
        }
        try {
            return unsealDekSymmetric(header, keySet, op)
        } catch (e: ProtectedDataUnavailableException) {
            throw e
        } catch (e: GeneralSecurityException) {
            if (isAesKeyReplaced(header, keySet)) {
                throw ProtectedDataKeyLostException(
                    "This file was encrypted with an AES key that no longer exists on this device (${keySet.aesAlias} was created again)",
                    e
                )
            }
            throw e
        }
    }

    private fun unsealDekSymmetric(header: EnvelopeHeader, keySet: KeySet, op: String): ByteArray {
        val aesKey = symmetricKeyFor(keySet, create = false)
        val unwrapCipher = Cipher.getInstance(DEK_WRAPPING_CIPHER)
        var begun = false
        try {
            return keystoreCall(keySet.policyBits) {
                unwrapCipher.init(Cipher.DECRYPT_MODE, aesKey, GCMParameterSpec(GCM_TAG_LENGTH_BITS, header.wrapIv))
                begun = true
                unwrapCipher.updateAAD(wrapAad(header.format, header.keyId, null))
                unwrapCipher.doFinal(header.wrappedDek)
            }
        } finally {
            SecurityAuditLogger.logLine("===== $op: unseal DEK ${formatName(header.format)} =====")
            // No secret went through Keystore if the operation could not begin (key unusable now).
            if (begun) flushKeystoreAesResidue(aesKey)
            // The Keystore JCA provider keeps its own copies of the unwrapped DEK until GC.
            HeapResidueSweeper.schedule()
        }
    }

    private fun unsealDekAsymmetric(header: EnvelopeHeader, keySet: KeySet, op: String): ByteArray {
        val salt = header.salt ?: throw GeneralSecurityException("Asymmetric envelope without salt")
        val ephemeralPublicKeyBytes = header.ephemeralPublicKey
            ?: throw GeneralSecurityException("Asymmetric envelope without ephemeral public key")
        var recipientPrivateKey: PrivateKey? = null
        var sharedSecret: ByteArray? = null
        var kek: ByteArray? = null
        var kekSpec: CleanSecretKeySpec? = null
        var unwrapCipher: Cipher? = null
        try {
            val privateKey = loadRecipientPrivateKey(keySet)
            recipientPrivateKey = privateKey
            val ephemeralPublicKey = KeyFactory.getInstance(EC_KEY_ALGORITHM)
                .generatePublic(X509EncodedKeySpec(ephemeralPublicKeyBytes))

            val keyAgreement = KeyAgreement.getInstance(KEY_AGREEMENT_ALGORITHM)
            sharedSecret = keystoreCall(keySet.policyBits) {
                keyAgreement.init(privateKey)
                keyAgreement.doPhase(ephemeralPublicKey, true)
                keyAgreement.generateSecret()
            }
            flushKeystoreEcdhResidue(privateKey)

            kek = deriveAsymmetricKek(sharedSecret!!, ephemeralPublicKeyBytes, salt)
            kekSpec = CleanSecretKeySpec(kek, DEK_ALGORITHM)
            unwrapCipher = Cipher.getInstance(DEK_WRAPPING_CIPHER)
            unwrapCipher.init(Cipher.DECRYPT_MODE, kekSpec, GCMParameterSpec(GCM_TAG_LENGTH_BITS, header.wrapIv))
            unwrapCipher.updateAAD(wrapAad(header.format, header.keyId, salt))
            return unwrapCipher.doFinal(header.wrappedDek)
        } finally {
            SecurityAuditLogger.logLine("===== $op: unseal DEK ${formatName(header.format)} =====")
            // Keystore private keys are not extractable: encoded is null (logged as such).
            SecurityAuditLogger.logKeyMaterial("Recipient UDR Key Pair (Private Key)", recipientPrivateKey?.encoded)
            SecurityAuditLogger.logKeyMaterial("Shared Secret", sharedSecret)
            SecurityAuditLogger.logKeyMaterial("Asymmetric KEK", kek)
            // [FCS_CKM_EXT.4] Explicit zeroization
            sharedSecret?.fill(0)
            kek?.fill(0)
            kekSpec?.let { if (!it.isDestroyed) it.destroy() }
            unwrapCipher?.let { clearCipherState(it) }
            HeapResidueSweeper.schedule()
        }
    }

    // ------------------------------------------------------------------------------------------
    // Aead
    // ------------------------------------------------------------------------------------------

    private val rawHybridAead: Aead = object : Aead {
        /**
         * In-memory API: [plaintext] is already in memory, so all segments are sealed into one
         * output array (envelope header followed by the segmented content, see [SegmentedGcm]).
         */
        override fun encrypt(plaintext: ByteArray, associatedData: ByteArray): ByteArray {
            val dekBytes = ByteArray(DEK_SIZE_BYTES)
            var dekSpec: CleanSecretKeySpec? = null
            try {
                secureRandom.nextBytes(dekBytes)
                dekSpec = CleanSecretKeySpec(dekBytes, DEK_ALGORITHM)
                val noncePrefix = newNoncePrefix()
                val header = sealDekForCurrentLockState(dekBytes, noncePrefix, "Encrypt")
                val headerBytes = header.toByteArray()
                val contentSize = SegmentedGcm.ciphertextSize(plaintext.size.toLong())
                val out = ByteArray(Math.toIntExact(headerBytes.size + contentSize))
                headerBytes.copyInto(out)
                SegmentedGcm.sealAll(dekSpec, noncePrefix, associatedData, plaintext, out, headerBytes.size)
                return out
            } finally {
                SecurityAuditLogger.logKeyMaterial("Data Encryption Key (DEK)", dekBytes)
                // [FCS_CKM_EXT.4] Explicit zeroization
                dekBytes.fill(0)
                dekSpec?.let { if (!it.isDestroyed) it.destroy() }
            }
        }

        /** In-memory API: verifies every segment before it returns the whole plaintext. */
        override fun decrypt(ciphertext: ByteArray, associatedData: ByteArray): ByteArray {
            val input = ByteArrayInputStream(ciphertext)
            val header = EnvelopeHeader.readFrom(DataInputStream(input))
            val contentOffset = ciphertext.size - input.available()
            var dekBytes: ByteArray? = null
            var dekSpec: CleanSecretKeySpec? = null
            try {
                dekBytes = unsealDek(header, "Decrypt")
                dekSpec = CleanSecretKeySpec(dekBytes, DEK_ALGORITHM)
                return SegmentedGcm.openAll(
                    dekSpec, header.noncePrefix, associatedData, ciphertext, contentOffset, ciphertext.size - contentOffset
                )
            } finally {
                SecurityAuditLogger.logKeyMaterial("Data Encryption Key (DEK)", dekBytes)
                // [FCS_CKM_EXT.4] Explicit zeroization
                dekBytes?.fill(0)
                dekSpec?.let { if (!it.isDestroyed) it.destroy() }
                header.ephemeralPublicKey?.fill(0)
            }
        }
    }

    // ------------------------------------------------------------------------------------------
    // StreamingAead (same on-disk layout as the Aead path; constant memory)
    // ------------------------------------------------------------------------------------------

    private val rawHybridStreamingAead: StreamingAead = object : StreamingAead {
        override fun newEncryptingChannel(
            ciphertextDestination: WritableByteChannel?,
            associatedData: ByteArray?
        ): WritableByteChannel? {
            TODO("Not yet implemented")
        }

        override fun newSeekableDecryptingChannel(
            ciphertextSource: SeekableByteChannel?,
            associatedData: ByteArray?
        ): SeekableByteChannel? {
            TODO("Not yet implemented")
        }

        override fun newDecryptingChannel(
            ciphertextSource: ReadableByteChannel?,
            associatedData: ByteArray?
        ): ReadableByteChannel? {
            TODO("Not yet implemented")
        }

        /**
         * Writes the envelope header, then returns a stream that encrypts the content segment by
         * segment ([SegmentedEncryptOutputStream]): memory use does not depend on the file size.
         */
        override fun newEncryptingStream(ciphertext: OutputStream, associatedData: ByteArray): OutputStream {
            val dekBytes = ByteArray(DEK_SIZE_BYTES)
            var dekSpec: CleanSecretKeySpec? = null
            var streamReturned = false
            try {
                secureRandom.nextBytes(dekBytes)
                dekSpec = CleanSecretKeySpec(dekBytes, DEK_ALGORITHM)
                val noncePrefix = newNoncePrefix()
                // The header is complete before anything is written, so a failed symmetric attempt
                // can fall back to the asymmetric envelope without a partial header in the output.
                val header = sealDekForCurrentLockState(dekBytes, noncePrefix, "Stream Encrypt")
                val dos = DataOutputStream(ciphertext)
                header.writeTo(dos)
                dos.flush()
                // [FCS_CKM_EXT.4] The DEK copy in dekSpec is destroyed when the stream is closed.
                val stream = SegmentedEncryptOutputStream(ciphertext, dekSpec, noncePrefix, associatedData)
                streamReturned = true
                return stream
            } finally {
                SecurityAuditLogger.logKeyMaterial("Data Encryption Key (DEK)", dekBytes)
                dekBytes.fill(0)
                if (!streamReturned) dekSpec?.let { if (!it.isDestroyed) it.destroy() }
            }
        }

        /**
         * Reads the envelope header and unseals the DEK, then returns a stream that decrypts and
         * verifies the content segment by segment ([SegmentedDecryptInputStream]).
         */
        override fun newDecryptingStream(ciphertext: InputStream, associatedData: ByteArray): InputStream {
            // DataInputStream does not read ahead, so the remaining bytes of [ciphertext] are the content.
            val header = EnvelopeHeader.readFrom(DataInputStream(ciphertext))
            var dekBytes: ByteArray? = null
            var dekSpec: CleanSecretKeySpec? = null
            var streamReturned = false
            try {
                dekBytes = unsealDek(header, "Stream Decrypt")
                dekSpec = CleanSecretKeySpec(dekBytes, DEK_ALGORITHM)
                val stream = SegmentedDecryptInputStream(ciphertext, dekSpec, header.noncePrefix, associatedData)
                streamReturned = true
                return stream
            } finally {
                SecurityAuditLogger.logKeyMaterial("Data Encryption Key (DEK)", dekBytes)
                dekBytes?.fill(0)
                header.ephemeralPublicKey?.fill(0)
                if (!streamReturned) dekSpec?.let { if (!it.isDestroyed) it.destroy() }
            }
        }
    }

    override fun getAead(): Aead = rawHybridAead
    override fun getStreamingAead(): StreamingAead = rawHybridStreamingAead
    override fun getUnlockDeviceRequired(): Boolean = unlockedDeviceRequired

    /**
     * [FDP_DAR_EXT.2.4] Re-wraps the DEK of an asymmetric envelope, or of an envelope of the other
     * key policy, into a new symmetric envelope of the configured policy (0x03 or 0x43). The content
     * ciphertext and its IV are reused unchanged. Needs the device to be unlocked, and the
     * conditions of both policies involved. Returns the input unchanged when no re-wrap is needed
     * (see [needsRewrap]).
     */
    override fun rewrapKeyToSymmetricUdr(encryptedDek: ByteArray): ByteArray {
        val (header, encryptedContent) = deserializeEnvelope(encryptedDek)
        if (!needsRewrap(header.format)) return encryptedDek
        return serializeEnvelope(rewrapHeader(header), encryptedContent)
    }

    /**
     * [FDP_DAR_EXT.2.4] Streaming form of [rewrapKeyToSymmetricUdr] for files: reads only the
     * envelope header, writes the new symmetric header, and leaves the content (unchanged by a
     * re-wrap, because its AAD is only the provider header) for the caller to copy.
     */
    override fun rewrapEnvelopeHeader(input: InputStream, output: OutputStream): Boolean {
        val header = EnvelopeHeader.readFrom(DataInputStream(input))
        if (!needsRewrap(header.format)) {
            throw GeneralSecurityException("Envelope ${formatName(header.format)} does not need a re-wrap")
        }
        val newHeader = rewrapHeader(header)
        DataOutputStream(output).let {
            newHeader.writeTo(it)
            it.flush()
        }
        return true
    }

    /**
     * Moves the DEK of [header] into a new symmetric envelope of the configured policy. The target
     * wrap begins first, so that no DEK is unsealed when the configured key cannot be used now: that
     * case throws [RewrapTargetUnavailableException], and the same for every other file. The source
     * envelope needs the conditions of its own policy, otherwise [ProtectedDataUnavailableException].
     */
    private fun rewrapHeader(header: EnvelopeHeader): EnvelopeHeader {
        // [B-18] A file whose key no longer exists costs no Keystore operation.
        checkKeyOfFileExists(header, keySetFor(RawHybridFormat.policyOf(header.format)))
        val wrap = try {
            beginSymmetricWrap()
        } catch (e: ProtectedDataUnavailableException) {
            throw RewrapTargetUnavailableException(e)
        }
        var dekBytes: ByteArray? = null
        try {
            dekBytes = unsealDek(header, "Rewrap")
            return finishSymmetricWrap(wrap, dekBytes, header.noncePrefix, "Rewrap")
        } finally {
            SecurityAuditLogger.logKeyMaterial("Data Encryption Key (DEK)", dekBytes)
            dekBytes?.fill(0)
            header.ephemeralPublicKey?.fill(0)
            // The unseal failed: end the begun wrap now. Left to GC, abandoned operations fill the
            // KeyMint operation table (shared by all apps) when many files are deferred.
            if (dekBytes == null) cancelSymmetricWrap(wrap)
        }
    }

    /**
     * Ends a begun wrap that will not be used, by finishing it without input (Keystore returns only
     * a GCM tag over the AAD; no secret is sent). Best effort.
     */
    private fun cancelSymmetricWrap(wrap: BegunSymmetricWrap) {
        try {
            wrap.cipher.doFinal()
        } catch (e: Exception) {
            Log.d(TAG, "Cancelling a begun wrap failed (ignored): ${e.javaClass.simpleName}")
        }
    }

    override fun isSymmetricallyWrapped(encryptedDek: ByteArray): Boolean =
        encryptedDek.isNotEmpty() && isUnlockedOnlyFormat(encryptedDek[0])

    /**
     * Only the default mode re-wraps: asymmetric envelopes, and envelopes of the other key policy
     * (moved to the configured one). [RawHybridEnvelopeMode.ECDH_ONLY] never re-wraps.
     */
    override fun needsRewrap(formatByte: Byte): Boolean =
        envelopeMode == RawHybridEnvelopeMode.SYMMETRIC_AFTER_UNLOCK && RawHybridFormat.isKnown(formatByte) &&
            (RawHybridFormat.suiteOf(formatByte) == RawHybridFormat.SUITE_ASYMMETRIC ||
                RawHybridFormat.policyOf(formatByte) != writePolicyBits)

    override fun shouldRewrapOnRead(formatByte: Byte): Boolean =
        needsRewrap(formatByte) && !isDeviceLockedNow()

    override fun destroy() {
        // [FCS_CKM_EXT.4] & [FCS_STG_EXT.2] Secure deletion from persistent storage (both key policies)
        val aliasesToDelete = listOf(
            udrKeySet.ecAlias,
            udrKeySet.aesAlias,
            authKeySet.ecAlias,
            authKeySet.aesAlias,
            // Keys that earlier development builds created; deleted so that none are left behind.
            "${masterKeyAlias}_kdf_hmac",
            "${masterKeyAlias}_symmetric_ec",
            "${masterKeyAlias}_symmetric",
            "${masterKeyAlias}_wrapping"
        )
        for (alias in aliasesToDelete) {
            try {
                if (keyStore.containsAlias(alias)) {
                    keyStore.deleteEntry(alias)
                }
            } catch (e: Exception) {
                Log.w(TAG, "Failed to delete Keystore alias $alias: ${e.message}")
            }
        }
        try {
            prefs.edit().clear().apply()
        } catch (e: Exception) { }
    }
}

/**
 * Parsed envelope header. On-disk layout (all lengths are big-endian 32-bit ints), by algorithm
 * suite (bits 5-0 of the format byte; the key policy bits do not change the layout):
 *
 *     0x02 / 0x42 : format | key id (8) | len eph | eph | len salt | salt | len wrapped | wrapped | len wrapIv | wrapIv | len prefix | prefix | content
 *     0x03 / 0x43 : format | key id (8) | len wrapped | wrapped | len wrapIv | wrapIv | len prefix | prefix | content
 *
 * `key id` ([B-18]) identifies the key that wraps the DEK: for the asymmetric envelope it is derived
 * from the recipient public key, for the symmetric envelope it is a random identifier stored when the
 * AES key is created. It is part of the wrap AAD. When decryption fails, it tells a file whose key no
 * longer exists ([ProtectedDataKeyLostException]) from a modified file.
 *
 * `prefix` is the 7-byte nonce prefix of the segmented content ([SegmentedGcm]); `content` is the
 * sequence of segments. Earlier development layouts (a 12-byte data IV and one GCM operation over
 * the whole content) are rejected.
 */
private class EnvelopeHeader(
    val format: Byte,
    /** [B-18] Identifier of the key that wraps the DEK (8 bytes, part of the wrap AAD). */
    val keyId: ByteArray,
    val ephemeralPublicKey: ByteArray?,
    val salt: ByteArray?,
    val wrappedDek: ByteArray,
    val wrapIv: ByteArray,
    val noncePrefix: ByteArray
) {
    fun writeTo(out: DataOutputStream) {
        out.writeByte(format.toInt())
        require(keyId.size == RawHybridKeyProvider.KEY_ID_SIZE) { "Key id must be ${RawHybridKeyProvider.KEY_ID_SIZE} bytes" }
        out.write(keyId)
        if (RawHybridFormat.suiteOf(format) == RawHybridFormat.SUITE_ASYMMETRIC) {
            val eph = ephemeralPublicKey ?: throw IllegalArgumentException("Ephemeral public key required for the asymmetric envelope")
            val s = salt ?: throw IllegalArgumentException("Salt required for the asymmetric envelope")
            out.writeInt(eph.size)
            out.write(eph)
            out.writeInt(s.size)
            out.write(s)
        }
        out.writeInt(wrappedDek.size)
        out.write(wrappedDek)
        out.writeInt(wrapIv.size)
        out.write(wrapIv)
        out.writeInt(noncePrefix.size)
        out.write(noncePrefix)
    }

    /** The serialized header ([writeTo]). */
    fun toByteArray(): ByteArray {
        val bos = ByteArrayOutputStream(serializedSize())
        DataOutputStream(bos).use { writeTo(it) }
        return bos.toByteArray()
    }

    /** Number of bytes [writeTo] writes. */
    fun serializedSize(): Int {
        var size = 1 + keyId.size + 4 + wrappedDek.size + 4 + wrapIv.size + 4 + noncePrefix.size
        if (RawHybridFormat.suiteOf(format) == RawHybridFormat.SUITE_ASYMMETRIC) {
            size += 4 + (ephemeralPublicKey?.size ?: 0) + 4 + (salt?.size ?: 0)
        }
        return size
    }

    companion object {
        // Header field bounds (reject malformed or hostile files before allocating)
        private const val MAX_EPHEMERAL_KEY_BYTES = 512
        private const val MAX_WRAPPED_DEK_BYTES = 256
        private const val MIN_IV_BYTES = 12
        private const val MAX_IV_BYTES = 16

        fun readFrom(input: DataInputStream): EnvelopeHeader {
            val format = input.readByte()
            if (!RawHybridKeyProvider.isKnownFormat(format)) {
                throw GeneralSecurityException("Unsupported envelope format: ${RawHybridKeyProvider.formatName(format)}")
            }
            val keyId = ByteArray(RawHybridKeyProvider.KEY_ID_SIZE).also { input.readFully(it) }
            var eph: ByteArray? = null
            var salt: ByteArray? = null
            if (RawHybridFormat.suiteOf(format) == RawHybridFormat.SUITE_ASYMMETRIC) {
                eph = readField(input, "ephemeral key", 1, MAX_EPHEMERAL_KEY_BYTES)
                salt = readField(input, "salt", RawHybridKeyProvider.SALT_SIZE_BYTES, RawHybridKeyProvider.SALT_SIZE_BYTES)
            }
            val wrappedDek = readField(input, "wrapped DEK", 1, MAX_WRAPPED_DEK_BYTES)
            val wrapIv = readField(input, "wrap IV", MIN_IV_BYTES, MAX_IV_BYTES)
            val noncePrefix = readField(input, "nonce prefix", SegmentedGcm.NONCE_PREFIX_SIZE, SegmentedGcm.NONCE_PREFIX_SIZE)
            return EnvelopeHeader(format, keyId, eph, salt, wrappedDek, wrapIv, noncePrefix)
        }

        private fun readField(input: DataInputStream, name: String, minLen: Int, maxLen: Int): ByteArray {
            val len = input.readInt()
            if (len < minLen || len > maxLen) {
                throw GeneralSecurityException("Malformed envelope: $name length $len not in [$minLen, $maxLen]")
            }
            return ByteArray(len).also { input.readFully(it) }
        }
    }
}

private fun serializeEnvelope(header: EnvelopeHeader, encryptedContent: ByteArray): ByteArray {
    // Exact size: a buffer that has to grow would briefly hold the content twice more.
    val bos = ByteArrayOutputStream(header.serializedSize() + encryptedContent.size)
    DataOutputStream(bos).use {
        header.writeTo(it)
        it.write(encryptedContent)
    }
    return bos.toByteArray()
}

private fun deserializeEnvelope(ciphertext: ByteArray): Pair<EnvelopeHeader, ByteArray> {
    val input = DataInputStream(ByteArrayInputStream(ciphertext))
    val header = EnvelopeHeader.readFrom(input)
    val content = input.readBytes()
    return header to content
}
