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
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import android.util.Log
import com.android.niapsec.encryption.api.RawHybridEnvelopeMode
import com.android.niapsec.encryption.internal.HeapResidueSweeper
import com.android.niapsec.encryption.internal.ZeroizingCipherDecryptInputStream
import com.android.niapsec.encryption.internal.ZeroizingCipherEncryptOutputStream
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
 * The first byte after the 4-byte provider header (`EHBR`) identifies the envelope. In both
 * envelopes the content is encrypted in the app with a random per-file AES-256 DEK using
 * AES-256-GCM; only the wrapping of the DEK differs.
 *
 * | Byte | Name                | Written                                       | DEK wrapping                                                                 |
 * |------|---------------------|-----------------------------------------------|------------------------------------------------------------------------------|
 * | 0x02 | [FORMAT_ASYMMETRIC] | device locked / before the first unlock (both modes); also unlocked in [RawHybridEnvelopeMode.ECDH_ONLY] | AES-256-GCM under a KEK from ECDH P-521 (software ephemeral key, DE-cached public key) + HKDF-SHA-512 with a random 32-byte salt |
 * | 0x03 | [FORMAT_SYMMETRIC]  | device unlocked; re-wrap target ([RawHybridEnvelopeMode.SYMMETRIC_AFTER_UNLOCK] only) | AES-256-GCM by an UnlockedDeviceRequired AES-256 key inside Android Keystore |
 *
 * In [RawHybridEnvelopeMode.SYMMETRIC_AFTER_UNLOCK] (default), 0x02 files are re-wrapped to 0x03
 * after unlock by a directory sweep, by [rewrapKeyToSymmetricUdr], or on the first read. Only the
 * DEK wrapping changes; the content ciphertext is kept. Other format bytes are rejected.
 *
 * Memory residue (OS layers, not fixable by the app): for 0x03 the DEK itself is sent to and
 * returned from Keystore, so it can remain in keystore2 / the KeyMint HAL until the OS zeroizes
 * those buffers. For 0x02, Keystore only returns the ECDH shared secret on read. After every
 * Keystore operation that carries secret material, the library runs a residue flush (dummy
 * operations of the same shape) to overwrite the freed buffers. Copies in the app's Java heap that
 * the library cannot zeroize (inside the Keystore JCA provider, or the software ephemeral key
 * objects) are released by one explicit GC shortly after the operation ([HeapResidueSweeper]).
 *
 * [Compliance Note]
 * * **FCS_STG_EXT.2 (Encrypted Key Storage):**
 * - The EC P-521 key-agreement private key and the AES-256 wrapping key are generated and stored
 * in Android Keystore and are never exported to the application.
 *
 * * **FCS_CKM.2/LOCKED (Key Establishment while locked):**
 * - Data received while the device is locked is protected with ECDH P-521 (NIST SP 800-56A Rev. 3)
 * against the DE-cached public key. The private key is not needed to encrypt.
 *
 * * **FCS_CKM_EXT.6 (Salt Generation):**
 * - Each 0x02 file gets a fresh 32-byte salt from [SecureRandom] for its KEK derivation (HKDF).
 *
 * * **FCS_CKM_EXT.4 (Key Destruction):**
 * - DEKs, KEKs and shared secrets are overwritten with zeros in `finally` blocks right after use.
 * - Java-heap copies made outside the library are released by an explicit GC shortly after each
 * seal or unseal ([HeapResidueSweeper]).
 * - Persistent keys are destroyed with `KeyStore.deleteEntry()`. The cached public key is
 * cleared from SharedPreferences ([destroy]).
 *
 * * **FDP_DAR_EXT.2 (Sensitive Data Encryption):**
 * - While locked, new data is encrypted with the asymmetric scheme (0x02). In the default mode it
 * is re-wrapped with the symmetric scheme (0x03) after unlock, whose key can only be used while the
 * device is unlocked (FDP_DAR_EXT.2.4).
 *
 * * **FIA_UAU_EXT.1 / UnlockedDeviceRequired:**
 * - The AES wrapping key always has `setUnlockedDeviceRequired(true)`. The EC master key uses the
 * `unlockedDeviceRequired` constructor flag (default `true` in EncryptionManager).
 */
class RawHybridKeyProvider(
    private val context: Context,
    private val masterKeyUri: String,
    _unlockedDeviceRequired: Boolean,
    private val keysetPrefName: String,
    private val lockStatePollCount: Int = 5,
    private val lockStatePollIntervalMs: Long = 100,
    private val envelopeMode: RawHybridEnvelopeMode = RawHybridEnvelopeMode.SYMMETRIC_AFTER_UNLOCK
) : KeyProvider {

    private val masterKeyAlias = masterKeyUri.removePrefix("android-keystore://")

    /** AES-256-GCM key that wraps 0x03 DEKs inside Keystore (always UnlockedDeviceRequired). */
    private val symmetricKeyAlias = "${masterKeyAlias}_aes_udr"

    private val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
    val unlockedDeviceRequired: Boolean = _unlockedDeviceRequired

    private val storageContext: Context = context.createDeviceProtectedStorageContext()

    private val prefs = storageContext.getSharedPreferences(keysetPrefName, Context.MODE_PRIVATE)

    private val secureRandom = SecureRandom()
    private val symmetricKeyLock = Any()

    companion object {
        private const val TAG = "RawHybridKeyProvider"
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val KEY_PUBLIC_KEY_PREF = "master_public_key"
        private const val EC_KEY_ALGORITHM = KeyProperties.KEY_ALGORITHM_EC
        private const val EC_CURVE = "secp521r1"
        private const val KEY_AGREEMENT_ALGORITHM = "ECDH"
        private const val DEK_ALGORITHM = "AES"
        private const val DEK_WRAPPING_CIPHER = "AES/GCM/NoPadding"
        private const val DEK_SIZE_BITS = 256
        private const val DEK_SIZE_BYTES = DEK_SIZE_BITS / 8
        private const val KEK_SIZE_BYTES = 32
        private const val DATA_CIPHER = "AES/GCM/NoPadding"
        private const val GCM_TAG_LENGTH_BITS = 128

        /** Size of the random per-file salt of the 0x02 KEK derivation (FCS_CKM_EXT.6). */
        const val SALT_SIZE_BYTES = 32

        // ---- Envelope format identifiers (first byte after the provider header) ----

        /**
         * Asymmetric envelope: ECDH P-521 (software ephemeral key against the DE-cached public key)
         * + HKDF-SHA-512 with a random 32-byte salt stored in the header. Written while the device
         * is locked or before the first unlock (and always in [RawHybridEnvelopeMode.ECDH_ONLY]).
         */
        const val FORMAT_ASYMMETRIC: Byte = 0x02

        /**
         * Symmetric envelope: the DEK is wrapped with AES-256-GCM by an UnlockedDeviceRequired
         * AES-256 key inside Android Keystore. Written while unlocked and used as the re-wrap target
         * ([RawHybridEnvelopeMode.SYMMETRIC_AFTER_UNLOCK]).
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

        fun isKnownFormat(format: Byte): Boolean = format == FORMAT_ASYMMETRIC || format == FORMAT_SYMMETRIC

        /** Files written while the device was locked (asymmetric, public key only). */
        fun isLockedWriteFormat(format: Byte): Boolean = format == FORMAT_ASYMMETRIC

        /** Files whose wrapping key can only be used while the device is unlocked. */
        fun isUnlockedOnlyFormat(format: Byte): Boolean = format == FORMAT_SYMMETRIC

        fun formatName(format: Byte): String = when (format) {
            FORMAT_ASYMMETRIC -> "0x02 ASYMMETRIC (ECDH P-521)"
            FORMAT_SYMMETRIC -> "0x03 SYMMETRIC (Keystore AES-GCM)"
            else -> "UNSUPPORTED(0x%02x)".format(format.toInt() and 0xFF)
        }
    }

    init {
        generateAndStoreKeyPairIfNeeded()
        if (envelopeMode == RawHybridEnvelopeMode.SYMMETRIC_AFTER_UNLOCK) {
            try {
                getOrCreateSymmetricKey()
            } catch (e: Exception) {
                // For example, first use before the first unlock. Retried on the next unlocked
                // write; until then, writes use the asymmetric format (0x02).
                Log.w(TAG, "Symmetric wrapping key not available yet: ${e.message}")
            }
        }
    }

    private fun generateAndStoreKeyPairIfNeeded() {

        if (keyStore.containsAlias(masterKeyAlias)) {
            if (!prefs.contains(KEY_PUBLIC_KEY_PREF)) {
                try {
                    val entry = keyStore.getEntry(masterKeyAlias, null) as? KeyStore.PrivateKeyEntry
                    entry?.certificate?.publicKey?.let { publicKey ->
                        savePublicKey(publicKey)
                    }
                } catch (e: Exception) {
                    // Key might be broken!, only record the log in this time.
                }
            }
        } else {
            // New key generation
            val kpg = KeyPairGenerator.getInstance(EC_KEY_ALGORITHM, ANDROID_KEYSTORE)
            val spec = KeyGenParameterSpec.Builder(
                masterKeyAlias,
                KeyProperties.PURPOSE_AGREE_KEY
            )
                .setAlgorithmParameterSpec(ECGenParameterSpec(EC_CURVE))
                .setDigests(KeyProperties.DIGEST_SHA512)
                // [FIA_UAU_EXT.1] Authentication for Cryptographic Operation
                // * ENFORCEMENT: Configures the TSF (Android Keystore) to reject key agreement operations
                //   if the user has not authenticated (device locked).
                .setUnlockedDeviceRequired(unlockedDeviceRequired)
                .build()

            kpg.initialize(spec)
            val keyPair = kpg.generateKeyPair()

            savePublicKey(keyPair.public)
        }
    }

    /**
     * Returns the AES-256-GCM key that wraps 0x03 DEKs inside Keystore and creates it on first use.
     * It is always UnlockedDeviceRequired, so 0x03 data cannot be read while the device is locked,
     * whatever the master key policy.
     */
    private fun getOrCreateSymmetricKey(): SecretKey = synchronized(symmetricKeyLock) {
        (keyStore.getKey(symmetricKeyAlias, null) as? SecretKey)?.let { return it }
        val keyGenerator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
        keyGenerator.init(
            KeyGenParameterSpec.Builder(symmetricKeyAlias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                // [FDP_DAR_EXT.2.4] ALWAYS UDR: the symmetric envelope is unlocked-only.
                .setUnlockedDeviceRequired(true)
                .build()
        )
        keyGenerator.generateKey()
    }

    private fun savePublicKey(publicKey: PublicKey) {
        val encodedKey = Base64.encodeToString(publicKey.encoded, Base64.NO_WRAP)
        prefs.edit().putString(KEY_PUBLIC_KEY_PREF, encodedKey).apply()
    }

    private fun loadRecipientPublicKey(): PublicKey {
        val encodedKey = prefs.getString(KEY_PUBLIC_KEY_PREF, null)
            ?: throw GeneralSecurityException("Master public key not found in SharedPreferences.")
        val bytes = Base64.decode(encodedKey, Base64.NO_WRAP)
        val spec = X509EncodedKeySpec(bytes)
        return KeyFactory.getInstance(EC_KEY_ALGORITHM).generatePublic(spec)
    }

    private fun loadRecipientPrivateKey(): PrivateKey {
        val entry = keyStore.getEntry(masterKeyAlias, null)
            ?: throw GeneralSecurityException("Master key alias not found in Keystore: $masterKeyAlias")
        if (entry !is KeyStore.PrivateKeyEntry) {
            throw GeneralSecurityException("Keystore entry is not a private key: $masterKeyAlias")
        }
        return entry.privateKey
    }

    private fun newSalt(): ByteArray = ByteArray(SALT_SIZE_BYTES).also { secureRandom.nextBytes(it) }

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

    /** AAD of the DEK wrap: `format byte` (0x03) or `format byte || salt` (0x02). */
    private fun wrapAad(format: Byte, salt: ByteArray?): ByteArray =
        if (salt == null) byteArrayOf(format) else byteArrayOf(format) + salt

    // ------------------------------------------------------------------------------------------
    // DEK sealing / unsealing
    // ------------------------------------------------------------------------------------------

    /**
     * [FDP_DAR_EXT.2] Uses the symmetric envelope (0x03) while unlocked in the default mode. Uses
     * the asymmetric envelope (0x02) while locked or before the first unlock, in
     * [RawHybridEnvelopeMode.ECDH_ONLY], or if the symmetric envelope fails.
     */
    private fun sealDekForCurrentLockState(dek: ByteArray, dataIv: ByteArray, op: String): EnvelopeHeader {
        if (envelopeMode == RawHybridEnvelopeMode.SYMMETRIC_AFTER_UNLOCK && !isDeviceLockedReliably()) {
            try {
                return sealDekSymmetric(dek, dataIv, op)
            } catch (e: Exception) {
                Log.w(TAG, "$op: symmetric envelope (0x03) unavailable, using asymmetric (0x02)", e)
            }
        }
        return sealDekAsymmetric(dek, dataIv, op)
    }

    /**
     * Wraps [dek] in a new 0x03 envelope with the Keystore AES key. Needs the device unlocked (UDR).
     * The DEK is sent to Keystore; the residue flush runs right after. [dek] is not modified.
     */
    private fun sealDekSymmetric(dek: ByteArray, dataIv: ByteArray, op: String): EnvelopeHeader {
        val aesKey = getOrCreateSymmetricKey()
        val wrapCipher = Cipher.getInstance(DEK_WRAPPING_CIPHER)
        try {
            wrapCipher.init(Cipher.ENCRYPT_MODE, aesKey) // Keystore generates the IV
            val wrapIv = wrapCipher.iv
            wrapCipher.updateAAD(wrapAad(FORMAT_SYMMETRIC, null))
            val wrappedDek = wrapCipher.doFinal(dek)
            return EnvelopeHeader(FORMAT_SYMMETRIC, null, null, wrappedDek, wrapIv, dataIv)
        } finally {
            SecurityAuditLogger.logLine("===== $op: seal DEK ${formatName(FORMAT_SYMMETRIC)} =====")
            flushKeystoreAesResidue(aesKey)
            HeapResidueSweeper.schedule()
        }
    }

    /**
     * Wraps [dek] in a new 0x02 envelope with only the DE-cached public key. Works while locked
     * and before the first unlock, because no Keystore secret is used. [dek] is not modified.
     */
    private fun sealDekAsymmetric(dek: ByteArray, dataIv: ByteArray, op: String): EnvelopeHeader {
        val recipientPubKey = loadRecipientPublicKey()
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
            wrapCipher.updateAAD(wrapAad(FORMAT_ASYMMETRIC, salt))
            val wrappedDek = wrapCipher.doFinal(dek)
            return EnvelopeHeader(FORMAT_ASYMMETRIC, ephemeralPublicKey, salt, wrappedDek, wrapIv, dataIv)
        } finally {
            SecurityAuditLogger.logLine("===== $op: seal DEK ${formatName(FORMAT_ASYMMETRIC)} =====")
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
     * Recovers the DEK from [header]. Uses Android Keystore (ECDH for 0x02, AES-GCM for 0x03), so
     * the corresponding key must be usable: UDR keys require the device to be unlocked (Keystore
     * throws otherwise). The caller must zeroize the returned DEK.
     */
    private fun unsealDek(header: EnvelopeHeader, op: String): ByteArray =
        if (header.format == FORMAT_SYMMETRIC) unsealDekSymmetric(header, op) else unsealDekAsymmetric(header, op)

    private fun unsealDekSymmetric(header: EnvelopeHeader, op: String): ByteArray {
        val aesKey = getOrCreateSymmetricKey()
        val unwrapCipher = Cipher.getInstance(DEK_WRAPPING_CIPHER)
        try {
            unwrapCipher.init(Cipher.DECRYPT_MODE, aesKey, GCMParameterSpec(GCM_TAG_LENGTH_BITS, header.wrapIv))
            unwrapCipher.updateAAD(wrapAad(FORMAT_SYMMETRIC, null))
            return unwrapCipher.doFinal(header.wrappedDek)
        } finally {
            SecurityAuditLogger.logLine("===== $op: unseal DEK ${formatName(FORMAT_SYMMETRIC)} =====")
            flushKeystoreAesResidue(aesKey)
            // The Keystore JCA provider keeps its own copies of the unwrapped DEK until GC.
            HeapResidueSweeper.schedule()
        }
    }

    private fun unsealDekAsymmetric(header: EnvelopeHeader, op: String): ByteArray {
        val salt = header.salt ?: throw GeneralSecurityException("0x02 envelope without salt")
        val ephemeralPublicKeyBytes = header.ephemeralPublicKey
            ?: throw GeneralSecurityException("0x02 envelope without ephemeral public key")
        var recipientPrivateKey: PrivateKey? = null
        var sharedSecret: ByteArray? = null
        var kek: ByteArray? = null
        var kekSpec: CleanSecretKeySpec? = null
        var unwrapCipher: Cipher? = null
        try {
            val privateKey = loadRecipientPrivateKey()
            recipientPrivateKey = privateKey
            val ephemeralPublicKey = KeyFactory.getInstance(EC_KEY_ALGORITHM)
                .generatePublic(X509EncodedKeySpec(ephemeralPublicKeyBytes))

            val keyAgreement = KeyAgreement.getInstance(KEY_AGREEMENT_ALGORITHM)
            keyAgreement.init(privateKey)
            keyAgreement.doPhase(ephemeralPublicKey, true)
            sharedSecret = keyAgreement.generateSecret()
            flushKeystoreEcdhResidue(privateKey)

            kek = deriveAsymmetricKek(sharedSecret!!, ephemeralPublicKeyBytes, salt)
            kekSpec = CleanSecretKeySpec(kek, DEK_ALGORITHM)
            unwrapCipher = Cipher.getInstance(DEK_WRAPPING_CIPHER)
            unwrapCipher.init(Cipher.DECRYPT_MODE, kekSpec, GCMParameterSpec(GCM_TAG_LENGTH_BITS, header.wrapIv))
            unwrapCipher.updateAAD(wrapAad(FORMAT_ASYMMETRIC, salt))
            return unwrapCipher.doFinal(header.wrappedDek)
        } finally {
            SecurityAuditLogger.logLine("===== $op: unseal DEK ${formatName(FORMAT_ASYMMETRIC)} =====")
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
        override fun encrypt(plaintext: ByteArray, associatedData: ByteArray): ByteArray {
            val dekBytes = ByteArray(DEK_SIZE_BYTES)
            var dekSpec: CleanSecretKeySpec? = null
            var dataCipher: Cipher? = null
            try {
                secureRandom.nextBytes(dekBytes)
                dekSpec = CleanSecretKeySpec(dekBytes, DEK_ALGORITHM)
                dataCipher = Cipher.getInstance(DATA_CIPHER)
                dataCipher.init(Cipher.ENCRYPT_MODE, dekSpec)
                dataCipher.updateAAD(associatedData)
                val dataIv = dataCipher.iv
                val header = sealDekForCurrentLockState(dekBytes, dataIv, "Encrypt")
                val encryptedContent = dataCipher.doFinal(plaintext)
                return serializeEnvelope(header, encryptedContent)
            } finally {
                SecurityAuditLogger.logKeyMaterial("Data Encryption Key (DEK)", dekBytes)
                // [FCS_CKM_EXT.4] Explicit zeroization
                dekBytes.fill(0)
                dekSpec?.let { if (!it.isDestroyed) it.destroy() }
                dataCipher?.let { clearCipherState(it) }
            }
        }

        override fun decrypt(ciphertext: ByteArray, associatedData: ByteArray): ByteArray {
            val (header, encryptedContent) = deserializeEnvelope(ciphertext)
            var dekBytes: ByteArray? = null
            var dekSpec: CleanSecretKeySpec? = null
            val dataCipher = Cipher.getInstance(DATA_CIPHER)
            try {
                dekBytes = unsealDek(header, "Decrypt")
                dekSpec = CleanSecretKeySpec(dekBytes, DEK_ALGORITHM)
                dataCipher.init(Cipher.DECRYPT_MODE, dekSpec, GCMParameterSpec(GCM_TAG_LENGTH_BITS, header.dataIv))
                dataCipher.updateAAD(associatedData)
                return dataCipher.doFinal(encryptedContent)
            } finally {
                SecurityAuditLogger.logKeyMaterial("Data Encryption Key (DEK)", dekBytes)
                // [FCS_CKM_EXT.4] Explicit zeroization
                dekBytes?.fill(0)
                dekSpec?.let { if (!it.isDestroyed) it.destroy() }
                // Also overwrites the cipher's cached key state
                clearCipherState(dataCipher)
                header.ephemeralPublicKey?.fill(0)
            }
        }
    }

    // ------------------------------------------------------------------------------------------
    // StreamingAead (same on-disk layout as the Aead path)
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

        override fun newEncryptingStream(ciphertext: OutputStream, associatedData: ByteArray): OutputStream {
            val dekBytes = ByteArray(DEK_SIZE_BYTES)
            var dekSpec: CleanSecretKeySpec? = null
            var dataCipher: Cipher? = null
            var streamReturned = false
            try {
                secureRandom.nextBytes(dekBytes)
                dekSpec = CleanSecretKeySpec(dekBytes, DEK_ALGORITHM)
                dataCipher = Cipher.getInstance(DATA_CIPHER)
                dataCipher.init(Cipher.ENCRYPT_MODE, dekSpec)
                dataCipher.updateAAD(associatedData)
                // The header is complete before anything is written, so a failed 0x03 attempt
                // can fall back to 0x02 without leaving a partial header in the output.
                val header = sealDekForCurrentLockState(dekBytes, dataCipher.iv, "Stream Encrypt")
                val dos = DataOutputStream(ciphertext)
                header.writeTo(dos)
                dos.flush()

                // [FCS_CKM_EXT.4] Defer DEK destruction until stream close() so lazy JCA/Conscrypt
                // AEAD context initialization does not read a zeroed key buffer.
                val keySpecForClose = dekSpec
                streamReturned = true
                return ZeroizingCipherEncryptOutputStream(ciphertext, dataCipher, keySpecForClose)
            } finally {
                SecurityAuditLogger.logKeyMaterial("Data Encryption Key (DEK)", dekBytes)
                dekBytes.fill(0)
                if (!streamReturned) {
                    dekSpec?.let { if (!it.isDestroyed) it.destroy() }
                    dataCipher?.let { clearCipherState(it) }
                }
            }
        }

        override fun newDecryptingStream(ciphertext: InputStream, associatedData: ByteArray): InputStream {
            // DataInputStream does not read ahead, so the remaining bytes of [ciphertext] are the content.
            val header = EnvelopeHeader.readFrom(DataInputStream(ciphertext))
            var dekBytes: ByteArray? = null
            var dekSpec: CleanSecretKeySpec? = null
            var dataCipher: Cipher? = null
            var streamReturned = false
            try {
                dekBytes = unsealDek(header, "Stream Decrypt")
                dekSpec = CleanSecretKeySpec(dekBytes, DEK_ALGORITHM)
                dataCipher = Cipher.getInstance(DATA_CIPHER)
                dataCipher.init(Cipher.DECRYPT_MODE, dekSpec, GCMParameterSpec(GCM_TAG_LENGTH_BITS, header.dataIv))
                dataCipher.updateAAD(associatedData)

                val keySpecForClose = dekSpec
                streamReturned = true
                return ZeroizingCipherDecryptInputStream(ciphertext, dataCipher, keySpecForClose)
            } finally {
                SecurityAuditLogger.logKeyMaterial("Data Encryption Key (DEK)", dekBytes)
                dekBytes?.fill(0)
                header.ephemeralPublicKey?.fill(0)
                if (!streamReturned) {
                    dekSpec?.let { if (!it.isDestroyed) it.destroy() }
                    dataCipher?.let { clearCipherState(it) }
                }
            }
        }
    }

    override fun getAead(): Aead = rawHybridAead
    override fun getStreamingAead(): StreamingAead = rawHybridStreamingAead
    override fun getUnlockDeviceRequired(): Boolean = unlockedDeviceRequired

    /**
     * [FDP_DAR_EXT.2.4] Re-wraps the DEK of a 0x02 envelope into a new 0x03 symmetric envelope.
     * The content ciphertext and its IV are reused unchanged. Needs the device to be unlocked.
     * Returns the input unchanged when no re-wrap is needed (0x03, or [RawHybridEnvelopeMode.ECDH_ONLY]).
     */
    override fun rewrapKeyToSymmetricUdr(encryptedDek: ByteArray): ByteArray {
        val (header, encryptedContent) = deserializeEnvelope(encryptedDek)
        if (!needsRewrap(header.format)) return encryptedDek

        var dekBytes: ByteArray? = null
        try {
            dekBytes = unsealDek(header, "Rewrap")
            val newHeader = sealDekSymmetric(dekBytes, header.dataIv, "Rewrap")
            return serializeEnvelope(newHeader, encryptedContent)
        } finally {
            SecurityAuditLogger.logKeyMaterial("Data Encryption Key (DEK)", dekBytes)
            dekBytes?.fill(0)
            header.ephemeralPublicKey?.fill(0)
        }
    }

    /**
     * [FDP_DAR_EXT.2.4] Streaming form of [rewrapKeyToSymmetricUdr] for files: reads only the 0x02
     * envelope header, writes the new 0x03 header, and leaves the content (unchanged by a re-wrap,
     * because its AAD is only the provider header) for the caller to copy.
     */
    override fun rewrapEnvelopeHeader(input: InputStream, output: OutputStream): Boolean {
        val header = EnvelopeHeader.readFrom(DataInputStream(input))
        if (!needsRewrap(header.format)) {
            throw GeneralSecurityException("Envelope ${formatName(header.format)} does not need a re-wrap")
        }
        var dekBytes: ByteArray? = null
        try {
            dekBytes = unsealDek(header, "Rewrap")
            val newHeader = sealDekSymmetric(dekBytes, header.dataIv, "Rewrap")
            DataOutputStream(output).let {
                newHeader.writeTo(it)
                it.flush()
            }
            return true
        } finally {
            SecurityAuditLogger.logKeyMaterial("Data Encryption Key (DEK)", dekBytes)
            dekBytes?.fill(0)
            header.ephemeralPublicKey?.fill(0)
        }
    }

    override fun isSymmetricallyWrapped(encryptedDek: ByteArray): Boolean {
        if (encryptedDek.isEmpty()) return false
        return encryptedDek[0] == FORMAT_SYMMETRIC
    }

    /** Only the default mode re-wraps, and only 0x02 files. */
    override fun needsRewrap(formatByte: Byte): Boolean =
        envelopeMode == RawHybridEnvelopeMode.SYMMETRIC_AFTER_UNLOCK && formatByte == FORMAT_ASYMMETRIC

    override fun shouldRewrapOnRead(formatByte: Byte): Boolean =
        needsRewrap(formatByte) && !isDeviceLockedNow()

    override fun destroy() {
        // [FCS_CKM_EXT.4] & [FCS_STG_EXT.2] Secure deletion from persistent storage
        val aliasesToDelete = listOf(
            masterKeyAlias,
            symmetricKeyAlias,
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
 * Parsed envelope header. On-disk layout (all lengths are big-endian 32-bit ints):
 *
 *     0x02 : format | len eph | eph | len salt | salt | len wrapped | wrapped | len wrapIv | wrapIv | len dataIv | dataIv | content
 *     0x03 : format | len wrapped | wrapped | len wrapIv | wrapIv | len dataIv | dataIv | content
 */
private class EnvelopeHeader(
    val format: Byte,
    val ephemeralPublicKey: ByteArray?,
    val salt: ByteArray?,
    val wrappedDek: ByteArray,
    val wrapIv: ByteArray,
    val dataIv: ByteArray
) {
    fun writeTo(out: DataOutputStream) {
        out.writeByte(format.toInt())
        if (format == RawHybridKeyProvider.FORMAT_ASYMMETRIC) {
            val eph = ephemeralPublicKey ?: throw IllegalArgumentException("Ephemeral public key required for 0x02")
            val s = salt ?: throw IllegalArgumentException("Salt required for 0x02")
            out.writeInt(eph.size)
            out.write(eph)
            out.writeInt(s.size)
            out.write(s)
        }
        out.writeInt(wrappedDek.size)
        out.write(wrappedDek)
        out.writeInt(wrapIv.size)
        out.write(wrapIv)
        out.writeInt(dataIv.size)
        out.write(dataIv)
    }

    /** Number of bytes [writeTo] writes. */
    fun serializedSize(): Int {
        var size = 1 + 4 + wrappedDek.size + 4 + wrapIv.size + 4 + dataIv.size
        if (format == RawHybridKeyProvider.FORMAT_ASYMMETRIC) {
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
            var eph: ByteArray? = null
            var salt: ByteArray? = null
            if (format == RawHybridKeyProvider.FORMAT_ASYMMETRIC) {
                eph = readField(input, "ephemeral key", 1, MAX_EPHEMERAL_KEY_BYTES)
                salt = readField(input, "salt", RawHybridKeyProvider.SALT_SIZE_BYTES, RawHybridKeyProvider.SALT_SIZE_BYTES)
            }
            val wrappedDek = readField(input, "wrapped DEK", 1, MAX_WRAPPED_DEK_BYTES)
            val wrapIv = readField(input, "wrap IV", MIN_IV_BYTES, MAX_IV_BYTES)
            val dataIv = readField(input, "data IV", MIN_IV_BYTES, MAX_IV_BYTES)
            return EnvelopeHeader(format, eph, salt, wrappedDek, wrapIv, dataIv)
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
