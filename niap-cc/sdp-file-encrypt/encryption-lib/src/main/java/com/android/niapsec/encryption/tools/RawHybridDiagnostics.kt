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

package com.android.niapsec.encryption.tools

import java.util.concurrent.atomic.AtomicInteger

/**
 * [Diagnostics only] Switches used by memory remanence audits and instrumentation tests of
 * [com.android.niapsec.encryption.internal.keymanagement.RawHybridKeyProvider].
 *
 * The defaults are the production behavior. Apps must not change these values. They exist,
 * like [SecurityAuditLogger.keyMaterialObserver], so that audit tooling can compare
 * configurations on a real device.
 */
object RawHybridDiagnostics {
    /**
     * When true (default), each Keystore operation that carries secret material (ECDH shared
     * secret; DEK wrapped or unwrapped by the Keystore AES key) is followed by concurrent dummy
     * operations of the same shape. They overwrite freed buffers in keystore2 and the KeyMint HAL.
     * Set it to false only to measure what the flush removes.
     */
    @Volatile
    var residueFlushEnabled: Boolean = true

    /**
     * Shape of the residue flush: number of concurrent threads and dummy operations per thread
     * (default 6 x 2 = 12). It is tunable only so that audits can find the smallest flush that
     * still leaves no residue on a given device.
     */
    @Volatile
    var flushParallelThreads: Int = 6

    @Volatile
    var flushRoundsPerThread: Int = 2

    /** Number of ECDH residue flushes executed so far (read-only for tests and audits). */
    val ecdhFlushRuns = AtomicInteger(0)

    /** Number of AES (0x03 wrap / unwrap) residue flushes executed so far (read-only for tests and audits). */
    val aesFlushRuns = AtomicInteger(0)

    /**
     * When true, the write path acts as if the device were locked and produces the asymmetric
     * format (0x02) even while unlocked. Reads and re-wrap decisions are not affected.
     */
    @Volatile
    var forceLockedWritePath: Boolean = false

    /**
     * When true (default), every seal or unseal of a DEK is followed by one explicit garbage
     * collection on a background thread (debounced), so that Java-heap copies made outside the
     * library (for example inside the Keystore JCA provider) are released within seconds. Set it to
     * false only to measure what the sweep removes.
     */
    @Volatile
    var heapSweepEnabled: Boolean = true

    /** Delay between the last operation of a burst and the explicit GC (default 1 s). */
    @Volatile
    var heapSweepDelayMs: Long = 1_000L

    /** Longest time a continuous burst of operations can postpone the GC (default 5 s). */
    @Volatile
    var heapSweepMaxDeferMs: Long = 5_000L

    /** Number of explicit GCs run by the sweep so far (read-only for tests and audits). */
    val heapSweepRuns = AtomicInteger(0)

    /**
     * [Audit only] Whether the 0x02 ephemeral private key is exported (PKCS#8) to an attached
     * [SecurityAuditLogger.keyMaterialObserver]. Without an observer it is never exported. The export
     * itself leaves a copy in the native heap, so audits can switch it off to check the production path.
     */
    @Volatile
    var auditExportEphemeralPrivateKey: Boolean = true
}
