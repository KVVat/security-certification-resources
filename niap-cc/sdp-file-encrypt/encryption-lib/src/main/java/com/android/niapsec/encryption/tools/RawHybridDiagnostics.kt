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
}
