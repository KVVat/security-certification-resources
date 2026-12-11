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

package com.android.niapsec.encryption.internal

import android.util.Log
import com.android.niapsec.encryption.tools.RawHybridDiagnostics
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.TimeUnit

/**
 * [FCS_CKM_EXT.4] Releases Java-heap copies of key material that are made outside the library's
 * control, by running one explicit garbage collection shortly after a sensitive operation.
 *
 * Examples of such copies: the Android Keystore JCA provider buffers the plaintext of a 0x03 DEK
 * unwrap internally before returning it, and the software provider keeps objects of the 0x02
 * ephemeral key pair. They are unreachable as soon as the operation returns, but their bytes stay in
 * the Java heap until the next garbage collection, which an idle app may not run for a long time.
 *
 * Behavior:
 * - [schedule] is called at the end of each operation. The GC runs on a background daemon thread
 *   [RawHybridDiagnostics.heapSweepDelayMs] after the last call (debounced), so a burst of operations
 *   (for example a directory sweep) costs one GC.
 * - A continuous burst does not postpone the GC for more than [RawHybridDiagnostics.heapSweepMaxDeferMs].
 * - Native leftovers (keystore2, KeyMint HAL) are not affected; the residue flush handles those.
 *
 * Uses `Runtime.gc()`, which ART runs as an explicit collection (`System.gc()` on Android only
 * sets a hint).
 */
internal object HeapResidueSweeper {
    private const val TAG = "HeapResidueSweeper"

    private val lock = Any()
    private var executor: ScheduledExecutorService? = null
    private var pending: ScheduledFuture<*>? = null
    private var burstStartNanos = 0L

    /** The collection to run. Replaceable only by unit tests. */
    @Volatile
    internal var gcAction: () -> Unit = { Runtime.getRuntime().gc() }

    /** Requests one explicit GC after the current operation (see the class description). */
    fun schedule() {
        if (!RawHybridDiagnostics.heapSweepEnabled) return
        val delayMs = RawHybridDiagnostics.heapSweepDelayMs.coerceIn(0L, 60_000L)
        val maxDeferNanos = TimeUnit.MILLISECONDS.toNanos(RawHybridDiagnostics.heapSweepMaxDeferMs.coerceIn(0L, 600_000L))
        try {
            synchronized(lock) {
                val now = System.nanoTime()
                val current = pending
                if (current != null && !current.isDone) {
                    // Keep the scheduled GC if this burst has already been deferred long enough.
                    if (now - burstStartNanos >= maxDeferNanos) return
                    current.cancel(false)
                } else {
                    burstStartNanos = now
                }
                val ex = executor ?: Executors.newSingleThreadScheduledExecutor { r ->
                    Thread(r, "niapsec-heap-sweep").apply { isDaemon = true }
                }.also { executor = it }
                pending = ex.schedule({ runSweep() }, delayMs, TimeUnit.MILLISECONDS)
            }
        } catch (e: Exception) {
            Log.w(TAG, "Could not schedule the heap residue sweep (ignored)", e)
        }
    }

    private fun runSweep() {
        try {
            gcAction()
            RawHybridDiagnostics.heapSweepRuns.incrementAndGet()
        } catch (t: Throwable) {
            Log.w(TAG, "Heap residue sweep failed (ignored)", t)
        }
    }

    /** Waits until no sweep is pending (unit tests only). Returns false on timeout. */
    internal fun awaitIdleForTest(timeoutMs: Long): Boolean {
        val deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(timeoutMs)
        while (System.nanoTime() < deadline) {
            val done = synchronized(lock) { pending?.isDone ?: true }
            if (done) return true
            Thread.sleep(5)
        }
        return false
    }
}
