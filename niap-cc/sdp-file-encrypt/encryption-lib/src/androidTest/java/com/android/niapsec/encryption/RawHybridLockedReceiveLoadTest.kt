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
import android.util.Log
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.android.niapsec.encryption.api.EncryptionManager
import com.android.niapsec.encryption.api.KeyProviderType
import com.android.niapsec.encryption.api.ProtectedDataTooLargeException
import com.android.niapsec.encryption.api.SweepResult
import com.android.niapsec.encryption.tools.RawHybridDiagnostics
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeFalse
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File
import java.util.UUID
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import kotlin.random.Random

/**
 * Load scenarios for data received while the device is locked (B-6), run with the default limits:
 *
 * - a large attachment (48 MB) while the app already uses 60 MB: before the limit, the in-memory
 *   write ran out of memory. The in-memory API now fails cleanly above `maxBufferedPlaintextBytes`;
 *   the stream API (segmented content, B-2) writes it with constant memory;
 * - a sweep while the heap is almost full: before, an OutOfMemoryError in a residue-flush thread
 *   killed the process; now nothing escapes;
 * - a backlog of many small files: a sweep with a time budget stops early and reports what is left.
 *
 * The load can be changed with `-e lockedLoadSizeMb`, `-e lockedLoadBallastMb`, `-e lockedLoadFiles`.
 * Results are logged under the tag `LockedReceiveLoad`.
 */
@RunWith(AndroidJUnit4::class)
class RawHybridLockedReceiveLoadTest {

    private companion object {
        const val TAG = "LockedReceiveLoad"
        const val MB = 1024 * 1024
    }

    private lateinit var context: Context
    private lateinit var manager: EncryptionManager
    private lateinit var workDir: File

    private fun intArg(name: String, default: Int) =
        InstrumentationRegistry.getArguments().getString(name)?.toIntOrNull() ?: default

    @Before
    fun setUp() {
        context = InstrumentationRegistry.getInstrumentation().targetContext
        val keyguard = context.getSystemService(Context.KEYGUARD_SERVICE) as KeyguardManager
        assumeFalse("The scenarios need the device to be unlocked", keyguard.isDeviceLocked)
        manager = EncryptionManager(
            context, "android-keystore://locked_load_${UUID.randomUUID()}", KeyProviderType.RAW_HYBRID, true
        )
        workDir = File(context.cacheDir, "locked_load_${UUID.randomUUID()}").apply { mkdirs() }
    }

    @After
    fun tearDown() {
        RawHybridDiagnostics.forceLockedWritePath = false
        workDir.deleteRecursively()
        manager.destroy()
    }

    private fun settleHeap() {
        repeat(3) {
            Runtime.getRuntime().gc()
            Thread.sleep(100)
        }
    }

    private class Run(val error: Throwable?, val peakMb: Long, val ms: Long)

    private fun measure(block: () -> Unit): Run {
        settleHeap()
        val rt = Runtime.getRuntime()
        val baseline = rt.totalMemory() - rt.freeMemory()
        val peak = AtomicLong(baseline)
        val running = AtomicBoolean(true)
        val sampler = Thread {
            while (running.get()) {
                val used = rt.totalMemory() - rt.freeMemory()
                if (used > peak.get()) peak.set(used)
                try { Thread.sleep(2) } catch (_: InterruptedException) { break }
            }
        }.apply { isDaemon = true; start() }
        val start = System.nanoTime()
        var error: Throwable? = null
        try {
            block()
        } catch (t: Throwable) {
            error = t
        } finally {
            running.set(false)
            sampler.join(1_000)
        }
        return Run(error, (peak.get() - baseline) / MB, (System.nanoTime() - start) / 1_000_000)
    }

    /** Writes [sizeMb] MB in 1 MB chunks, as an app that receives an attachment would. */
    private fun lockedWrite(file: File, sizeMb: Int, streaming: Boolean, seed: Int = sizeMb) {
        val chunk = ByteArray(MB)
        Random(seed).nextBytes(chunk)
        RawHybridDiagnostics.forceLockedWritePath = true
        try {
            val out = if (streaming) manager.encryptToFileStream(file) else manager.encryptToFile(file)
            out.use { repeat(sizeMb) { _ -> it.write(chunk) } }
        } finally {
            RawHybridDiagnostics.forceLockedWritePath = false
            chunk.fill(0)
        }
    }

    private fun withBallast(mb: Int, block: () -> Run): Run {
        val ballast = List(mb) { ByteArray(MB) { 1 } }
        val run = block()
        Log.i(TAG, "  (ballast ${ballast.size} MB)")
        return run
    }

    @Test
    fun largeAttachmentReceivedWhileLocked_streamsOrFailsCleanlyAboveTheLimit() {
        val sizeMb = intArg("lockedLoadSizeMb", 48)
        val ballastMb = intArg("lockedLoadBallastMb", 60)
        val limitMb = EncryptionManager.defaultMaxBufferedPlaintextBytes() / MB
        for (streaming in listOf(true, false)) {
            val file = File(workDir, "att_${if (streaming) "stream" else "mem"}.enc")
            val run = withBallast(ballastMb) { measure { lockedWrite(file, sizeMb, streaming) } }
            Log.i(TAG, "locked write ${if (streaming) "encryptToFileStream" else "encryptToFile"}: " +
                "$sizeMb MB (limit $limitMb MB), ballast $ballastMb MB, maxHeap ${Runtime.getRuntime().maxMemory() / MB} MB -> " +
                "peak ${run.peakMb} MB, ${run.ms} ms, error=${run.error}, file exists=${file.exists()}")
            if (streaming) {
                // [B-2] Constant memory: no limit for the stream API.
                assertNull("the stream write must succeed: ${run.error}", run.error)
                assertTrue("stream write used ${run.peakMb} MB of Java heap", run.peakMb < 12)
                val expected = ByteArray(MB).also { Random(sizeMb).nextBytes(it) }
                val buf = ByteArray(MB)
                manager.decryptFromFileStream(file).use { input ->
                    repeat(sizeMb) {
                        var read = 0
                        while (read < MB) {
                            val n = input.read(buf, read, MB - read)
                            assertTrue("short read", n > 0)
                            read += n
                        }
                        assertArrayEquals(expected, buf)
                    }
                    assertEquals(-1, input.read())
                }
                file.delete()
            } else {
                assertTrue("expected ProtectedDataTooLargeException, got ${run.error}", run.error is ProtectedDataTooLargeException)
                assertFalse("the partial file must be deleted", file.exists())
            }
            settleHeap()
        }
    }

    @Test
    fun attachmentBelowTheLimitIsWrittenAndReadable() {
        val limitMb = (EncryptionManager.defaultMaxBufferedPlaintextBytes() / MB).toInt()
        val sizeMb = (limitMb - 2).coerceAtLeast(1)
        for (streaming in listOf(true, false)) {
            val file = File(workDir, "small_${if (streaming) "stream" else "mem"}.enc")
            val run = measure { lockedWrite(file, sizeMb, streaming, seed = 3) }
            Log.i(TAG, "locked write below the limit (${if (streaming) "stream" else "mem"}): $sizeMb MB of $limitMb MB -> " +
                "peak ${run.peakMb} MB, error=${run.error}")
            assertNull(run.error)
            val expected = ByteArray(MB).also { Random(3).nextBytes(it) }
            val buf = ByteArray(MB)
            manager.decryptFromFile(file).use { input ->
                repeat(sizeMb) {
                    var read = 0
                    while (read < MB) {
                        val n = input.read(buf, read, MB - read)
                        assertTrue("short read", n > 0)
                        read += n
                    }
                    assertArrayEquals(expected, buf)
                }
            }
        }
    }

    @Test
    fun sweepUnderMemoryPressureDoesNotCrash() {
        val files = (1..3).map { File(workDir, "pending_$it.enc") }
        files.forEach { lockedWrite(it, 4, streaming = false) }
        settleHeap()
        // Fill the heap until almost nothing is left, as an app close to its limit would be.
        val ballast = mutableListOf<ByteArray>()
        try {
            while (true) ballast.add(ByteArray(256 * 1024))
        } catch (_: OutOfMemoryError) {
            repeat(4) { if (ballast.isNotEmpty()) ballast.removeAt(ballast.size - 1) }
        }
        var result: SweepResult? = null
        val run = measure { result = manager.sweepAndRewrapDirectory(workDir, 0L) }
        val heldMb = ballast.size / 4
        ballast.clear()
        settleHeap()
        Log.i(TAG, "sweep under memory pressure (heap filled, $heldMb MB held): result=$result, " +
            "error=${run.error}, ${run.ms} ms")
        assertNull("nothing may escape the sweep", run.error)
        // Whatever was not done under pressure is done by the next sweep.
        val second = manager.sweepAndRewrapDirectory(workDir, 0L)
        Log.i(TAG, "  next sweep: $second")
        assertEquals(0, second.remaining)
    }

    @Test
    fun backlogOfSmallFilesIsSweptWithinATimeBudget() {
        val count = intArg("lockedLoadFiles", 40)
        val files = (1..count).map { File(workDir, "small_$it.enc") }
        val chunk = ByteArray(64 * 1024).also { Random(7).nextBytes(it) }
        RawHybridDiagnostics.forceLockedWritePath = true
        val writeStart = System.nanoTime()
        try {
            files.forEach { f -> manager.encryptToFile(f).use { it.write(chunk) } }
        } finally {
            RawHybridDiagnostics.forceLockedWritePath = false
        }
        val writeMs = (System.nanoTime() - writeStart) / 1_000_000
        assertEquals(count, manager.pendingRewrap(workDir).files)

        var first: SweepResult? = null
        val run = measure { first = manager.sweepAndRewrapDirectory(workDir, 5_000L) }
        Log.i(TAG, "backlog: $count x 64 KB written while locked in $writeMs ms; sweep with a 5 s budget: " +
            "$first in ${run.ms} ms, peak ${run.peakMb} MB, error=${run.error}")
        assertNull(run.error)
        val r1 = first!!
        assertTrue("the budget must stop the sweep early", r1.stoppedEarly)
        assertEquals(count - r1.rewrapped, r1.remaining)
        assertTrue("the sweep must stop shortly after the budget", run.ms < 5_000L + 3_000L)

        var second: SweepResult? = null
        val run2 = measure { second = manager.sweepAndRewrapDirectory(workDir, 0L) }
        Log.i(TAG, "  next sweep without a budget: $second in ${run2.ms} ms (${run2.ms / maxOf(1, second!!.rewrapped)} ms per file)")
        assertEquals(0, second!!.remaining)
        assertEquals(count, r1.rewrapped + second!!.rewrapped)
        assertEquals(0, manager.pendingRewrap(workDir).files)
    }
}
