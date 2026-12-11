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
import com.android.niapsec.encryption.tools.RawHybridDiagnostics
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Assume.assumeFalse
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File
import java.security.MessageDigest
import java.util.UUID
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import kotlin.random.Random

/**
 * [B-2] Load test for the stream APIs (`encryptToFileStream`, `decryptFromFileStream`): their Java
 * heap use must not depend on the file size. Each size is written and read once while unlocked
 * (symmetric envelope) and once as a locked-state write (asymmetric envelope, re-wrapped on read).
 *
 * Sizes: `-e streamLoadSizesMb 16,64` (default: 1/16 and 1/4 of the app's Java heap limit, which is
 * 16 MB and 64 MB with the usual 256 MB limit). The in-memory limit is lifted so that the stream path
 * itself is measured; [inMemoryApi_keepsItsLimit] checks that the in-memory API keeps its limit.
 */
@RunWith(AndroidJUnit4::class)
class RawHybridStreamingLoadTest {

    private companion object {
        const val TAG = "StreamingLoadTest"
        const val MB = 1024L * 1024L
        /** Allowed Java-heap growth while streaming (a few segment buffers, headers, test buffers). */
        const val MAX_STREAM_PEAK_BYTES = 12 * MB
        const val IO_CHUNK = 64 * 1024
    }

    private lateinit var context: Context
    private lateinit var workDir: File
    private val managers = mutableListOf<EncryptionManager>()

    @Before
    fun setUp() {
        context = InstrumentationRegistry.getInstrumentation().targetContext
        val keyguard = context.getSystemService(Context.KEYGUARD_SERVICE) as KeyguardManager
        assumeFalse("Needs the device to be unlocked", keyguard.isDeviceLocked)
        workDir = File(context.cacheDir, "stream_load_${UUID.randomUUID()}").apply { mkdirs() }
    }

    @After
    fun tearDown() {
        RawHybridDiagnostics.forceLockedWritePath = false
        workDir.deleteRecursively()
        managers.forEach { try { it.destroy() } catch (_: Exception) {} }
    }

    private fun manager(maxBufferedPlaintextBytes: Long) = EncryptionManager(
        context, "android-keystore://stream_load_${UUID.randomUUID()}", KeyProviderType.RAW_HYBRID, true,
        lockStatePollCount = 1, lockStatePollIntervalMs = 0L,
        maxBufferedPlaintextBytes = maxBufferedPlaintextBytes
    ).also { managers.add(it) }

    private fun sizesBytes(): List<Long> {
        val arg = InstrumentationRegistry.getArguments().getString("streamLoadSizesMb")
        if (arg != null) return arg.split(',').mapNotNull { it.trim().toLongOrNull() }.map { it * MB }
        val max = Runtime.getRuntime().maxMemory()
        return listOf(max / 16, max / 4)
    }

    private fun settleHeap() {
        repeat(3) {
            Runtime.getRuntime().gc()
            Thread.sleep(100)
        }
    }

    private class Measured<T>(val value: T?, val error: Throwable?, val peakBytes: Long)

    /** Runs [block] and samples the Java heap in use every 2 ms; reports the peak above the start. */
    private fun <T> measureHeapPeak(block: () -> T): Measured<T> {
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
        var value: T? = null
        var error: Throwable? = null
        try {
            value = block()
        } catch (t: Throwable) {
            error = t
        } finally {
            running.set(false)
            sampler.join(1_000)
        }
        val result = Measured(value, error, peak.get() - baseline)
        settleHeap()
        return result
    }

    /** Streams [size] pseudo-random bytes into [file]; returns the SHA-256 of the plaintext. */
    private fun writeStream(m: EncryptionManager, file: File, size: Long, seed: Int): ByteArray {
        val digest = MessageDigest.getInstance("SHA-256")
        val random = Random(seed)
        val chunk = ByteArray(IO_CHUNK)
        m.encryptToFileStream(file).use { out ->
            var left = size
            while (left > 0) {
                val n = minOf(left, chunk.size.toLong()).toInt()
                random.nextBytes(chunk, 0, n)
                out.write(chunk, 0, n)
                digest.update(chunk, 0, n)
                left -= n
            }
        }
        chunk.fill(0)
        return digest.digest()
    }

    private fun readStreamDigest(m: EncryptionManager, file: File): ByteArray {
        val digest = MessageDigest.getInstance("SHA-256")
        val buf = ByteArray(IO_CHUNK)
        m.decryptFromFileStream(file).use { input ->
            while (true) {
                val n = input.read(buf)
                if (n < 0) break
                digest.update(buf, 0, n)
            }
        }
        buf.fill(0)
        return digest.digest()
    }

    private fun runCase(label: String, size: Long, locked: Boolean, failures: MutableList<String>) {
        val m = manager(maxBufferedPlaintextBytes = Long.MAX_VALUE)
        val file = File(workDir, "${label}_${size / MB}mb.enc")
        RawHybridDiagnostics.forceLockedWritePath = locked
        val w = try {
            measureHeapPeak { writeStream(m, file, size, seed = size.toInt() xor label.hashCode()) }
        } finally {
            RawHybridDiagnostics.forceLockedWritePath = false
        }
        val r = if (w.error == null) measureHeapPeak { readStreamDigest(m, file) } else null
        val heapMb = Runtime.getRuntime().maxMemory() / MB
        Log.i(TAG, "$label ${size / MB} MB (heap limit $heapMb MB, file ${file.length() / MB} MB): " +
            "write peak=${w.peakBytes / MB} MB error=${w.error?.javaClass?.simpleName}; " +
            "read peak=${r?.peakBytes?.div(MB)} MB error=${r?.error?.javaClass?.simpleName}")
        if (w.error != null) failures += "$label ${size / MB} MB: write failed: ${w.error}"
        else if (w.peakBytes >= MAX_STREAM_PEAK_BYTES) failures += "$label ${size / MB} MB: write peak ${w.peakBytes / MB} MB"
        if (r != null) {
            if (r.error != null) failures += "$label ${size / MB} MB: read failed: ${r.error}"
            else {
                if (r.peakBytes >= MAX_STREAM_PEAK_BYTES) failures += "$label ${size / MB} MB: read peak ${r.peakBytes / MB} MB"
                if (!w.value!!.contentEquals(r.value!!)) failures += "$label ${size / MB} MB: content differs"
            }
        }
        file.delete()
    }

    @Test
    fun streamApis_keepTheHeapIndependentOfTheFileSize() {
        val failures = mutableListOf<String>()
        for (size in sizesBytes()) {
            runCase("unlocked", size, locked = false, failures)
            runCase("locked", size, locked = true, failures)
        }
        failures.forEach { Log.e(TAG, it) }
        assertTrue("Stream APIs must use constant memory:\n" + failures.joinToString("\n"), failures.isEmpty())
    }

    @Test
    fun inMemoryApi_keepsItsLimit() {
        val limit = 4 * MB
        val m = manager(maxBufferedPlaintextBytes = limit)
        val file = File(workDir, "in_memory.enc")
        val chunk = ByteArray(IO_CHUNK)
        try {
            m.encryptToFile(file).use { out ->
                var written = 0L
                while (written <= limit) {
                    out.write(chunk)
                    written += chunk.size
                }
            }
            fail("encryptToFile beyond its limit must throw")
        } catch (expected: ProtectedDataTooLargeException) {
            Log.i(TAG, "In-memory API refused ${limit / MB}+ MB as expected")
        }
        assertTrue("No partial file", !file.exists())

        // Below the limit: written and read back through the in-memory API.
        val small = ByteArray((limit / 2).toInt()).also { Random(7).nextBytes(it) }
        m.encryptToFile(file).use { it.write(small) }
        val back = m.decryptFromFile(file).use { it.readBytes() }
        assertArrayEquals(small, back)
    }
}
