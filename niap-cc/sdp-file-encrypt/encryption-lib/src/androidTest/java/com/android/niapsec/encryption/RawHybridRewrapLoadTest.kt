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
import com.android.niapsec.encryption.tools.RawHybridDiagnostics
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeFalse
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File
import java.io.FileInputStream
import java.security.MessageDigest
import java.util.UUID
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import kotlin.random.Random

/**
 * Load test for re-wrapping large files written while the device was locked (0x02 -> 0x03).
 *
 * Each file is about 12% of the app's Java heap limit (about 30 MB with the usual 256 MB limit):
 * writing it with the in-memory AEAD path still fits, while a re-wrap that holds the whole file
 * several times needs most of the heap (and a sweep of two such files runs out of memory). The test
 * records the Java-heap peak during the re-wrap and requires it to stay small and independent of
 * the file size. Override the size with `-e rewrapLoadSizeMb N`.
 */
@RunWith(AndroidJUnit4::class)
class RawHybridRewrapLoadTest {

    private companion object {
        const val TAG = "RewrapLoadTest"
        const val MB = 1024L * 1024L
        /** Allowed Java-heap growth during a re-wrap (buffers and headers only). */
        const val MAX_REWRAP_PEAK_BYTES = 24 * MB
        const val FORMAT_ASYMMETRIC: Byte = 0x02
        const val FORMAT_SYMMETRIC: Byte = 0x03
        const val PROVIDER_HEADER_SIZE = 4
    }

    private lateinit var context: Context
    private lateinit var manager: EncryptionManager
    private lateinit var workDir: File

    @Before
    fun setUp() {
        context = InstrumentationRegistry.getInstrumentation().targetContext
        val keyguard = context.getSystemService(Context.KEYGUARD_SERVICE) as KeyguardManager
        assumeFalse("The re-wrap needs the device to be unlocked", keyguard.isDeviceLocked)
        // The writer needs files larger than the default in-memory limit; the re-wrap itself streams.
        manager = EncryptionManager(
            context, "android-keystore://rewrap_load_${UUID.randomUUID()}", KeyProviderType.RAW_HYBRID, true,
            maxBufferedPlaintextBytes = 256 * MB
        )
        workDir = File(context.cacheDir, "rewrap_load_${UUID.randomUUID()}").apply { mkdirs() }
    }

    @After
    fun tearDown() {
        RawHybridDiagnostics.forceLockedWritePath = false
        workDir.deleteRecursively()
        manager.destroy()
    }

    private fun fileSizeBytes(): Int {
        val arg = InstrumentationRegistry.getArguments().getString("rewrapLoadSizeMb")?.toLongOrNull()
        val bytes = if (arg != null) arg * MB else (Runtime.getRuntime().maxMemory() * 12 / 100)
        return bytes.coerceIn(8 * MB, 512 * MB).toInt()
    }

    /** Writes [size] random bytes as a locked-state (0x02) file; returns the SHA-256 of the plaintext. */
    private fun writeLockedFile(file: File, size: Int, seed: Int): ByteArray {
        val digest = MessageDigest.getInstance("SHA-256")
        val random = Random(seed)
        val chunk = ByteArray(MB.toInt())
        RawHybridDiagnostics.forceLockedWritePath = true
        try {
            manager.encryptToFile(file).use { out ->
                var left = size
                while (left > 0) {
                    val n = minOf(left, chunk.size)
                    random.nextBytes(chunk, 0, n)
                    out.write(chunk, 0, n)
                    digest.update(chunk, 0, n)
                    left -= n
                }
            }
        } finally {
            RawHybridDiagnostics.forceLockedWritePath = false
            chunk.fill(0)
        }
        settleHeap()
        return digest.digest()
    }

    private fun formatByte(file: File): Byte = FileInputStream(file).use { input ->
        val head = ByteArray(PROVIDER_HEADER_SIZE + 1)
        var read = 0
        while (read < head.size) {
            val n = input.read(head, read, head.size - read)
            if (n < 0) break
            read += n
        }
        head[PROVIDER_HEADER_SIZE]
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
        // Optional ballast (`-e rewrapLoadBallastMb N`) stands for the memory an app already uses.
        val ballastMb = InstrumentationRegistry.getArguments().getString("rewrapLoadBallastMb")?.toIntOrNull() ?: 0
        val ballast = List(ballastMb) { ByteArray(MB.toInt()) { 1 } }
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
        Log.i(TAG, "ballast=${ballast.size} MB")
        settleHeap()
        return result
    }

    private fun decryptedDigest(file: File): ByteArray {
        val digest = MessageDigest.getInstance("SHA-256")
        val buf = ByteArray(64 * 1024)
        manager.decryptFromFile(file).use { input ->
            while (true) {
                val n = input.read(buf)
                if (n < 0) break
                digest.update(buf, 0, n)
            }
        }
        buf.fill(0)
        return digest.digest()
    }

    @Test
    fun rewrapOfALargeLockedFileKeepsTheHeapSmall() {
        val size = fileSizeBytes()
        val file = File(workDir, "large.enc")
        val expected = writeLockedFile(file, size, seed = 1)
        assertEquals(FORMAT_ASYMMETRIC, formatByte(file))

        val m = measureHeapPeak { manager.rewrapFileKey(file) }
        Log.i(TAG, "rewrapFileKey: file=${size / MB} MB, maxHeap=${Runtime.getRuntime().maxMemory() / MB} MB, " +
            "peak=${m.peakBytes / MB} MB, result=${m.value}, error=${m.error}")
        assertNull("re-wrap failed: ${m.error}", m.error)
        assertEquals(true, m.value)
        assertEquals(FORMAT_SYMMETRIC, formatByte(file))
        assertTrue("re-wrap used ${m.peakBytes / MB} MB of Java heap for a ${size / MB} MB file",
            m.peakBytes < MAX_REWRAP_PEAK_BYTES)
        assertArrayEquals("content changed by the re-wrap", expected, decryptedDigest(file))
    }

    @Test
    fun sweepOfLargeLockedFilesKeepsTheHeapSmall() {
        val size = fileSizeBytes()
        val files = (1..2).map { File(workDir, "sweep_$it.enc") }
        val expected = files.mapIndexed { i, f -> writeLockedFile(f, size, seed = 10 + i) }
        files.forEach { assertEquals(FORMAT_ASYMMETRIC, formatByte(it)) }

        val m = measureHeapPeak { manager.sweepAndRewrapDirectory(workDir) }
        Log.i(TAG, "sweep: files=2 x ${size / MB} MB, maxHeap=${Runtime.getRuntime().maxMemory() / MB} MB, " +
            "peak=${m.peakBytes / MB} MB, result=${m.value}, error=${m.error}")
        assertNull("sweep failed: ${m.error}", m.error)
        assertEquals(2, m.value)
        files.forEach { assertEquals(FORMAT_SYMMETRIC, formatByte(it)) }
        assertTrue("sweep used ${m.peakBytes / MB} MB of Java heap for ${size / MB} MB files",
            m.peakBytes < MAX_REWRAP_PEAK_BYTES)
        files.forEachIndexed { i, f -> assertArrayEquals("content changed: ${f.name}", expected[i], decryptedDigest(f)) }
    }
}
