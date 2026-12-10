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
import com.android.niapsec.encryption.tools.RawHybridDiagnostics
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assume.assumeTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File
import java.util.UUID

/**
 * Latency of the RawHybrid envelope paths on a real device. Results go to logcat (tag
 * `RawHybridBench`) and to `files/rawhybrid_bench.txt` of the test app. Run explicitly:
 *   adb shell am instrument -w -e class com.android.niapsec.encryption.RawHybridLatencyBenchmarkTest \
 *     com.android.niapsec.encryption.test/androidx.test.runner.AndroidJUnitRunner
 */
@RunWith(AndroidJUnit4::class)
class RawHybridLatencyBenchmarkTest {

    companion object {
        private const val TAG = "RawHybridBench"
        private const val ITERATIONS = 20
        private const val WARMUP = 3
        private const val PAYLOAD_BYTES = 4096
        private const val BULK_FILES = 10
        private const val BULK_ROUNDS = 3
    }

    private lateinit var context: Context
    private lateinit var dir: File
    private lateinit var alias: String
    private val managers = mutableListOf<EncryptionManager>()
    private val payload = ByteArray(PAYLOAD_BYTES) { ('a'.code + it % 26).toByte() }

    @Before
    fun setup() {
        context = InstrumentationRegistry.getInstrumentation().targetContext
        val km = context.getSystemService(Context.KEYGUARD_SERVICE) as KeyguardManager
        assumeTrue("Device must be unlocked", !km.isDeviceLocked)
        dir = File(context.cacheDir, "bench_${UUID.randomUUID()}").apply { mkdirs() }
        alias = "bench_${UUID.randomUUID().toString().replace("-", "")}"
        RawHybridDiagnostics.forceLockedWritePath = false
        RawHybridDiagnostics.residueFlushEnabled = true
    }

    @After
    fun tearDown() {
        RawHybridDiagnostics.forceLockedWritePath = false
        RawHybridDiagnostics.residueFlushEnabled = true
        managers.forEach { try { it.destroy() } catch (_: Exception) {} }
        if (::dir.isInitialized) dir.deleteRecursively()
    }

    private fun manager(rewrapOnRead: Boolean) = EncryptionManager(
        context, "android-keystore://$alias", KeyProviderType.RAW_HYBRID,
        unlockedDeviceRequired = true, lockStatePollCount = 1, lockStatePollIntervalMs = 0L,
        rewrapOnRead = rewrapOnRead
    ).also { managers.add(it) }

    private fun write(m: EncryptionManager, f: File, locked: Boolean) {
        RawHybridDiagnostics.forceLockedWritePath = locked
        try {
            m.encryptToFile(f).use { it.write(payload) }
        } finally {
            RawHybridDiagnostics.forceLockedWritePath = false
        }
    }

    private fun read(m: EncryptionManager, f: File): Int = m.decryptFromFile(f).use { it.readBytes().also { b -> b.fill(0) }.size }

    private fun formatOf(f: File): Int = f.readBytes()[4].toInt()

    private fun record(name: String, samples: List<Double>, unit: String = "ms") {
        val sorted = samples.sorted()
        val median = if (sorted.size % 2 == 0) (sorted[sorted.size / 2 - 1] + sorted[sorted.size / 2]) / 2 else sorted[sorted.size / 2]
        val p90 = sorted[((sorted.size * 9) / 10 - 1).coerceAtLeast(0)]
        val line = "RESULT %-40s n=%d median=%.1f%s p90=%.1f%s min=%.1f max=%.1f device=%s".format(
            name, samples.size, median, unit, p90, unit, sorted.first(), sorted.last(), Build.MODEL
        )
        Log.i(TAG, line)
        // Also persisted, because verbose crypto audit logging can rotate logcat quickly.
        File(context.filesDir, "rawhybrid_bench.txt").appendText(line + "\n")
    }

    /** Runs [op] WARMUP + ITERATIONS times with fresh inputs from [prepare]; records millisecond samples. */
    private fun measure(name: String, prepare: (Int) -> File, op: (File) -> Unit) {
        val samples = mutableListOf<Double>()
        for (i in 0 until WARMUP + ITERATIONS) {
            val f = prepare(i)
            val t0 = System.nanoTime()
            op(f)
            val ms = (System.nanoTime() - t0) / 1e6
            if (i >= WARMUP) samples.add(ms)
        }
        record(name, samples)
    }

    /** Per-file time of a bulk operation over BULK_FILES files, repeated BULK_ROUNDS times. */
    private fun measureBulk(name: String, prepare: (round: Int) -> List<File>, op: (List<File>) -> Unit) {
        val perFile = mutableListOf<Double>()
        for (round in 0 until BULK_ROUNDS) {
            val files = prepare(round)
            val t0 = System.nanoTime()
            op(files)
            perFile.add((System.nanoTime() - t0) / 1e6 / files.size)
        }
        record("$name (per file, ${BULK_FILES} files)", perFile)
    }

    @Test
    fun benchmarkEnvelopePaths() {
        File(context.filesDir, "rawhybrid_bench.txt").delete()
        val m = manager(rewrapOnRead = false)
        val mRewrap = manager(rewrapOnRead = true)

        // --- Single-file writes ---
        measure("write_0x03_symmetric", { File(dir, "w3_$it.enc") }) { write(m, it, locked = false) }
        measure("write_0x02_asymmetric_locked", { File(dir, "w2_$it.enc") }) { write(m, it, locked = true) }

        // --- Single-file reads (flush on, production default) ---
        val f3 = File(dir, "r3.enc").also { write(m, it, locked = false) }
        assertEquals(0x03, formatOf(f3))
        measure("read_0x03_symmetric", { f3 }) { read(m, it) }

        val f2 = File(dir, "r2.enc").also { write(m, it, locked = true) }
        assertEquals(0x02, formatOf(f2))
        measure("read_0x02_asymmetric_no_rewrap", { f2 }) { read(m, it) }

        measure("read_0x02_first_read_with_rewrap", { i ->
            File(dir, "rw_$i.enc").also { write(m, it, locked = true) }
        }) { read(mRewrap, it) }

        // --- Re-wrap of files received while locked, by a sweep (per-file flush) ---
        measureBulk("rewrap_0x02_sweep", { r ->
            val d = File(dir, "rs_dir_$r").apply { mkdirs() }
            (0 until BULK_FILES).map { File(d, "m$it.enc").also { f -> write(m, f, locked = true) } }
        }) { files -> assertEquals(files.size, m.sweepAndRewrapDirectory(files.first().parentFile!!)) }

        // --- Reference only: the flush cost (flush disabled) ---
        RawHybridDiagnostics.residueFlushEnabled = false
        try {
            measure("read_0x03_NO_FLUSH(reference)", { f3 }) { read(m, it) }
            measure("read_0x02_NO_FLUSH(reference)", { f2 }) { read(m, it) }
        } finally {
            RawHybridDiagnostics.residueFlushEnabled = true
        }
    }
}
