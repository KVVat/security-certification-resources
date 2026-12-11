package com.android.niapsec.encryption.internal

import com.android.niapsec.encryption.tools.RawHybridDiagnostics
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.util.concurrent.atomic.AtomicInteger

class HeapResidueSweeperTest {

    private val gcCount = AtomicInteger(0)
    private lateinit var originalGcAction: () -> Unit

    @Before
    fun setUp() {
        assertTrue(HeapResidueSweeper.awaitIdleForTest(5_000))
        originalGcAction = HeapResidueSweeper.gcAction
        HeapResidueSweeper.gcAction = { gcCount.incrementAndGet() }
        RawHybridDiagnostics.heapSweepEnabled = true
        RawHybridDiagnostics.heapSweepDelayMs = 100L
        RawHybridDiagnostics.heapSweepMaxDeferMs = 5_000L
    }

    @After
    fun tearDown() {
        HeapResidueSweeper.awaitIdleForTest(5_000)
        HeapResidueSweeper.gcAction = originalGcAction
        RawHybridDiagnostics.heapSweepEnabled = true
        RawHybridDiagnostics.heapSweepDelayMs = 1_000L
        RawHybridDiagnostics.heapSweepMaxDeferMs = 5_000L
    }

    @Test
    fun burstOfOperationsRunsOneGcAfterTheLastOne() {
        repeat(20) {
            HeapResidueSweeper.schedule()
            Thread.sleep(5)
        }
        assertEquals("GC must wait for the end of the burst", 0, gcCount.get())
        assertTrue(HeapResidueSweeper.awaitIdleForTest(2_000))
        assertEquals(1, gcCount.get())
    }

    @Test
    fun separateOperationsRunSeparateGcs() {
        HeapResidueSweeper.schedule()
        assertTrue(HeapResidueSweeper.awaitIdleForTest(2_000))
        HeapResidueSweeper.schedule()
        assertTrue(HeapResidueSweeper.awaitIdleForTest(2_000))
        assertEquals(2, gcCount.get())
    }

    @Test
    fun continuousBurstDoesNotPostponeTheGcBeyondMaxDefer() {
        RawHybridDiagnostics.heapSweepMaxDeferMs = 200L
        val end = System.nanoTime() + 900_000_000L
        while (System.nanoTime() < end) {
            HeapResidueSweeper.schedule()
            Thread.sleep(20)
        }
        assertTrue("GC must run during a long burst, ran ${gcCount.get()}", gcCount.get() >= 2)
        assertTrue(HeapResidueSweeper.awaitIdleForTest(2_000))
    }

    @Test
    fun disabledSweepRunsNoGc() {
        RawHybridDiagnostics.heapSweepEnabled = false
        HeapResidueSweeper.schedule()
        Thread.sleep(300)
        assertEquals(0, gcCount.get())
    }
}
