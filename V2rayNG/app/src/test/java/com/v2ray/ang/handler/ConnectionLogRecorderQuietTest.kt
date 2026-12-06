package com.v2ray.ang.handler

import org.junit.Assert.assertEquals
import org.junit.Test

class ConnectionLogRecorderQuietTest {
    @Test
    fun `batch window expands in quiet mode and restores when interactive`() {
        assertEquals(ConnectionLogRecorder.BATCH_WINDOW_MS, connectionLogBatchWindowMs(false))
        assertEquals(ConnectionLogRecorder.BATCH_WINDOW_QUIET_MS, connectionLogBatchWindowMs(true))
    }
}
