package com.v2ray.ang.core

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class TunnelWatchdogSleepTest {
    @Test
    fun `screen-on probe only runs after minimum screen-off duration`() {
        val offAt = 10_000L
        assertFalse(shouldProbeOnScreenOn(0L, 500_000L))
        assertFalse(shouldProbeOnScreenOn(offAt, offAt + WATCHDOG_MIN_SCREEN_OFF_MS - 1))
        assertTrue(shouldProbeOnScreenOn(offAt, offAt + WATCHDOG_MIN_SCREEN_OFF_MS))
        assertTrue(shouldProbeOnScreenOn(offAt, offAt + WATCHDOG_MIN_SCREEN_OFF_MS + 60_000L))
    }
}
