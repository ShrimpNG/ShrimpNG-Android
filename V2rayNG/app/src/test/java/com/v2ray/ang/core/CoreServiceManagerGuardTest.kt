package com.v2ray.ang.core

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class CoreServiceManagerGuardTest {

    @Test
    fun shouldApplyFingerprintProbeResult_requiresMatchingRunningSession() {
        assertTrue(shouldApplyFingerprintProbeResult(true, 3, 3, "g1", "g1"))
        assertFalse(shouldApplyFingerprintProbeResult(false, 3, 3, "g1", "g1"))
        assertFalse(shouldApplyFingerprintProbeResult(true, 3, 4, "g1", "g1"))
        assertFalse(shouldApplyFingerprintProbeResult(true, 3, 3, "g1", "g2"))
        assertFalse(shouldApplyFingerprintProbeResult(true, 3, 3, "g1", null))
    }

    @Test
    fun isWithinWatchdogGrace_handlesBoundsSafely() {
        assertFalse(isWithinWatchdogGrace(0L, 1_000L, 30_000L))
        assertTrue(isWithinWatchdogGrace(1_000L, 1_000L, 30_000L))
        assertTrue(isWithinWatchdogGrace(1_000L, 30_999L, 30_000L))
        assertFalse(isWithinWatchdogGrace(1_000L, 31_000L, 30_000L))
        assertFalse(isWithinWatchdogGrace(2_000L, 1_000L, 30_000L))
    }
}
