package com.v2ray.ang.handler

import com.v2ray.ang.core.computeRynetTrafficDelta
import org.junit.Assert.assertEquals
import org.junit.Test

class SpeedPollingAndStatsTest {

    @Test
    fun `nextSpeedPollIntervalMs backs off on idle and resets on traffic`() {
        var interval = SPEED_POLL_MIN_INTERVAL_MS
        interval = nextSpeedPollIntervalMs(interval, zeroSpeed = true)
        assertEquals(6_000L, interval)
        interval = nextSpeedPollIntervalMs(interval, zeroSpeed = true)
        assertEquals(12_000L, interval)
        interval = nextSpeedPollIntervalMs(interval, zeroSpeed = true)
        assertEquals(15_000L, interval)
        interval = nextSpeedPollIntervalMs(interval, zeroSpeed = true)
        assertEquals(15_000L, interval)

        assertEquals(3_000L, nextSpeedPollIntervalMs(interval, zeroSpeed = false))
    }

    @Test
    fun `computeRynetTrafficDelta handles normal delta generation reset and underflow`() {
        assertEquals(
            200L to 500L,
            computeRynetTrafficDelta(
                generation = 2L,
                up = 1_200L,
                down = 2_500L,
                lastGeneration = 2L,
                lastUp = 1_000L,
                lastDown = 2_000L,
            ),
        )
        assertEquals(
            40L to 80L,
            computeRynetTrafficDelta(
                generation = 3L,
                up = 40L,
                down = 80L,
                lastGeneration = 2L,
                lastUp = 1_000L,
                lastDown = 2_000L,
            ),
        )
        assertEquals(
            0L to 0L,
            computeRynetTrafficDelta(
                generation = 3L,
                up = 10L,
                down = 20L,
                lastGeneration = 3L,
                lastUp = 50L,
                lastDown = 100L,
            ),
        )
    }
}
