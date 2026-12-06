package com.v2ray.ang.handler

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class SessionLogStoreTest {

    private fun session(
        id: String = "s1",
        startedAt: Long = 1_000L,
        endedAt: Long? = null,
        lastSeenAt: Long = 1_000L,
        daemonPid: Int? = null,
    ) = SessionLogStore.Session(
        id = id,
        startedAt = startedAt,
        endedAt = endedAt,
        lastSeenAt = lastSeenAt,
        serverGuid = "g1",
        remarks = "srv",
        address = "example.com:443",
        subscriptionId = "",
        subscriptionName = "",
        records = 0,
        daemonPid = daemonPid,
    )

    @Test
    fun `pid-backed session tracks daemon liveness instead of stale lastSeenAt`() {
        val now = 1_000_000L
        val alive = session(id = "alive", startedAt = 10_000L, lastSeenAt = 10_000L, daemonPid = 4242)
        val dead = session(id = "dead", startedAt = 20_000L, lastSeenAt = now, daemonPid = 9999)
        val ended = session(id = "ended", startedAt = 30_000L, endedAt = 40_000L, lastSeenAt = 40_000L, daemonPid = 4242)
        val pids = setOf(4242)

        assertTrue(alive.isActive(now, pids))
        assertEquals(now - 10_000L, alive.durationMs(now, pids))

        assertFalse(dead.isActive(now, pids))
        assertEquals(now - 20_000L, dead.durationMs(now, pids))

        assertFalse(ended.isActive(now, pids))
        assertEquals(10_000L, ended.durationMs(now, pids))
    }

    @Test
    fun `activeSessionIds keeps only newest unended session per alive pid and respects legacy fallback`() {
        val now = 100_000L
        val olderSamePid = session(id = "old", startedAt = 1_000L, lastSeenAt = 1_000L, daemonPid = 111)
        val newerSamePid = session(id = "new", startedAt = 5_000L, lastSeenAt = 5_000L, daemonPid = 111)
        val legacyFresh = session(id = "legacy-fresh", startedAt = 1_000L, lastSeenAt = now - 5_000L, daemonPid = null)
        val legacyStale = session(id = "legacy-stale", startedAt = 1_000L, lastSeenAt = now - 60_000L, daemonPid = null)

        val active = SessionLogStore.activeSessionIds(
            listOf(olderSamePid, newerSamePid, legacyFresh, legacyStale),
            now = now,
            aliveDaemonPids = setOf(111),
        )
        assertEquals(setOf("new", "legacy-fresh"), active)
    }
}
