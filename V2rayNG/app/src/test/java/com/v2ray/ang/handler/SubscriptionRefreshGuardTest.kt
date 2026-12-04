package com.v2ray.ang.handler

import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class SubscriptionRefreshGuardTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    @Test
    fun `tryWithLock rejects concurrent refresh for same subId and allows after completion`() {
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        val executor = Executors.newSingleThreadExecutor()
        val executed = AtomicInteger(0)

        try {
            val future = executor.submit<String?> {
                SubscriptionRefreshGuard.tryWithLock("sub-1", tempFolder.root) {
                    entered.countDown()
                    release.await(3, TimeUnit.SECONDS)
                    executed.incrementAndGet()
                    "done"
                }
            }
            entered.await(3, TimeUnit.SECONDS)

            val concurrent = SubscriptionRefreshGuard.tryWithLock("sub-1", tempFolder.root) {
                executed.incrementAndGet()
                "should-not-run"
            }
            assertNull(concurrent)

            release.countDown()
            assertEquals("done", future.get(3, TimeUnit.SECONDS))
            assertEquals(1, executed.get())

            val sequential = SubscriptionRefreshGuard.tryWithLock("sub-1", tempFolder.root) { "second" }
            assertEquals("second", sequential)
        } finally {
            executor.shutdownNow()
        }
    }
}
