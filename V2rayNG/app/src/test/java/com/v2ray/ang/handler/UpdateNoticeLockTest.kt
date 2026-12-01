package com.v2ray.ang.handler

import java.io.File
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit.SECONDS
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class UpdateNoticeLockTest {
    @get:Rule val folder = TemporaryFolder(System.getenv("TMPDIR")?.let(::File))

    @Test fun `changing identity cannot pass a notification publication in progress`() {
        val publishing = CountDownLatch(1)
        val finishPost = CountDownLatch(1)
        val attemptingChange = CountDownLatch(1)
        val enteredChange = CountDownLatch(1)
        val pool = Executors.newFixedThreadPool(2)
        try {
            val post = pool.submit {
                withUpdateNoticeLock(folder.root) {
                    publishing.countDown()
                    assertTrue(finishPost.await(5, SECONDS))
                }
            }
            assertTrue(publishing.await(5, SECONDS))
            val change = pool.submit {
                attemptingChange.countDown()
                withUpdateNoticeLock(folder.root) { enteredChange.countDown() }
            }
            assertTrue(attemptingChange.await(5, SECONDS))
            assertFalse("Do not change the alias between the identity check and notify()", enteredChange.await(1, SECONDS))
            finishPost.countDown()
            post.get(5, SECONDS)
            change.get(5, SECONDS)
            assertTrue(enteredChange.count == 0L)
        } finally {
            finishPost.countDown()
            pool.shutdownNow()
        }
    }
}