package com.v2ray.ang.root

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class RootShellTest {

    @Test
    fun runProcess_enforcesTimeoutAndKillsChild() {
        val startMs = System.currentTimeMillis()
        val result = RootShell.runProcess(listOf("sh", "-c", "sleep 10"), timeoutSeconds = 1)
        val elapsedMs = System.currentTimeMillis() - startMs

        assertEquals(-1, result.code)
        assertTrue("Expected timeout < 4000ms, got ${elapsedMs}ms", elapsedMs < 4_000L)
    }

    @Test
    fun runProcess_capturesOutputOnSuccess() {
        val result = RootShell.runProcess(listOf("sh", "-c", "echo ok"), timeoutSeconds = 5)
        assertEquals(0, result.code)
        assertEquals("ok", result.output.trim())
    }
}
