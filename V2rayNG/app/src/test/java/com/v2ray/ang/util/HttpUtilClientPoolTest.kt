package com.v2ray.ang.util

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test

class HttpUtilClientPoolTest {

    @Test
    fun `buildOkHttpClient shares dispatcher and connection pool with isolated per-call config`() {
        val direct = HttpUtil.buildOkHttpClient(
            timeout = 5_000,
            httpPort = 0,
            proxyUsername = null,
            proxyPassword = null,
            followRedirects = true,
        )
        val proxied = HttpUtil.buildOkHttpClient(
            timeout = 15_000,
            httpPort = 10808,
            proxyUsername = "u",
            proxyPassword = "p",
            followRedirects = false,
        )

        assertSame(direct.dispatcher, proxied.dispatcher)
        assertSame(direct.connectionPool, proxied.connectionPool)

        assertEquals(5_000, direct.connectTimeoutMillis)
        assertEquals(5_000, direct.readTimeoutMillis)
        assertTrue(direct.followRedirects)
        assertTrue(direct.followSslRedirects)
        assertNull(direct.proxy)

        assertEquals(15_000, proxied.connectTimeoutMillis)
        assertEquals(15_000, proxied.readTimeoutMillis)
        assertFalse(proxied.followRedirects)
        assertFalse(proxied.followSslRedirects)
        assertNotNull(proxied.proxy)
    }
}
