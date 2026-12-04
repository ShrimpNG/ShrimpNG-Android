package com.v2ray.ang

import com.v2ray.ang.dto.UrlContentRequest
import com.v2ray.ang.util.HttpUtil
import java.io.File
import java.net.ServerSocket
import kotlin.concurrent.thread
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class HttpUtilTest {

    @Test
    fun withSubscriptionClientType_appendsJsonPath() {
        assertEquals(
            "https://sub.example.com/api/sub/abc/json",
            HttpUtil.withSubscriptionClientType("https://sub.example.com/api/sub/abc", "json"),
        )
        assertEquals(
            "https://sub.example.com/api/sub/abc/json?foo=1",
            HttpUtil.withSubscriptionClientType("https://sub.example.com/api/sub/abc?foo=1", "json"),
        )
    }

    @Test
    fun withSubscriptionClientType_replacesExistingClientType() {
        assertEquals(
            "https://sub.example.com/api/sub/abc/json",
            HttpUtil.withSubscriptionClientType("https://sub.example.com/api/sub/abc/clash", "json"),
        )
        assertNull(
            HttpUtil.withSubscriptionClientType("https://sub.example.com/api/sub/abc/json", "json"),
        )
    }

    @Test
    fun looksLikeXrayJsonSubscription_requiresFullTemplate() {
        assertTrue(
            HttpUtil.looksLikeXrayJsonSubscription(
                """{"inbounds":[],"outbounds":[],"routing":{}}""",
            ),
        )
        assertFalse(HttpUtil.looksLikeXrayJsonSubscription("vmess://abc"))
        assertFalse(HttpUtil.looksLikeXrayJsonSubscription("""{"outbounds":[]}"""))
    }

    @Test
    fun testIdnToASCII() {
        // Regular URL remains unchanged
        val regularUrl = "https://example.com/path"
        assertEquals(regularUrl, HttpUtil.toIdnUrl(regularUrl))

        // Non-ASCII URL converts to ASCII (Punycode)
        val nonAsciiUrl = "https://例子.测试/path"
        val expectedNonAscii = "https://xn--fsqu00a.xn--0zwm56d/path"
        assertEquals(expectedNonAscii, HttpUtil.toIdnUrl(nonAsciiUrl))

        // Mixed URL only converts the host part
        val mixedUrl = "https://例子.com/测试"
        val expectedMixed = "https://xn--fsqu00a.com/测试"
        assertEquals(expectedMixed, HttpUtil.toIdnUrl(mixedUrl))

        // URL with Basic Authentication using regular domain
        val basicAuthUrl = "https://user:password@example.com/path"
        assertEquals(basicAuthUrl, HttpUtil.toIdnUrl(basicAuthUrl))

        // URL with Basic Authentication using non-ASCII domain
        val basicAuthNonAscii = "https://user:password@例子.测试/path"
        val expectedBasicAuthNonAscii = "https://user:password@xn--fsqu00a.xn--0zwm56d/path"
        assertEquals(expectedBasicAuthNonAscii, HttpUtil.toIdnUrl(basicAuthNonAscii))

        // URL with non-ASCII username and password
        val nonAsciiAuth = "https://用户:密码@example.com/path"
        // Basic auth credentials should remain unchanged as they're percent-encoded separately
        assertEquals(nonAsciiAuth, HttpUtil.toIdnUrl(nonAsciiAuth))
    }

    @Test
    fun downloadToFileConditional_handles200And304() {
        ServerSocket(0).use { server ->
            val t = thread {
                repeat(2) { idx ->
                    server.accept().use { sock ->
                        val reader = sock.getInputStream().bufferedReader()
                        val headers = mutableListOf<String>()
                        while (true) {
                            val line = reader.readLine() ?: break
                            if (line.isEmpty()) break
                            headers.add(line)
                        }
                        val out = sock.getOutputStream()
                        if (idx == 0) {
                            val resp = "HTTP/1.1 200 OK\r\nETag: \"v1\"\r\nContent-Length: 4\r\n\r\ndata"
                            out.write(resp.toByteArray())
                        } else {
                            val hasValidator = headers.any { it.equals("If-None-Match: \"v1\"", ignoreCase = true) }
                            val resp = if (hasValidator) {
                                "HTTP/1.1 304 Not Modified\r\nETag: \"v1\"\r\n\r\n"
                            } else {
                                "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ndiff"
                            }
                            out.write(resp.toByteArray())
                        }
                        out.flush()
                    }
                }
            }
            val tmp = File.createTempFile("http-cond-", ".bin")
            try {
                val url = "http://127.0.0.1:${server.localPort}/geosite.dat"
                val first = HttpUtil.downloadToFileConditional(UrlContentRequest(url = url), tmp)
                assertEquals(HttpUtil.DownloadStatus.DOWNLOADED, first.status)
                assertEquals("\"v1\"", first.etag)
                assertEquals("data", tmp.readText())

                val second = HttpUtil.downloadToFileConditional(
                    UrlContentRequest(url = url, ifNoneMatch = first.etag),
                    tmp,
                )
                assertEquals(HttpUtil.DownloadStatus.NOT_MODIFIED, second.status)
                assertEquals("\"v1\"", second.etag)
            } finally {
                tmp.delete()
                t.join(3000)
            }
        }
    }

}