package com.v2ray.ang.util

import com.v2ray.ang.handler.WebDavManager
import com.v2ray.ang.ui.UrlSchemeActivity
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class PrivacyHardeningTest {

    @Test
    fun isValidSubUrl_blocksLoopbackQueryBypassAndCleartextRemote() {
        assertTrue(Utils.isValidSubUrl("https://example.com/sub/secret-token"))
        assertTrue(Utils.isValidSubUrl("http://127.0.0.1:8080/sub"))
        assertTrue(Utils.isValidSubUrl("http://192.168.1.10/sub"))
        assertTrue(Utils.isValidSubUrl("http://[::1]:8080/sub"))

        assertFalse(Utils.isValidSubUrl("http://evil.tld/?127.0.0.1"))
        assertFalse(Utils.isValidSubUrl("http://evil.tld/127.0.0.1"))
        assertFalse(Utils.isValidSubUrl("http://example.com/sub"))
        assertFalse(Utils.isValidSubUrl("file:///etc/passwd"))
        assertFalse(Utils.isValidSubUrl(""))
    }

    @Test
    fun redactUrlForLog_stripsUserInfoPathQueryAndFragment() {
        assertEquals(
            "https://sub.example.com:8443/...",
            Utils.redactUrlForLog("https://user:pass@sub.example.com:8443/api/sub/secret-uuid?token=123#tag"),
        )
        assertEquals("<empty>", Utils.redactUrlForLog("   "))
    }

    @Test
    fun toIdnUrl_convertsHostWithoutCorruptingPathOrQuery() {
        val converted = HttpUtil.toIdnUrl("https://例子.中国/例子.中国?name=例子.中国")
        assertEquals("https://xn--fsqu00a.xn--fiqs8s/例子.中国?name=例子.中国", converted)
    }

    @Test
    fun webDavAllowedUrl_enforcesHttpsOrPrivateLocal() {
        assertTrue(WebDavManager.isAllowedWebDavUrl("https://dav.example.com/remote.php/dav"))
        assertTrue(WebDavManager.isAllowedWebDavUrl("http://192.168.0.5:8080/dav"))
        assertFalse(WebDavManager.isAllowedWebDavUrl("http://dav.example.com/dav"))
    }

    @Test
    fun urlSchemePreview_redactsSecrets() {
        assertEquals(
            "https://sub.example.com/...",
            UrlSchemeActivity.formatImportPreview("https://sub.example.com/secret-token?a=b"),
        )
        assertEquals(
            "vless://",
            UrlSchemeActivity.formatImportPreview("vless://11111111-2222-3333-4444-555555555555@1.2.3.4:443#Node"),
        )
        assertEquals(
            "2 items (vless, trojan)",
            UrlSchemeActivity.formatImportPreview("vless://secret@a:443\ntrojan://pass@b:443"),
        )
    }
}
