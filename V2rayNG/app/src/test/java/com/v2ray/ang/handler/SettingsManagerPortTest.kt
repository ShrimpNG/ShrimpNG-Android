package com.v2ray.ang.handler

import com.v2ray.ang.AppConfig
import com.v2ray.ang.util.Utils
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Test
import java.util.Base64

class SettingsManagerPortTest {

    @Test
    fun resolveHttpPort_handlesRynetAndXrayModes() {
        assertEquals(10808, SettingsManager.resolveHttpPort(10808, "${AppConfig.CORE_ENGINE_RYNET}:1234", isProxyOnly = true))
        assertEquals(0, SettingsManager.resolveHttpPort(10808, "${AppConfig.CORE_ENGINE_RYNET}:1234", isProxyOnly = false))
        assertEquals(10809, SettingsManager.resolveHttpPort(10808, "${AppConfig.CORE_ENGINE_XRAY}:1234", isProxyOnly = false))
        assertEquals(10809, SettingsManager.resolveHttpPort(10808, "${AppConfig.CORE_ENGINE_XRAY}:1234", isProxyOnly = true))
        assertEquals(10809, SettingsManager.resolveHttpPort(10808, "", isProxyOnly = false))
    }

    @Test
    fun generateXudpBaseKey_isRandom32ByteUrlSafeBase64() {
        val k1 = Utils.generateXudpBaseKey()
        val k2 = Utils.generateXudpBaseKey()
        assertNotEquals(k1, k2)
        assertNotEquals("YW5kcm9pZF9pZAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", k1)
        assertEquals(32, Base64.getUrlDecoder().decode(k1).size)
        assertEquals(32, Base64.getUrlDecoder().decode(k2).size)
    }
}
