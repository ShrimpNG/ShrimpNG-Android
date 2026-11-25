package com.v2ray.ang.fmt

import com.v2ray.ang.util.Utils
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Unit tests for CustomFmt's balancer-profile detection.
 */
class CustomFmtTest {

    private fun proxyOutbound(tag: String) = """{"tag":"$tag","protocol":"vless"}"""

    @Test
    fun test_parse_detectsBalancerWithTwelveMembers() {
        val proxyOutbounds = (1..12).joinToString(",") { i ->
            proxyOutbound(if (i == 1) "proxy" else "proxy-$i")
        }
        val json = """
            {
              "remarks": "Auto-select",
              "log": {},
              "inbounds": [],
              "outbounds": [$proxyOutbounds, {"tag":"DIRECT","protocol":"freedom"}, {"tag":"BLOCK","protocol":"blackhole"}],
              "routing": {
                "domainStrategy": "AsIs",
                "rules": [{"network":"tcp,udp","balancerTag":"AUTO"}],
                "balancers": [{"tag":"AUTO","selector":["proxy"],"fallbackTag":"proxy","strategy":{"type":"leastLoad"}}]
              }
            }
        """.trimIndent()

        val result = CustomFmt.parse(json)

        assertEquals(12, result.balancerMemberCount)
        assertEquals("leastLoad", result.balancerStrategyType)
    }

    @Test
    fun test_parse_normalConfigHasNoBalancerFields() {
        val json = """
            {
              "remarks": "Single Server",
              "log": {},
              "inbounds": [],
              "outbounds": [{"tag":"proxy","protocol":"vless"}],
              "routing": {
                "domainStrategy": "AsIs",
                "rules": []
              }
            }
        """.trimIndent()

        val result = CustomFmt.parse(json)

        assertNull(result.balancerMemberCount)
        assertNull(result.balancerStrategyType)
    }

    @Test
    fun test_parse_degenerateSingleMemberBalancerIsNotFlagged() {
        val json = """
            {
              "remarks": "Fake Balancer",
              "log": {},
              "inbounds": [],
              "outbounds": [{"tag":"proxy","protocol":"vless"}],
              "routing": {
                "domainStrategy": "AsIs",
                "rules": [{"network":"tcp,udp","balancerTag":"AUTO"}],
                "balancers": [{"tag":"AUTO","selector":["proxy"],"fallbackTag":"proxy","strategy":{"type":"leastLoad"}}]
              }
            }
        """.trimIndent()

        val result = CustomFmt.parse(json)

        assertNull(result.balancerMemberCount)
        assertNull(result.balancerStrategyType)
    }

    // ==================== meta.serverDescription (INCY full-config caption) ====================

    @Test
    fun test_parse_readsMetaServerDescription() {
        val json = """
            {
              "remarks": "🇰🇵 ⇊ Основные ⇊",
              "log": {},
              "inbounds": [],
              "outbounds": [{"tag":"proxy","protocol":"vless","settings":{"vnext":[{"address":"127.0.0.1","port":443,"users":[{"id":"c971ce25-5579-45ab-bcaf-3aedf5c83171"}]}]}}],
              "routing": { "domainStrategy": "AsIs", "rules": [] },
              "meta": { "serverDescription": "Категория: основные серверы" }
            }
        """.trimIndent()

        val result = CustomFmt.parse(json)

        assertEquals("🇰🇵 ⇊ Основные ⇊", result.remarks)
        assertEquals("127.0.0.1", result.server)
        assertEquals("Категория: основные серверы", result.serverDescription)
    }

    @Test
    fun test_parse_noMetaLeavesDescriptionNull() {
        val json = """
            {
              "remarks": "No meta here",
              "log": {},
              "inbounds": [],
              "outbounds": [{"tag":"proxy","protocol":"vless"}],
              "routing": { "domainStrategy": "AsIs", "rules": [] }
            }
        """.trimIndent()

        val result = CustomFmt.parse(json)

        assertNull(result.serverDescription)
    }

    // ==================== vnext/servers address extraction ====================

    @Test
    fun test_parse_readsAddressFromVnext() {
        // The real JSON a user's panel sent for a category-header placeholder: loopback address
        // in the classic vless "vnext" form, which getServerAddress/getServerPort didn't read
        // before (only the flattened settings.address/port this app's own builder writes).
        val json = """
            {
              "remarks": "🇰🇵 ⇊ Основные ⇊",
              "log": {},
              "inbounds": [],
              "outbounds": [
                {
                  "tag": "proxy",
                  "protocol": "vless",
                  "settings": {
                    "vnext": [{"address": "127.0.0.1", "port": 443, "users": [{"id": "c971ce25-5579-45ab-bcaf-3aedf5c83171"}]}]
                  },
                  "streamSettings": {
                    "network": "tcp",
                    "security": "reality",
                    "realitySettings": {"serverName": "???.com", "publicKey": "abc"}
                  }
                },
                {"tag": "direct", "protocol": "freedom"},
                {"tag": "block", "protocol": "blackhole"}
              ],
              "routing": { "domainStrategy": "AsIs", "rules": [] }
            }
        """.trimIndent()

        val result = CustomFmt.parse(json)

        assertEquals("127.0.0.1", result.server)
        assertEquals("443", result.serverPort)
        assertTrue(Utils.isPlaceholderServerAddress(result.server))
    }

    @Test
    fun test_parse_readsAddressFromServersArray() {
        // Trojan/Shadowsocks use "servers" instead of "vnext" for the same thing.
        val json = """
            {
              "remarks": "Trojan server",
              "log": {},
              "inbounds": [],
              "outbounds": [{"tag":"proxy","protocol":"trojan","settings":{"servers":[{"address":"example.com","port":443}]}}],
              "routing": { "domainStrategy": "AsIs", "rules": [] }
            }
        """.trimIndent()

        val result = CustomFmt.parse(json)

        assertEquals("example.com", result.server)
        assertEquals("443", result.serverPort)
    }
}
