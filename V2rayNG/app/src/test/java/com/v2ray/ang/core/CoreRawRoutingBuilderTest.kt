package com.v2ray.ang.core

import com.google.gson.JsonArray
import com.google.gson.JsonObject
import com.google.gson.JsonParser
import com.v2ray.ang.dto.V2rayConfig
import com.v2ray.ang.dto.entities.ProfileItem
import com.v2ray.ang.enums.EConfigType
import com.v2ray.ang.handler.SettingsManager
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Covers target resolution against the config shapes a provider subscription actually delivers.
 *
 * Only [CoreRawRoutingBuilder.retargetRule] is exercised: it is the whole of the decision and,
 * unlike the paths that log or read the profile store, it needs neither MMKV nor Android.
 */
class CoreRawRoutingBuilderTest {

    private fun json(raw: String): JsonObject = JsonParser.parseString(raw).asJsonObject

    private fun rule(tag: String): JsonObject =
        json("""{"type":"field","domain":["domain:example.com"],"outboundTag":"$tag"}""")

    @Test
    fun test_retarget_keepsAnOutboundTagThatExists() {
        val config = json("""{"outbounds":[{"tag":"proxy","protocol":"vless"}]}""")
        val r = rule("proxy")

        assertTrue(CoreRawRoutingBuilder.retargetRule(config, r))
        assertEquals("proxy", r.get("outboundTag").asString)
    }

    @Test
    fun test_retarget_sendsProxyToTheBalancerWhenThereIsNoProxyOutbound() {
        val config = json(
            """
            {
              "outbounds":[{"tag":"node-1","protocol":"vless"}],
              "routing":{"balancers":[{"tag":"AUTO","selector":["node-"]}]}
            }
            """.trimIndent()
        )
        val r = rule("proxy")

        assertTrue(CoreRawRoutingBuilder.retargetRule(config, r))
        // A rule reaches a balancer through balancerTag; the two fields are mutually exclusive.
        assertEquals("AUTO", r.get("balancerTag").asString)
        assertFalse(r.has("outboundTag"))
    }

    @Test
    fun test_retarget_fallsBackToTheFirstTransportOutbound() {
        val config = json(
            """
            {"outbounds":[
              {"tag":"dns-out","protocol":"dns"},
              {"tag":"bypass","protocol":"freedom"},
              {"tag":"vps","protocol":"trojan"}
            ]}
            """.trimIndent()
        )
        val r = rule("proxy")

        assertTrue(CoreRawRoutingBuilder.retargetRule(config, r))
        // freedom/dns/blackhole are never the proxy, however early they appear.
        assertEquals("vps", r.get("outboundTag").asString)
    }

    @Test
    fun test_retarget_refusesWhenNothingCanStandInForProxy() {
        val config = json("""{"outbounds":[{"tag":"bypass","protocol":"freedom"}]}""")

        // Emitting the rule anyway would black-hole the traffic: Xray closes connections whose
        // rule names a tag that does not exist rather than falling back to the default outbound.
        assertFalse(CoreRawRoutingBuilder.retargetRule(config, rule("proxy")))
    }

    @Test
    fun test_retarget_prefersTheProvidersOwnSpellingOfDirect() {
        val config = json("""{"outbounds":[{"tag":"DIRECT","protocol":"freedom"}]}""")
        val r = rule("direct")

        assertTrue(CoreRawRoutingBuilder.retargetRule(config, r))
        assertEquals("DIRECT", r.get("outboundTag").asString)
        // Tags are case-sensitive, so the existing outbound is referenced, not shadowed.
        assertEquals(1, config.getAsJsonArray("outbounds").size())
    }

    @Test
    fun test_retarget_appendsBlackholeAndNeverReordersOutbounds() {
        val config = json("""{"outbounds":[{"tag":"proxy","protocol":"vless"}]}""")
        val r = rule("block")

        assertTrue(CoreRawRoutingBuilder.retargetRule(config, r))
        val outbounds = config.getAsJsonArray("outbounds").map { it.asJsonObject }
        assertEquals("blackhole", outbounds.single { it.get("tag").asString == "block" }.get("protocol").asString)
        // The first outbound is Xray's default handler, so it has to stay first.
        assertEquals("proxy", outbounds.first().get("tag").asString)
    }

    @Test
    fun test_retarget_leavesARuleThatAlreadyAimsAtABalancer() {
        val config = json("""{"outbounds":[{"tag":"proxy","protocol":"vless"}]}""")
        val r = json("""{"type":"field","network":"tcp,udp","balancerTag":"AUTO"}""")

        assertTrue(CoreRawRoutingBuilder.retargetRule(config, r))
        assertEquals("AUTO", r.get("balancerTag").asString)
    }

    private fun tags(array: JsonArray): List<String> = array.map { it.asJsonObject.get("tag").asString }

    private fun strings(array: JsonArray): List<String> = array.map { it.asString }

    @Test
    fun test_lift_copiesAProviderOutboundVerbatimUnderTheRuleTag() {
        val raw = json(
            """
            {"outbounds":[
              {"tag":"proxy","protocol":"vless",
               "settings":{"vnext":[{"address":"fr.example","port":443,"users":[{"id":"u","encryption":"none"}]}]},
               "streamSettings":{"network":"grpc","grpcSettings":{"serviceName":"x"}}},
              {"tag":"direct","protocol":"freedom"},
              {"tag":"block","protocol":"blackhole"}
            ]}
            """.trimIndent()
        )

        val lifted = CoreRawRoutingBuilder.liftOutboundsFromRaw(raw, "Франция")!!

        assertEquals(listOf("Франция"), lifted.map { it.get("tag").asString })
        // The classic vnext form survives: the app's outbound model has no place for it, and the
        // core refuses a VLESS outbound that comes out with no server.
        val server = lifted[0].getAsJsonObject("settings").getAsJsonArray("vnext")[0].asJsonObject
        assertEquals("fr.example", server.get("address").asString)
        assertEquals("grpc", lifted[0].getAsJsonObject("streamSettings").get("network").asString)
        // A copy: the stored config is left as it was.
        assertEquals("proxy", raw.getAsJsonArray("outbounds")[0].asJsonObject.get("tag").asString)
    }

    @Test
    fun test_lift_bringsAlongWhatTheOutboundDialsThrough() {
        val raw = json(
            """
            {"outbounds":[
              {"tag":"fragment","protocol":"freedom","settings":{"fragment":{"packets":"tlshello"}}},
              {"tag":"proxy","protocol":"vless","settings":{"vnext":[]},
               "streamSettings":{"sockopt":{"dialerProxy":"fragment"}}},
              {"tag":"direct","protocol":"freedom"}
            ]}
            """.trimIndent()
        )

        val lifted = CoreRawRoutingBuilder.liftOutboundsFromRaw(raw, "FR")!!

        // Renamed, so it cannot collide with the receiving config's own "fragment".
        assertEquals(listOf("FR", "FR/fragment"), lifted.map { it.get("tag").asString })
        val sockopt = lifted[0].getAsJsonObject("streamSettings").getAsJsonObject("sockopt")
        assertEquals("FR/fragment", sockopt.get("dialerProxy").asString)
    }

    @Test
    fun test_lift_endsOnAChainThatLoops() {
        val raw = json(
            """
            {"outbounds":[
              {"tag":"proxy","protocol":"vless","proxySettings":{"tag":"hop"}},
              {"tag":"hop","protocol":"trojan","proxySettings":{"tag":"proxy"}}
            ]}
            """.trimIndent()
        )

        val lifted = CoreRawRoutingBuilder.liftOutboundsFromRaw(raw, "FR")!!

        assertEquals(listOf("FR", "FR/hop"), lifted.map { it.get("tag").asString })
        assertEquals("FR/hop", lifted[0].getAsJsonObject("proxySettings").get("tag").asString)
        assertEquals("FR", lifted[1].getAsJsonObject("proxySettings").get("tag").asString)
    }

    @Test
    fun test_lift_refusesAConfigWithNoServer() {
        val raw = json("""{"outbounds":[{"tag":"direct","protocol":"freedom"},{"tag":"dns-out","protocol":"dns"}]}""")

        assertNull(CoreRawRoutingBuilder.liftOutboundsFromRaw(raw, "FR"))
    }

    @Test
    fun test_splice_putsLiftedOutboundsWhereTheirPlaceholdersStood() {
        val placeholder = V2rayConfig.VERBATIM_PLACEHOLDER
        val config = json(
            """
            {"outbounds":[
              {"tag":"proxy","protocol":"vless"},
              {"tag":"FR","protocol":"$placeholder"},
              {"tag":"gone","protocol":"$placeholder"},
              {"tag":"direct","protocol":"freedom"}
            ]}
            """.trimIndent()
        )
        val fr = json("""{"tag":"FR","protocol":"vless","settings":{"vnext":[]}}""")
        val fragment = json("""{"tag":"FR/fragment","protocol":"freedom"}""")

        CoreRawRoutingBuilder.spliceVerbatimOutbounds(config, mapOf("FR" to listOf(fr, fragment)))

        val outbounds = config.getAsJsonArray("outbounds")
        // "proxy" stays first: the core sends everything unmatched to the first outbound.
        assertEquals(listOf("proxy", "FR", "direct", "FR/fragment"), tags(outbounds))
        assertTrue(outbounds.none { it.asJsonObject.get("protocol").asString == placeholder })
    }

    @Test
    fun test_sniffing_addsQuicToAnInboundThatSniffsOnlyTls() {
        val config = json(
            """
            {"inbounds":[
              {"tag":"socks","protocol":"socks","port":10808,"sniffing":{"enabled":true,"destOverride":["http","tls"]}},
              {"tag":"dns-in","protocol":"dokodemo-door","port":10853}
            ]}
            """.trimIndent()
        )

        CoreRawRoutingBuilder.ensureRoutingSniffing(config)

        val inbounds = config.getAsJsonArray("inbounds")
        val sniffing = inbounds[0].asJsonObject.getAsJsonObject("sniffing")
        assertEquals(listOf("http", "tls", "quic"), strings(sniffing.getAsJsonArray("destOverride")))
        // The provider chose to override destinations; that choice is theirs and stays.
        assertFalse(sniffing.has("routeOnly"))
        // A DNS listener does not carry the device's traffic.
        assertFalse(inbounds[1].asJsonObject.has("sniffing"))
    }

    @Test
    fun test_sniffing_turnsOnRouteOnlySniffingWhereThereWasNone() {
        val config = json(
            """
            {"inbounds":[
              {"tag":"socks","protocol":"socks","sniffing":{"enabled":false,"destOverride":["http"]}},
              {"tag":"http","protocol":"http"}
            ]}
            """.trimIndent()
        )

        CoreRawRoutingBuilder.ensureRoutingSniffing(config)

        config.getAsJsonArray("inbounds").forEach {
            val sniffing = it.asJsonObject.getAsJsonObject("sniffing")
            assertTrue(sniffing.get("enabled").asBoolean)
            // Only for routing: where the connection goes stays what the provider's setup sends.
            assertTrue(sniffing.get("routeOnly").asBoolean)
            assertEquals(listOf("http", "tls", "quic"), strings(sniffing.getAsJsonArray("destOverride")))
        }
    }

    @Test
    fun test_sniffing_readsTheHandshakeEvenIfAskedForMetadataOnly() {
        val config = json(
            """{"inbounds":[{"protocol":"tun","sniffing":{"enabled":true,"metadataOnly":true,"destOverride":["fakedns"]}}]}"""
        )

        CoreRawRoutingBuilder.ensureRoutingSniffing(config)

        val sniffing = config.getAsJsonArray("inbounds")[0].asJsonObject.getAsJsonObject("sniffing")
        assertFalse(sniffing.get("metadataOnly").asBoolean)
        assertEquals(listOf("fakedns", "http", "tls", "quic"), strings(sniffing.getAsJsonArray("destOverride")))
    }

    private fun profile(remarks: String, balancerMembers: Int? = null) =
        ProfileItem.create(EConfigType.CUSTOM).apply {
            this.remarks = remarks
            balancerMemberCount = balancerMembers
        }

    @Test
    fun test_target_matchesTheTrimmedNameThePickerShows() {
        // The picker and the editor trim; a provider's remarks may carry stray spaces.
        val profiles = listOf("a" to profile("Германия"), "b" to profile("Франция "))

        assertEquals("b", SettingsManager.pickRoutingTarget("Франция", profiles)?.first)
    }

    @Test
    fun test_target_prefersASingleServerOverABalancerOfTheSameName() {
        val profiles = listOf("auto" to profile("Франция", balancerMembers = 3), "one" to profile("Франция"))

        assertEquals("one", SettingsManager.pickRoutingTarget("Франция", profiles)?.first)
    }

    @Test
    fun test_target_exactNameWinsOverATrimmedOne() {
        val profiles = listOf("spaced" to profile(" FR "), "exact" to profile("FR"))

        assertEquals("exact", SettingsManager.pickRoutingTarget("FR", profiles)?.first)
    }
}
