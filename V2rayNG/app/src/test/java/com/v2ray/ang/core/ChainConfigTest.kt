package com.v2ray.ang.core

import com.google.gson.JsonObject
import com.google.gson.JsonParser
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ChainConfigTest {

    private fun json(s: String): JsonObject = JsonParser.parseString(s).asJsonObject

    private fun JsonObject.outbound(tag: String): JsonObject? =
        getAsJsonArray("outbounds").map { it.asJsonObject }.firstOrNull { it.get("tag")?.asString == tag }

    private fun JsonObject.dialer(tag: String): String? =
        outbound(tag)?.getAsJsonObject("streamSettings")?.getAsJsonObject("sockopt")?.get("dialerProxy")?.asString

    private fun JsonObject.tags(): List<String> = getAsJsonArray("outbounds").map { it.asJsonObject.get("tag").asString }

    private val single = json(
        """{"outbounds":[
            {"tag":"proxy","protocol":"vless","settings":{},"streamSettings":{"sockopt":{"dialerProxy":"fragment"}}},
            {"tag":"fragment","protocol":"freedom"},
            {"tag":"direct","protocol":"freedom"}],
           "routing":{"rules":[{"type":"field","outboundTag":"proxy","port":"443"}]}}"""
    )

    private val entryOne = json("""{"outbounds":[{"tag":"proxy","protocol":"trojan","settings":{}}]}""")

    /** An "auto" server of two locations, the second fragmented. */
    private val entryBalancer = json(
        """{"outbounds":[
            {"tag":"nl-1","protocol":"vless","settings":{}},
            {"tag":"fi-1","protocol":"vless","settings":{},"streamSettings":{"sockopt":{"dialerProxy":"frag"}}},
            {"tag":"frag","protocol":"freedom"},
            {"tag":"direct","protocol":"freedom"}],
           "routing":{"balancers":[{"tag":"auto","selector":["nl-","fi-"]}],
                      "rules":[{"type":"field","network":"tcp,udp","balancerTag":"auto"}]}}"""
    )

    @Test
    fun oneEntryServer_exitDialsThroughIt_andLosesItsOwnFragment() {
        val exit = single.deepCopy()
        assertEquals(ChainConfig.Outcome.Chained, ChainConfig.apply(exit, entryOne, "https://probe"))
        assertEquals("chain-in-proxy", exit.dialer("proxy"))
        assertEquals("trojan", exit.outbound("chain-in-proxy")?.get("protocol")?.asString)
        assertEquals(listOf("proxy", "fragment", "direct", "chain-in-proxy"), exit.tags())
        // Rules untouched: one entry needs no balancer.
        assertEquals("proxy", exit.getAsJsonObject("routing").getAsJsonArray("rules")[0].asJsonObject.get("outboundTag").asString)
    }

    @Test
    fun balancerEntry_exitIsCopiedPerEntryServer_behindALeastPingBalancer() {
        val exit = single.deepCopy()
        assertEquals(ChainConfig.Outcome.Chained, ChainConfig.apply(exit, entryBalancer, "https://probe"))
        // The copies take the exit's place, so the first outbound is still the exit.
        assertEquals(
            listOf("proxy-via1", "proxy-via2", "fragment", "direct", "chain-in-nl-1", "chain-in-fi-1", "chain-in-frag"),
            exit.tags(),
        )
        assertEquals("chain-in-nl-1", exit.dialer("proxy-via1"))
        assertEquals("chain-in-fi-1", exit.dialer("proxy-via2"))
        assertEquals("chain-in-frag", exit.dialer("chain-in-fi-1"))
        assertNull(exit.outbound("chain-in-direct"))

        val routing = exit.getAsJsonObject("routing")
        val rules = routing.getAsJsonArray("rules").map { it.asJsonObject }
        assertFalse(rules[0].has("outboundTag"))
        assertEquals("chain-proxy", rules[0].get("balancerTag").asString)
        // What no rule takes went to the first outbound: now to the balancer.
        assertEquals("chain-proxy", rules.last().get("balancerTag").asString)
        val balancer = routing.getAsJsonArray("balancers")[0].asJsonObject
        assertEquals("chain-proxy", balancer.get("tag").asString)
        assertEquals("proxy-via", balancer.getAsJsonArray("selector")[0].asString)
        assertEquals("leastPing", balancer.getAsJsonObject("strategy").get("type").asString)
        assertEquals("proxy-via1", balancer.get("fallbackTag").asString)
        val observatory = exit.getAsJsonObject("observatory")
        assertEquals("proxy-via", observatory.getAsJsonArray("subjectSelector")[0].asString)
        assertEquals("https://probe", observatory.get("probeUrl").asString)
    }

    @Test
    fun balancerExit_keepsItsSelectorsAndObservatory_overTheCopies() {
        val exit = json(
            """{"outbounds":[
                {"tag":"de-1","protocol":"vless","settings":{}},
                {"tag":"de-2","protocol":"vless","settings":{}},
                {"tag":"direct","protocol":"freedom"}],
               "routing":{"balancers":[{"tag":"auto","selector":["de-"],"fallbackTag":"de-1"}],
                          "rules":[{"type":"field","network":"tcp,udp","balancerTag":"auto"}]},
               "burstObservatory":{"subjectSelector":["de-"]}}"""
        )
        assertEquals(ChainConfig.Outcome.Chained, ChainConfig.apply(exit, entryBalancer, "https://probe"))
        assertEquals(
            listOf("de-1-via1", "de-1-via2", "de-2-via1", "de-2-via2", "direct", "chain-in-nl-1", "chain-in-fi-1", "chain-in-frag"),
            exit.tags(),
        )
        val routing = exit.getAsJsonObject("routing")
        val auto = routing.getAsJsonArray("balancers").map { it.asJsonObject }.first { it.get("tag").asString == "auto" }
        assertEquals("de-", auto.getAsJsonArray("selector")[0].asString)
        assertEquals("de-1-via1", auto.get("fallbackTag").asString)
        // "de-" already covers the copies; no second observatory.
        assertEquals(1, exit.getAsJsonObject("burstObservatory").getAsJsonArray("subjectSelector").size())
        assertFalse(exit.has("observatory"))
        assertTrue(exit.tags().none { it == "de-1" || it == "de-2" })
    }

    @Test
    fun hysteriaExit_isLeftAlone() {
        val exit = json("""{"outbounds":[{"tag":"proxy","protocol":"hysteria2","settings":{}}]}""")
        val before = exit.deepCopy()
        val outcome = ChainConfig.apply(exit, entryOne, "https://probe")
        assertEquals(ChainConfig.Outcome.Skipped(ChainConfig.Reason.EXIT_PROTOCOL, "Hysteria"), outcome)
        assertEquals(before, exit)
    }

    @Test
    fun entryWithoutProxy_isRefused() {
        val exit = single.deepCopy()
        val outcome = ChainConfig.apply(exit, json("""{"outbounds":[{"tag":"direct","protocol":"freedom"}]}"""), "u")
        assertEquals(ChainConfig.Outcome.Skipped(ChainConfig.Reason.ENTRY_NO_PROXY), outcome)
        assertEquals(single, exit)
    }
}
