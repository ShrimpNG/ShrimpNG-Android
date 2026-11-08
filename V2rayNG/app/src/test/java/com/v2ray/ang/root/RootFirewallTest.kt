package com.v2ray.ang.root

import com.v2ray.ang.AppConfig
import com.v2ray.ang.data.firewall.AppFirewallStatus
import com.v2ray.ang.util.NetworkMeteredUtil
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class RootFirewallTest {

    private val app = 10050

    private fun input(
        policies: Map<Int, AppFirewallStatus> = emptyMap(),
        network: NetworkMeteredUtil.Kind = NetworkMeteredUtil.Kind.WIFI,
        domainRuleUids: Set<Int> = emptySet(),
        globalTrustDomains: Boolean = false,
        journalUids: Set<Int> = emptySet(),
        ipRules: List<RootFirewall.IpRule> = emptyList(),
    ) = RootFirewall.Input(policies, network, domainRuleUids, globalTrustDomains, journalUids, ipRules)

    /** Ports handed out in call order from 40000, as the real allocator does from its base. */
    private fun ports(): (Int) -> Int? {
        var next = 40000
        return { next++ }
    }

    @Test
    fun test_plan_redirectsOnlyTheAppsTheCoreMustTellApart() {
        val plan = RootFirewall.plan(
            input(
                policies = mapOf(10101 to AppFirewallStatus.ISOLATE, 10102 to AppFirewallStatus.BLOCK),
                domainRuleUids = setOf(10200),
            ),
            ports(),
        )

        // An isolated app with no trusted domain anywhere is judged by iptables alone.
        assertEquals(mapOf(10200 to 40000), plan.portByUid)
        assertEquals(setOf(10200), plan.tcpOnlyUids)
        assertEquals(setOf(10101, 10102), plan.blockedUids)
    }

    @Test
    fun test_plan_isolatedAppsGoToTheCoreWhileSomeDomainIsTrusted() {
        val plan = RootFirewall.plan(
            input(policies = mapOf(10101 to AppFirewallStatus.ISOLATE), globalTrustDomains = true),
            ports(),
        )

        assertEquals(setOf(10101), plan.portByUid.keys)
        assertEquals(setOf(10101), plan.tcpOnlyUids)
        // Still cut off in iptables: its redirected TCP passes as loopback, the rest does not.
        assertEquals(setOf(10101), plan.blockedUids)
    }

    @Test
    fun test_plan_theLogRedirectsEveryAppButTakesNothingAway() {
        val plan = RootFirewall.plan(input(journalUids = setOf(10300, 10100)), ports())

        // Sorted, so the same apps get the same ports in the same order every time.
        assertEquals(listOf(10100 to 40000, 10300 to 40001), plan.portByUid.toList())
        // Only apps judged by name lose HTTP/3 and IPv6 TCP.
        assertTrue(plan.tcpOnlyUids.isEmpty())
    }

    @Test
    fun test_plan_networkOnlyAppsAreBlockedOnTheOtherNetwork() {
        val policies = mapOf(10101 to AppFirewallStatus.WIFI_ONLY, 10102 to AppFirewallStatus.MOBILE_ONLY)

        assertEquals(setOf(10102), RootFirewall.plan(input(policies, NetworkMeteredUtil.Kind.WIFI), ports()).blockedUids)
        assertEquals(setOf(10101), RootFirewall.plan(input(policies, NetworkMeteredUtil.Kind.MOBILE), ports()).blockedUids)
    }

    @Test
    fun test_plan_directAppsStayOutOfTheTunnelEvenWhenTheCoreJudgesTheirTcp() {
        val policies = mapOf(10101 to AppFirewallStatus.BYPASS_DIRECT, 10102 to AppFirewallStatus.BYPASS_DIRECT)

        val plan = RootFirewall.plan(input(policies, domainRuleUids = setOf(10102)), ports())

        // The redirect takes 10102's TCP to the core regardless; its UDP must not be proxied.
        assertEquals(setOf(10101, 10102), plan.directUids)
        assertEquals(setOf(10102), plan.portByUid.keys)
        assertTrue(plan.blockedUids.isEmpty())
    }

    @Test
    fun test_plan_anAppWithNoFreePortIsNotRedirected() {
        val plan = RootFirewall.plan(input(domainRuleUids = setOf(10200)), { null })

        assertTrue(plan.portByUid.isEmpty())
        assertTrue(plan.tcpOnlyUids.isEmpty())
    }

    private fun lines(script: String) = script.lines().filter { it.isNotBlank() }

    @Test
    fun test_filter_trustComesBeforeBlockAndAppsLast() {
        val plan = RootFirewall.Plan(
            portByUid = mapOf(10200 to 40000),
            tcpOnlyUids = setOf(10200),
            blockedUids = setOf(10101),
            directUids = emptySet(),
            ipRules = listOf(
                RootFirewall.IpRule(null, "203.0.113.0/24", trust = false),
                RootFirewall.IpRule(10101, "198.51.100.7", trust = true),
                RootFirewall.IpRule(null, "2001:db8::/32", trust = false),
            ),
        )
        val chain = AppConfig.ROOT_FW_CHAIN

        val v4 = lines(RootFirewall.buildFilter("iptables", plan, app))

        assertEquals(
            listOf(
                "iptables -N $chain 2>/dev/null",
                "iptables -F $chain",
                "iptables -A $chain -o lo -j RETURN",
                "iptables -A $chain -m owner --uid-owner $app -j RETURN",
                "iptables -A $chain -m owner --uid-owner 10101 -d 198.51.100.7 -j RETURN",
                "iptables -A $chain -d 203.0.113.0/24 -j REJECT",
                "iptables -A $chain -m owner --uid-owner 10101 -j REJECT",
                "iptables -A $chain -m owner --uid-owner 10200 -p udp --dport 443 -j REJECT",
                "iptables -D OUTPUT -j $chain 2>/dev/null",
                "iptables -I OUTPUT -j $chain",
            ),
            v4,
        )

        val v6 = lines(RootFirewall.buildFilter("ip6tables", plan, app))
        assertTrue("ip6tables -A $chain -d 2001:db8::/32 -j REJECT" in v6)
        assertFalse(v6.any { "198.51.100.7" in it })
        // IPv6 cannot be redirected with the app still known; the app falls back to IPv4.
        assertTrue("ip6tables -A $chain -m owner --uid-owner 10200 -p tcp -j REJECT" in v6)
    }

    @Test
    fun test_nat_redirectsEachAppToItsOwnPortPastLanAndDns() {
        val plan = RootFirewall.Plan(mapOf(10200 to 40000, 10300 to 40001), emptySet(), emptySet(), emptySet(), emptyList())
        val chain = AppConfig.ROOT_FW_NAT_CHAIN

        val nat = lines(RootFirewall.buildNat(plan, app))

        val firstRedirect = nat.indexOfFirst { "REDIRECT" in it }
        assertTrue(nat.indexOf("iptables -t nat -A $chain -m owner --uid-owner $app -j RETURN") in 0 until firstRedirect)
        assertTrue(nat.indexOf("iptables -t nat -A $chain -d 192.168.0.0/16 -j RETURN") in 0 until firstRedirect)
        assertTrue(nat.indexOf("iptables -t nat -A $chain -p tcp --dport 53 -j RETURN") in 0 until firstRedirect)
        assertTrue("iptables -t nat -A $chain -p tcp -m owner --uid-owner 10200 -j REDIRECT --to-ports 40000" in nat)
        assertTrue("iptables -t nat -A $chain -p tcp -m owner --uid-owner 10300 -j REDIRECT --to-ports 40001" in nat)
        assertEquals("iptables -t nat -I OUTPUT -j $chain", nat.last())
    }

    @Test
    fun test_nat_nothingWhenNoAppIsRedirected() {
        val plan = RootFirewall.Plan(emptyMap(), emptySet(), setOf(10101), emptySet(), emptyList())

        assertTrue(lines(RootFirewall.buildNat(plan, app)).isEmpty())
        assertNull(RootFirewall.inboundJson(plan))
    }

    @Test
    fun test_inbound_listensOnEveryAppPortAndFollowsTheRedirect() {
        val plan = RootFirewall.Plan(mapOf(10300 to 40001, 10200 to 40000), emptySet(), emptySet(), emptySet(), emptyList())

        val inbound = RootFirewall.inboundJson(plan)!!

        assertEquals(AppConfig.TAG_ROOT_FW_INBOUND, inbound.get("tag").asString)
        assertEquals("127.0.0.1", inbound.get("listen").asString)
        assertEquals("40000,40001", inbound.get("port").asString)
        assertEquals("dokodemo-door", inbound.get("protocol").asString)
        assertTrue(inbound.getAsJsonObject("settings").get("followRedirect").asBoolean)
        assertTrue(inbound.getAsJsonObject("sniffing").get("routeOnly").asBoolean)
    }
}
