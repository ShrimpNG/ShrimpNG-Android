package com.v2ray.ang.core

import com.v2ray.ang.AppConfig
import org.junit.Assert.*
import org.junit.Test

class SimpleRoutingTest {
    @Test fun `only selected with no entries sends other traffic direct`() {
        val fallback = SimpleRouting.selected(AppConfig.ROUTING_MODE_PROXY_SELECTED, " , \n").single()
        assertEquals("direct", fallback.outboundTag)
        assertEquals("tcp,udp", fallback.network)
    }

    @Test fun `IP and domain choices are alternatives not joint conditions`() {
        val rules = SimpleRouting.selected(AppConfig.ROUTING_MODE_PROXY_SELECTED,
            "geosite:YOUTUBE, geoip:RU,192.0.2.1,2001:db8::/32,\ndomain:example.org,192.0.2.0/24")
        assertEquals(listOf("geosite:YOUTUBE", "domain:example.org"), rules.first().domain)
        assertNull(rules.first().ip)
        assertEquals(listOf("geoip:RU", "192.0.2.1", "2001:db8::/32", "192.0.2.0/24"), rules[1].ip)
        assertNull(rules[1].domain)
        assertEquals(listOf("proxy", "proxy", "direct"), rules.map { it.outboundTag })
        assertEquals("tcp,udp", rules.last().network)
    }

    @Test fun `bypass selected sends unmatched traffic to the profile balancer`() {
        val fallback = SimpleRouting.selected(AppConfig.ROUTING_MODE_BYPASS_SELECTED, "", proxyBalancer = "main").single()
        assertEquals("tcp,udp", fallback.network)
        assertEquals("main", fallback.balancerTag)
        assertNull(fallback.outboundTag)
    }

    @Test fun `proxy selected uses the profile balancer only for matching entries`() {
        val rules = SimpleRouting.selected(AppConfig.ROUTING_MODE_PROXY_SELECTED, "domain:example.org", proxyBalancer = "main")
        assertEquals(listOf("domain:example.org"), rules[0].domain)
        assertEquals("main", rules[0].balancerTag)
        assertNull(rules[0].outboundTag)
        assertNull(rules[1].balancerTag)
        assertEquals(AppConfig.TAG_DIRECT, rules[1].outboundTag)
    }

    @Test fun `tunneledPackages skips apps already excluded by VPN per-app proxy`() {
        val packages = listOf("ru.bypassed", "ru.firewall", "ru.tunneled", "ru.missing")
        val installed = setOf("ru.bypassed", "ru.firewall", "ru.tunneled", "other.app")
        assertEquals(
            listOf("ru.firewall", "ru.tunneled"),
            SimpleRouting.tunneledPackages(
                packages = packages,
                installed = installed,
                vpnMode = true,
                perAppEnabled = true,
                bypassApps = true,
                selectedApps = setOf("ru.bypassed", "ru.firewall"),
                firewallApps = setOf("ru.firewall"),
                selfPackage = "fish.shrimp.ng",
            )
        )
        assertEquals(
            listOf("ru.tunneled"),
            SimpleRouting.tunneledPackages(
                packages = packages,
                installed = installed,
                vpnMode = true,
                perAppEnabled = true,
                bypassApps = false,
                selectedApps = setOf("ru.tunneled"),
                firewallApps = emptySet(),
                selfPackage = "fish.shrimp.ng",
            )
        )
        assertEquals(
            listOf("ru.bypassed", "ru.firewall", "ru.tunneled"),
            SimpleRouting.tunneledPackages(
                packages = packages,
                installed = installed,
                vpnMode = false,
                perAppEnabled = true,
                bypassApps = true,
                selectedApps = setOf("ru.bypassed"),
                firewallApps = emptySet(),
                selfPackage = "fish.shrimp.ng",
            )
        )
    }
}
