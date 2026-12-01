package com.v2ray.ang.core

import com.v2ray.ang.AppConfig
import com.v2ray.ang.data.firewall.CustomDomainRule
import com.v2ray.ang.data.firewall.DestRuleStatus
import com.v2ray.ang.data.firewall.FirewallPolicyStore
import com.v2ray.ang.dto.entities.RulesetItem
import com.v2ray.ang.handler.FirewallManager
import org.junit.Assert.*
import org.junit.Test

class RoutingScopeTest {
    private val global = RulesetItem(domain = listOf("domain:global.test"), outboundTag = AppConfig.TAG_BLOCKED)

    @Test fun `only unconditional Expert domains enter shared DNS`() {
        val conditional = listOf(global.copy(process = listOf("app")), global.copy(port = "443"),
            global.copy(network = "tcp"), global.copy(protocol = listOf("tls")), global.copy(ip = listOf("geoip:ru")))
        val projected = CoreConfigContextBuilder.dnsRules(emptyList(), true, conditional + global + global.copy(enabled = false))
        assertEquals(listOf(global.domain), projected.map { it.domain })
    }

    @Test fun `Simple DNS retains firewall but ignores saved Expert rules`() {
        val projected = CoreConfigContextBuilder.dnsRules(listOf("firewall.test"), false, listOf(global))
        assertEquals(listOf(listOf("firewall.test")), projected.map { it.domain })
    }

    @Test fun `a per-app firewall block is never pinned in shared DNS`() {
        val block = CustomDomainRule("global.test", FirewallPolicyStore.SCOPE_GLOBAL, DestRuleStatus.BLOCK)
        assertEquals(listOf("global.test"), FirewallManager.blockedDomainsForDns(listOf(block,
            block.copy(domain = "private.test", uidScope = "app"), block.copy(domain = "trusted.test", status = DestRuleStatus.TRUST))))
    }

    @Test fun `RU app matcher uses the planned cores identity or no rule`() {
        val packages = listOf("ru.bank")
        val names = SimpleRouting.ruAppRule(RuleProcess.Form.NAMES, packages) { error("no UID resolution on ryNet") }!!
        assertEquals(packages, names.process)
        assertEquals(AppConfig.TAG_DIRECT, names.outboundTag)
        val uids = SimpleRouting.ruAppRule(RuleProcess.Form.UIDS, packages) { listOf("10123") }!!
        assertEquals(listOf("10123"), uids.process)
        assertEquals(AppConfig.TAG_DIRECT, uids.outboundTag)
        assertNull(SimpleRouting.ruAppRule(RuleProcess.Form.UIDS, packages) { emptyList() })
        assertNull(SimpleRouting.ruAppRule(RuleProcess.Form.UNAVAILABLE, packages) { error("no owner") })
    }
}
