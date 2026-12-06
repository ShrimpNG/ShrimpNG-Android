package com.v2ray.ang.core

import com.v2ray.ang.AppConfig
import com.v2ray.ang.dto.V2rayConfig.RoutingBean.RulesBean
import com.v2ray.ang.util.FirewallTunnelSelection

internal object SimpleRouting {
    fun tunneledPackages(
        packages: List<String>,
        installed: Set<String>,
        vpnMode: Boolean,
        perAppEnabled: Boolean,
        bypassApps: Boolean,
        selectedApps: Set<String>,
        firewallApps: Set<String>,
        selfPackage: String,
    ): List<String> {
        val present = packages.filter { it in installed }
        if (present.isEmpty() || !vpnMode || !perAppEnabled || selectedApps.isEmpty()) return present
        if (bypassApps) {
            val disallowed = FirewallTunnelSelection.disallowedVpnApps(selectedApps, firewallApps, installed, selfPackage)
            return present.filterNot { it in disallowed }
        }
        val allowed = (FirewallTunnelSelection.apply(selectedApps, bypassMode = false, firewallApps) - selfPackage)
            .filterTo(HashSet()) { it in installed }
        return if (allowed.isEmpty()) present else present.filter { it in allowed }
    }

    fun ruAppRule(form: RuleProcess.Form, packages: List<String>, resolveUids: (List<String>) -> List<String>): RulesBean? =
        when (form) {
            RuleProcess.Form.NAMES -> packages
            RuleProcess.Form.UIDS -> resolveUids(packages)
            RuleProcess.Form.UNAVAILABLE -> emptyList()
        }.takeIf { it.isNotEmpty() }?.let { RulesBean(process = it, outboundTag = AppConfig.TAG_DIRECT) }

    fun selected(mode: String, entries: String, proxyBalancer: String? = null): List<RulesBean> {
        if (mode == AppConfig.ROUTING_MODE_PROXY_ALL) return emptyList()
        val (ips, domains) = entries.split(",", "\n").map { it.trim() }.filter { it.isNotEmpty() }.partition {
            val address = it.substringBefore('/')
            it.startsWith("geoip:", ignoreCase = true) ||
                (':' in address && address.all { c -> c in "0123456789abcdefABCDEF:." }) ||
                address.split('.').let { parts -> parts.size == 4 && parts.all { p -> p.toIntOrNull() in 0..255 } }
        }
        val proxySelected = mode == AppConfig.ROUTING_MODE_PROXY_SELECTED
        val selected = if (proxySelected) AppConfig.TAG_PROXY else AppConfig.TAG_DIRECT
        val fallback = if (proxySelected) AppConfig.TAG_DIRECT else AppConfig.TAG_PROXY
        return buildList {
            if (domains.isNotEmpty()) add(RulesBean(domain = domains, outboundTag = selected))
            if (ips.isNotEmpty()) add(RulesBean(ip = ips, outboundTag = selected))
            add(RulesBean(network = "tcp,udp", outboundTag = fallback))
        }.onEach { rule ->
            if (proxyBalancer != null && rule.outboundTag == AppConfig.TAG_PROXY) {
                rule.outboundTag = null
                rule.balancerTag = proxyBalancer
            }
        }
    }
}
