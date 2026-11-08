package com.v2ray.ang.root

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import com.google.gson.JsonArray
import com.google.gson.JsonObject
import com.v2ray.ang.AppConfig
import com.v2ray.ang.data.firewall.AppFirewallStatus
import com.v2ray.ang.data.firewall.DestRuleStatus
import com.v2ray.ang.data.firewall.FirewallPolicyEvaluator
import com.v2ray.ang.data.firewall.FirewallPolicyStore
import com.v2ray.ang.handler.FirewallManager
import com.v2ray.ang.handler.MmkvManager
import com.v2ray.ang.handler.SettingsManager
import com.v2ray.ang.util.LogUtil
import com.v2ray.ang.util.NetworkMeteredUtil
import com.v2ray.ang.util.PackageUidResolver
import com.v2ray.ang.util.Utils
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket

/**
 * The firewall in root mode.
 *
 * In VPN mode every connection reaches the core through the tun and Android names the app that
 * owns it, so the whole firewall is routing rules. In root mode the traffic reaches the core
 * through the root helper's tun and SOCKS, which hides the app. So the work is split:
 *
 * - whatever needs no destination name is enforced by iptables on the app's UID: blocked and
 *   isolated apps, Wi-Fi-only and mobile-only apps on the other network, per-app and global IP
 *   rules;
 * - the TCP of apps the core has to tell apart — per-app domain rules, isolated apps while
 *   trusted domains exist, every app while the connection log is on — is redirected straight to
 *   the core, each app to its own port of one inbound. The port tells the process finder the app
 *   ([uidForLocalPort]), so the firewall's routing rules and the log work as in VPN mode;
 * - global domain rules need no app and stay in the core.
 */
object RootFirewall {

    private const val CHAIN = AppConfig.ROOT_FW_CHAIN
    private const val NAT_CHAIN = AppConfig.ROOT_FW_NAT_CHAIN

    /** Never more listeners than this, whatever the number of apps. */
    private const val MAX_PORTS = 1024

    /** Destinations the root mode leaves alone; nothing is redirected there either. */
    private val bypassCidrs = listOf(
        "0.0.0.0/8", "10.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16",
        "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/4", "240.0.0.0/4"
    )

    /** One destination rule as iptables applies it; [uid] is null for a global rule. */
    data class IpRule(val uid: Int?, val cidr: String, val trust: Boolean)

    data class Plan(
        /** Apps whose TCP goes straight to the core, each to its own port, by UID. */
        val portByUid: Map<Int, Int>,
        /**
         * Redirected apps whose connections are judged by name. Their HTTP/3 and IPv6 TCP are
         * refused: neither can be redirected with the app still known, and a browser falls back
         * to IPv4 TCP at once.
         */
        val tcpOnlyUids: Set<Int>,
        /** Apps cut off right now: blocked, isolated, or on the network their status excludes. */
        val blockedUids: Set<Int>,
        /** Apps with the "direct" status: left out of the tunnel; any TCP the core judges is redirected to it anyway. */
        val directUids: Set<Int>,
        val ipRules: List<IpRule>,
    )

    internal data class Input(
        val policies: Map<Int, AppFirewallStatus>,
        val network: NetworkMeteredUtil.Kind,
        /** Apps with a domain rule of their own. */
        val domainRuleUids: Set<Int>,
        /** Whether any domain is trusted for everyone; isolated apps may reach it. */
        val globalTrustDomains: Boolean,
        /** Apps the connection log has to see; empty while it is off. */
        val journalUids: Set<Int>,
        val ipRules: List<IpRule>,
    )

    private val lock = Any()

    /** UID -> port, kept across rebuilds so a reload never moves an app the rules already point at. */
    private val stablePorts = HashMap<Int, Int>()

    @Volatile
    private var plan: Plan? = null

    @Volatile
    private var uidByPort: Map<Int, Int> = emptyMap()

    /** Set while a plan is in force, so the process finder can skip the VPN-only lookup. */
    @Volatile
    var active = false
        private set

    fun isWanted(): Boolean = SettingsManager.isRootMode() && SettingsManager.isFirewallEffective()

    /** The app a redirected connection belongs to, by the port it arrived on. */
    fun uidForLocalPort(port: Int): Int? = uidByPort[port]

    fun currentPlan(): Plan? = plan

    /**
     * Work out who goes where, for the config being built. Called for the main config only, so
     * the ports it hands out are the ones the core will listen on.
     */
    fun prepare(context: Context): Plan? {
        synchronized(lock) {
            if (!isWanted()) {
                clear()
                return null
            }
            val next = plan(collectInput(context), ::portFor)
            stablePorts.keys.retainAll(next.portByUid.keys)
            plan = next
            uidByPort = next.portByUid.entries.associate { (uid, port) -> port to uid }
            active = true
            LogUtil.i(
                AppConfig.TAG,
                "RootFirewall: ${next.portByUid.size} app(s) redirected, ${next.blockedUids.size} blocked, " +
                    "${next.directUids.size} direct, ${next.ipRules.size} IP rule(s)"
            )
            return next
        }
    }

    fun clear() {
        synchronized(lock) {
            plan = null
            uidByPort = emptyMap()
            stablePorts.clear()
            active = false
        }
    }

    internal fun plan(input: Input, portFor: (Int) -> Int?): Plan {
        val isolated = input.policies.filterValues { it == AppFirewallStatus.ISOLATE }.keys
        val byName = input.domainRuleUids + if (input.globalTrustDomains) isolated else emptySet()
        val ports = LinkedHashMap<Int, Int>()
        for (uid in (byName + input.journalUids).sorted()) {
            portFor(uid)?.let { ports[uid] = it }
        }
        val blocked = input.policies.filter { FirewallPolicyEvaluator.shouldBlock(it.value, input.network) }.keys
        // Left out of the tunnel even when redirected: that takes their TCP to the core regardless
        // of the tunnel, and the rest of their traffic is meant to go direct anyway.
        val direct = input.policies.filter { it.value == AppFirewallStatus.BYPASS_DIRECT }.keys
        return Plan(
            portByUid = ports,
            tcpOnlyUids = byName.filter { it in ports }.toSet(),
            blockedUids = blocked,
            directUids = direct,
            ipRules = input.ipRules,
        )
    }

    private fun collectInput(context: Context): Input {
        val uidOf = HashMap<String, Int?>()
        fun uid(packageName: String): Int? = uidOf.getOrPut(packageName) {
            PackageUidResolver.packageNamesToUids(context, listOf(packageName)).firstOrNull()?.toIntOrNull()
        }

        val policies = HashMap<Int, AppFirewallStatus>()
        FirewallManager.allNonDefaultPolicies().forEach { p -> uid(p.packageName)?.let { policies[it] = p.status } }

        val domains = FirewallManager.allDomains()
        val domainRuleUids = domains.filter { it.uidScope != FirewallPolicyStore.SCOPE_GLOBAL }
            .mapNotNull { uid(it.uidScope) }.toSet()
        val globalTrust = domains.any { it.uidScope == FirewallPolicyStore.SCOPE_GLOBAL && it.status == DestRuleStatus.TRUST }

        val ipRules = FirewallManager.allIps().mapNotNull { rule ->
            val scoped = rule.uidScope != FirewallPolicyStore.SCOPE_GLOBAL
            val ruleUid = if (scoped) uid(rule.uidScope) ?: return@mapNotNull null else null
            val cidr = rule.ip.trim().takeIf { isIpOrCidr(it) } ?: return@mapNotNull null
            IpRule(ruleUid, cidr, rule.status == DestRuleStatus.TRUST)
        }

        val journalUids = if (FirewallManager.isLogEnabled()) {
            capturedAppUids(context) + policies.keys + domainRuleUids
        } else {
            emptySet()
        }
        val self = context.applicationInfo.uid
        return Input(
            policies = policies - self,
            network = NetworkMeteredUtil.currentKind(context),
            domainRuleUids = domainRuleUids - self,
            globalTrustDomains = globalTrust,
            journalUids = journalUids - self,
            ipRules = ipRules.filter { it.uid != self },
        )
    }

    /**
     * Apps whose traffic the root mode sends through the tunnel, as the per-app settings decide:
     * the selected ones, all but the selected ones, or all. Only apps that may use the network.
     */
    private fun capturedAppUids(context: Context): Set<Int> {
        val all = networkAppUids(context)
        if (!MmkvManager.decodeSettingsBool(AppConfig.PREF_PER_APP_PROXY)) return all
        val selected = MmkvManager.decodeSettingsStringSet(AppConfig.PREF_PER_APP_PROXY_SET)?.toList().orEmpty()
            .let { PackageUidResolver.packageNamesToUids(context, it) }
            .mapNotNull { it.toIntOrNull() }.toSet()
        return if (MmkvManager.decodeSettingsBool(AppConfig.PREF_BYPASS_APPS)) all - selected else selected
    }

    private fun networkAppUids(context: Context): Set<Int> = try {
        @Suppress("DEPRECATION")
        context.packageManager.getInstalledPackages(PackageManager.GET_PERMISSIONS)
            .filter { it.requestedPermissions?.contains(Manifest.permission.INTERNET) == true }
            .mapNotNull { it.applicationInfo?.uid }
            .toSet()
    } catch (e: Exception) {
        LogUtil.e(AppConfig.TAG, "RootFirewall: cannot list apps", e)
        emptySet()
    }

    /** The app's port: the one it already has, or the next one nothing listens on. */
    private fun portFor(uid: Int): Int? {
        stablePorts[uid]?.let { return it }
        val taken = stablePorts.values.toHashSet()
        var port = AppConfig.ROOT_FW_PORT_BASE
        val last = AppConfig.ROOT_FW_PORT_BASE + MAX_PORTS
        while (port < last) {
            if (port !in taken && isFree(port)) {
                stablePorts[uid] = port
                return port
            }
            port++
        }
        LogUtil.w(AppConfig.TAG, "RootFirewall: no free port left for uid $uid")
        return null
    }

    private fun isFree(port: Int): Boolean = try {
        ServerSocket().use { it.bind(InetSocketAddress(InetAddress.getByName(AppConfig.LOOPBACK), port)) }
        true
    } catch (_: Exception) {
        false
    }

    private fun isIpOrCidr(value: String): Boolean {
        val address = value.substringBefore('/')
        val prefix = value.substringAfter('/', "")
        if (prefix.isNotEmpty() && prefix.toIntOrNull() == null) return false
        return Utils.isPureIpAddress(address)
    }

    //region config

    /**
     * The inbound the redirected connections arrive on: one listener per app, all on loopback.
     * It sniffs for routing only, so domain rules see the name and the core still dials the
     * address the app asked for.
     */
    fun inboundJson(plan: Plan): JsonObject? {
        if (plan.portByUid.isEmpty()) return null
        return JsonObject().apply {
            addProperty("tag", AppConfig.TAG_ROOT_FW_INBOUND)
            addProperty("listen", AppConfig.LOOPBACK)
            addProperty("port", plan.portByUid.values.sorted().joinToString(","))
            addProperty("protocol", "dokodemo-door")
            add("settings", JsonObject().apply {
                addProperty("network", "tcp")
                addProperty("followRedirect", true)
            })
            add("sniffing", JsonObject().apply {
                addProperty("enabled", true)
                add("destOverride", JsonArray().apply { add("http"); add("tls") })
                addProperty("routeOnly", true)
            })
        }
    }

    /** Add the redirect inbound to a finished config. */
    fun attachTo(json: JsonObject, plan: Plan) {
        val inbound = inboundJson(plan) ?: return
        val inbounds = json.get("inbounds")?.takeIf { it.isJsonArray }?.asJsonArray
            ?: JsonArray().also { json.add("inbounds", it) }
        inbounds.add(inbound)
    }

    //endregion

    //region iptables

    /** Shell lines installing the firewall chains for [plan]; best effort, never fails the setup. */
    fun buildSetup(plan: Plan, appUid: Int): String = buildString {
        appendLine("set +e")
        append(buildFilter("iptables", plan, appUid))
        append(buildFilter("ip6tables", plan, appUid))
        append(buildNat(plan, appUid))
    }

    /**
     * filter/OUTPUT, ahead of everything else there. Loopback passes: that is where redirected
     * connections go, and the core judges those. Then trusted addresses, blocked addresses, apps
     * that are cut off, and HTTP/3 (and, on IPv6, all TCP) of the apps judged by name.
     */
    internal fun buildFilter(cmd: String, plan: Plan, appUid: Int): String = buildString {
        val v6 = cmd == "ip6tables"
        appendLine("$cmd -N $CHAIN 2>/dev/null")
        appendLine("$cmd -F $CHAIN")
        appendLine("$cmd -A $CHAIN -o lo -j RETURN")
        appendLine("$cmd -A $CHAIN -m owner --uid-owner $appUid -j RETURN")
        val family = plan.ipRules.filter { (':' in it.cidr) == v6 }
        for (trust in listOf(true, false)) {
            val target = if (trust) "RETURN" else "REJECT"
            family.filter { it.trust == trust && it.uid != null }.forEach {
                appendLine("$cmd -A $CHAIN -m owner --uid-owner ${it.uid} -d ${it.cidr} -j $target")
            }
            family.filter { it.trust == trust && it.uid == null }.forEach {
                appendLine("$cmd -A $CHAIN -d ${it.cidr} -j $target")
            }
        }
        plan.blockedUids.sorted().forEach { appendLine("$cmd -A $CHAIN -m owner --uid-owner $it -j REJECT") }
        plan.tcpOnlyUids.sorted().forEach {
            appendLine("$cmd -A $CHAIN -m owner --uid-owner $it -p udp --dport 443 -j REJECT")
            if (v6) appendLine("$cmd -A $CHAIN -m owner --uid-owner $it -p tcp -j REJECT")
        }
        appendLine("$cmd -D OUTPUT -j $CHAIN 2>/dev/null")
        appendLine("$cmd -I OUTPUT -j $CHAIN")
    }

    /** nat/OUTPUT: each redirected app's TCP to its own port, past loopback, LAN and DNS. */
    internal fun buildNat(plan: Plan, appUid: Int): String = buildString {
        if (plan.portByUid.isEmpty()) return@buildString
        appendLine("iptables -t nat -N $NAT_CHAIN 2>/dev/null")
        appendLine("iptables -t nat -F $NAT_CHAIN")
        appendLine("iptables -t nat -A $NAT_CHAIN -m owner --uid-owner $appUid -j RETURN")
        bypassCidrs.forEach { appendLine("iptables -t nat -A $NAT_CHAIN -d $it -j RETURN") }
        appendLine("iptables -t nat -A $NAT_CHAIN -p tcp --dport 53 -j RETURN")
        plan.portByUid.forEach { (uid, port) ->
            appendLine("iptables -t nat -A $NAT_CHAIN -p tcp -m owner --uid-owner $uid -j REDIRECT --to-ports $port")
        }
        appendLine("iptables -t nat -D OUTPUT -j $NAT_CHAIN 2>/dev/null")
        appendLine("iptables -t nat -I OUTPUT -j $NAT_CHAIN")
    }

    fun buildTeardown(): String = buildString {
        for (cmd in listOf("iptables", "ip6tables")) {
            appendLine("$cmd -D OUTPUT -j $CHAIN 2>/dev/null || true")
            appendLine("$cmd -F $CHAIN 2>/dev/null || true")
            appendLine("$cmd -X $CHAIN 2>/dev/null || true")
        }
        appendLine("iptables -t nat -D OUTPUT -j $NAT_CHAIN 2>/dev/null || true")
        appendLine("iptables -t nat -F $NAT_CHAIN 2>/dev/null || true")
        appendLine("iptables -t nat -X $NAT_CHAIN 2>/dev/null || true")
    }

    /**
     * Put the firewall chains in line with the current plan without touching the tunnel: after a
     * reload, whose config may have moved apps, and after the network changed kind.
     */
    fun reinstall(context: Context): Boolean {
        val current = plan
        val script = buildString {
            append(buildTeardown())
            if (current != null) append(buildSetup(current, context.applicationInfo.uid))
        }
        val result = RootShell.runScript(context, "firewall_rules.sh", script)
        if (!result.success) {
            LogUtil.e(AppConfig.TAG, "RootFirewall: rules could not be installed:\n${result.output}")
        }
        return result.success
    }

    //endregion
}
