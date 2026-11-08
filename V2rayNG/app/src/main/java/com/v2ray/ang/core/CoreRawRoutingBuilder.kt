package com.v2ray.ang.core

import android.content.Context
import com.google.gson.JsonArray
import com.google.gson.JsonObject
import com.v2ray.ang.AppConfig
import com.v2ray.ang.dto.V2rayConfig
import com.v2ray.ang.dto.entities.ProfileItem
import com.v2ray.ang.dto.entities.RulesetItem
import com.v2ray.ang.enums.EConfigType
import com.v2ray.ang.handler.MmkvManager
import com.v2ray.ang.handler.SettingsManager
import com.v2ray.ang.util.JsonUtil
import com.v2ray.ang.util.LogUtil
import com.v2ray.ang.util.PackageUidResolver

/**
 * Applies the user's Expert-mode routing rules to a raw CUSTOM (provider-supplied) config.
 *
 * The typed profile path builds its config from scratch and emits these rules in
 * [CoreConfigManager.configureRouting]. A CUSTOM profile has no such build step — its JSON is
 * passed through nearly verbatim — so before this existed a rule like "check-host.net -> direct"
 * simply had no effect whenever the active profile came from a provider subscription: the
 * provider's own routing decided everything.
 *
 * The hard part is not emitting the rules, it is naming their target. A rule reaches an outbound
 * by tag, and a provider config does not have to contain the tags this app uses: a balancer-style
 * subscription entry typically has no outbound named "proxy" at all, because its proxy *is* a
 * balancer, which rules reach through `balancerTag` rather than `outboundTag`.
 *
 * Getting that wrong fails loudly in the traffic and silently in the log. Xray does not validate
 * rule targets when it loads a config, and it deliberately does not fall back to the default
 * outbound when a rule names a tag that does not exist — the dispatcher closes the connection
 * instead. So a rule pointing at an absent tag does not disable the rule, it black-holes exactly
 * the traffic the user was trying to redirect. Every rule emitted here therefore resolves its
 * target against this specific config, and any rule whose target cannot be proven to exist is
 * dropped rather than guessed at.
 */
object CoreRawRoutingBuilder {

    /**
     * How one of this app's logical tags has to be written inside one particular raw config:
     * either `outboundTag` naming a real outbound, or `balancerTag` naming a balancer.
     */
    private data class RuleTarget(val field: String, val value: String)

    /** Protocols that are never the config's "proxy", used to find one when nothing is tagged. */
    private val NON_PROXY_PROTOCOLS = setOf("freedom", "blackhole", "dns", "loopback")

    /**
     * Whether anything would be injected at all — checked before the caller parses the raw JSON,
     * which it otherwise skips entirely in the common case.
     *
     * Expert mode only, matching [CoreConfigManager.configureRouting]: Simple mode's rules end in
     * a catch-all, and prepending a catch-all to a provider's config would override its whole
     * routing table rather than add to it.
     */
    fun hasEnabledUserRules(): Boolean = enabledUserRules().isNotEmpty()

    private fun enabledUserRules(): List<RulesetItem> {
        if (MmkvManager.decodeSettingsString(AppConfig.PREF_ROUTING_UI_MODE) != AppConfig.ROUTING_UI_MODE_EXPERT) {
            return emptyList()
        }
        return MmkvManager.decodeRoutingRulesets().orEmpty().filter { it.enabled }
    }

    /**
     * Prepend the user's rules to the config's own, so they win under first-match semantics.
     *
     * @return how many rules were actually emitted; the rest were dropped and logged.
     */
    fun injectInto(json: JsonObject, context: Context): Int {
        val items = enabledUserRules()
        if (items.isEmpty()) return 0

        val emitted = JsonArray()
        for (item in items) {
            val rule = buildRule(json, item, context) ?: continue
            emitted.add(rule)
        }
        if (emitted.size() == 0) return 0
        val count = emitted.size()

        // A domain or protocol is known only through sniffing, and a provider config is free to
        // sniff nothing, or TLS without QUIC. Without this a rule such as "check-host.net ->
        // another server" matched nothing whenever the browser came over HTTP/3 — which it does
        // for any site behind Cloudflare — and the traffic went through the selected server.
        if (emitted.any { it.asJsonObject.has("domain") || it.asJsonObject.has("protocol") }) {
            ensureRoutingSniffing(json)
        }

        val routingJson = json.get("routing")?.takeIf { it.isJsonObject }?.asJsonObject
            ?: JsonObject().also { json.add("routing", it) }
        val existing = routingJson.get("rules")?.takeIf { it.isJsonArray }?.asJsonArray ?: JsonArray()
        existing.forEach { emitted.add(it) }
        routingJson.add("rules", emitted)

        LogUtil.d(AppConfig.TAG, "Raw config: injected $count user routing rule(s)")
        return count
    }

    /** Inbounds that carry the device's own traffic, as opposed to DNS or API listeners. */
    private val TRAFFIC_INBOUND_PROTOCOLS = setOf("socks", "http", "mixed", "tun")
    private val ROUTING_SNIFF_PROTOCOLS = listOf("http", "tls", "quic")

    /**
     * Make every traffic inbound of a provider config sniff what domain rules need: TLS, HTTP and
     * QUIC. An inbound that sniffs nothing gets sniffing for routing only (`routeOnly`), so the
     * destination the provider's own setup sends on stays as it was; one that already sniffs
     * just gains the protocols it lacks.
     */
    internal fun ensureRoutingSniffing(json: JsonObject) {
        val inbounds = json.get("inbounds")?.takeIf { it.isJsonArray }?.asJsonArray ?: return
        for (elem in inbounds) {
            val inbound = elem.takeIf { it.isJsonObject }?.asJsonObject ?: continue
            val protocol = inbound.get("protocol")
                ?.takeIf { it.isJsonPrimitive && it.asJsonPrimitive.isString }?.asString?.lowercase()
            if (protocol !in TRAFFIC_INBOUND_PROTOCOLS) continue

            val existing = inbound.get("sniffing")?.takeIf { it.isJsonObject }?.asJsonObject
            val enabled = existing?.get("enabled")
                ?.takeIf { it.isJsonPrimitive && it.asJsonPrimitive.isBoolean }?.asBoolean == true
            val sniffing = if (existing != null && enabled) {
                existing
            } else {
                JsonObject().also {
                    it.addProperty("enabled", true)
                    it.addProperty("routeOnly", true)
                    inbound.add("sniffing", it)
                }
            }
            val overrides = sniffing.get("destOverride")?.takeIf { it.isJsonArray }?.asJsonArray
                ?: JsonArray().also { sniffing.add("destOverride", it) }
            val present = overrides.mapNotNull {
                it.takeIf { it.isJsonPrimitive && it.asJsonPrimitive.isString }?.asString
            }.toSet()
            ROUTING_SNIFF_PROTOCOLS.filter { it !in present }.forEach { overrides.add(it) }
            // Metadata-only sniffing never reads the TLS or QUIC handshake the names are in.
            if (sniffing.has("metadataOnly")) sniffing.addProperty("metadataOnly", false)
        }
    }

    /**
     * Rewrite an already-built rule's target so it names something this config actually contains,
     * creating the freedom/blackhole outbounds if they are missing.
     *
     * Shared with the firewall builder, whose rules are produced against this app's own tag names
     * and are just as capable of naming a "proxy" outbound a provider config does not have — with
     * the same consequence of dropping the traffic instead of proxying it.
     *
     * @return false when the target cannot be resolved, meaning the rule must not be emitted.
     */
    fun retargetRule(json: JsonObject, rule: JsonObject): Boolean {
        val tag = rule.get("outboundTag")
            ?.takeIf { it.isJsonPrimitive && it.asJsonPrimitive.isString }?.asString
            ?: return true // already aimed at a balancer, or carries no target of ours to fix
        val target = resolveTarget(json, tag) ?: return false
        rule.remove("outboundTag")
        rule.addProperty(target.field, target.value)
        return true
    }

    private fun buildRule(json: JsonObject, item: RulesetItem, context: Context): JsonObject? {
        val target = resolveTarget(json, item.outboundTag) ?: run {
            LogUtil.w(
                AppConfig.TAG,
                "Dropping rule '${item.remarks}': outbound '${item.outboundTag}' does not exist in this provider config"
            )
            return null
        }

        val rule = JsonObject()
        rule.addProperty("type", "field")
        rule.addProperty(target.field, target.value)

        var hasMatcher = false

        item.domain?.filter { it.isNotBlank() }?.takeIf { it.isNotEmpty() }?.let { domains ->
            rule.add("domain", JsonArray().apply { domains.forEach { add(it.trim()) } })
            hasMatcher = true
        }
        // Same geoip substitution as the typed path: the bundled dat file carries only the cn and
        // private sets, so the plain geoip: names would not resolve.
        item.ip?.filter { it.isNotBlank() }?.takeIf { it.isNotEmpty() }?.let { ips ->
            rule.add("ip", JsonArray().apply {
                ips.forEach {
                    when (val v = it.trim()) {
                        AppConfig.GEOIP_CN -> add("ext:${AppConfig.GEOIP_ONLY_CN_PRIVATE_DAT}:cn")
                        AppConfig.GEOIP_PRIVATE -> add("ext:${AppConfig.GEOIP_ONLY_CN_PRIVATE_DAT}:private")
                        else -> add(v)
                    }
                }
            })
            hasMatcher = true
        }
        item.protocol?.filter { it.isNotBlank() }?.takeIf { it.isNotEmpty() }?.let { protocols ->
            rule.add("protocol", JsonArray().apply { protocols.forEach { add(it.trim()) } })
            hasMatcher = true
        }
        item.port?.takeIf { it.isNotBlank() }?.let {
            rule.addProperty("port", it.trim())
            hasMatcher = true
        }
        item.network?.takeIf { it.isNotBlank() }?.let {
            rule.addProperty("network", it.trim())
            hasMatcher = true
        }

        // Resolved here rather than left to the package-name rewrite the caller runs over the whole
        // config: that rewrite only runs on the Xray tun backend, and a rule that keeps package
        // names on the hev backend would never match. As in the typed path, a rule naming apps is
        // dropped whole when the app list cannot be honoured — clearing `process` alone would leave
        // the other matchers behind and widen a per-app rule into an everyone rule.
        val declaredProcess = item.process?.filter { it.isNotBlank() }
        if (!declaredProcess.isNullOrEmpty()) {
            if (!SettingsManager.canUseProcessRouting()) {
                LogUtil.w(AppConfig.TAG, "Dropping rule '${item.remarks}': per-app routing unavailable")
                return null
            }
            val uids = PackageUidResolver.packageNamesToUids(context, declaredProcess)
            if (uids.isEmpty()) {
                LogUtil.w(AppConfig.TAG, "Dropping rule '${item.remarks}': none of its packages resolved")
                return null
            }
            rule.add("process", JsonArray().apply { uids.forEach { add(it) } })
            hasMatcher = true
        }

        if (!hasMatcher) {
            // Xray refuses to build a rule with no matcher fields ("this rule has no effective
            // fields") and the whole config fails to load with it, taking the VPN down.
            LogUtil.w(AppConfig.TAG, "Dropping rule '${item.remarks}': it has no conditions")
            return null
        }
        return rule
    }

    /**
     * Map one of this app's tags onto something that exists in this config, creating the trivial
     * freedom/blackhole outbounds when they are missing and importing another profile's outbound
     * when a rule names one.
     */
    private fun resolveTarget(json: JsonObject, tag: String): RuleTarget? = when (tag) {
        AppConfig.TAG_DIRECT -> RuleTarget("outboundTag", ensureOutbound(json, AppConfig.TAG_DIRECT, "freedom", "DIRECT"))
        AppConfig.TAG_BLOCKED -> RuleTarget("outboundTag", ensureOutbound(json, AppConfig.TAG_BLOCKED, "blackhole", "BLOCK"))
        AppConfig.TAG_PROXY -> resolveProxyTarget(json)
        else -> resolveProfileTarget(json, tag)
    }

    /**
     * Make another saved profile reachable from inside this provider's config by building its
     * outbound and appending it under the rule's own tag.
     *
     * The typed config path gets this for free — it assembles every outbound itself — but a raw
     * config is the provider's, and nothing in it knows about the user's other servers. Without
     * this, a rule like "send one domain through server B" could not be expressed at all while a
     * subscription profile was selected, which is the common case for provider subscriptions that
     * ship every server as its own raw config.
     */
    private fun resolveProfileTarget(json: JsonObject, tag: String): RuleTarget? {
        val outbounds = json.get("outbounds")?.takeIf { it.isJsonArray }?.asJsonArray
            ?: JsonArray().also { json.add("outbounds", it) }

        // Several rules may share one target; the first of them imported it.
        if (outbounds.any { tagOf(it) == tag }) {
            return RuleTarget("outboundTag", tag)
        }
        // A tag colliding with one of the provider's own outbounds must not be overwritten: that
        // outbound is already what the tag means inside this config.
        val (guid, profile) = SettingsManager.findRoutingTargetProfile(tag) ?: run {
            LogUtil.w(AppConfig.TAG, "Routing target '$tag': no profile of that name")
            return null
        }
        val lifted = liftTargetOutbounds(guid, profile, tag) ?: return null

        val present = outbounds.mapNotNull { tagOf(it) }.toMutableSet()
        lifted.forEach { outbound ->
            if (present.add(tagOf(outbound).orEmpty())) outbounds.add(outbound)
        }
        return RuleTarget("outboundTag", tag)
    }

    /**
     * The outbounds a routing rule needs to reach [profile] under [tag], as JSON ready to drop
     * into another config: the profile's own outbound first, then whatever it dials through.
     *
     * Used by both config paths. The typed path used to parse a raw profile into the app's
     * outbound model, which has no place for the classic "vnext"/"servers" form nearly every
     * provider's JSON uses — the result had no server, was refused, and the rule quietly fell
     * back to the selected server. That is exactly what a rule "check-host.net -> another server"
     * looked like from the outside.
     *
     * @return null when the profile cannot stand as one outbound (a balancer entry, a config with
     *   no proxy outbound); the reason is logged.
     */
    fun liftTargetOutbounds(guid: String, profile: ProfileItem, tag: String): List<JsonObject>? {
        if (profile.configType != EConfigType.CUSTOM) {
            val outbound = CoreOutboundBuilder.convert(profile) ?: run {
                LogUtil.w(AppConfig.TAG, "Routing target '$tag': profile '${profile.remarks}' cannot be built")
                return null
            }
            val json = JsonUtil.parseString(JsonUtil.toJson(outbound))?.takeIf { it.isJsonObject }?.asJsonObject
                ?: return null
            json.addProperty("tag", tag)
            return listOf(json)
        }

        // A balancer is a set of outbounds plus the balancer that picks between them; one of its
        // members is not a stand-in for it.
        if ((profile.balancerMemberCount ?: 0) >= 2) {
            LogUtil.w(AppConfig.TAG, "Routing target '$tag': '${profile.remarks}' is a balancer, not one server")
            return null
        }
        val raw = MmkvManager.decodeServerRaw(guid)?.let { JsonUtil.parseString(it) }?.takeIf { it.isJsonObject }
            ?: run {
                LogUtil.w(AppConfig.TAG, "Routing target '$tag': the config of '${profile.remarks}' is unreadable")
                return null
            }
        return liftOutboundsFromRaw(raw.asJsonObject, tag) ?: run {
            LogUtil.w(AppConfig.TAG, "Routing target '$tag': '${profile.remarks}' has no proxy outbound")
            null
        }
    }

    /**
     * Copy a raw config's proxy outbound out under [tag], along with every outbound it dials
     * through (`streamSettings.sockopt.dialerProxy`, `proxySettings.tag`) — a fragment or a chain
     * hop the provider put in front of it. Those come along renamed "<tag>/<their tag>", so they
     * cannot collide with the receiving config's own outbounds, and the references follow.
     *
     * Copied verbatim, never parsed into the app's model and written back, so every shape and
     * field the core understands survives.
     *
     * @return the outbounds, the proxy first; null when the config has no proxy outbound.
     */
    internal fun liftOutboundsFromRaw(raw: JsonObject, tag: String): List<JsonObject>? {
        val outbounds = raw.get("outbounds")?.takeIf { it.isJsonArray }?.asJsonArray
            ?.mapNotNull { it.takeIf { it.isJsonObject }?.asJsonObject } ?: return null
        val main = outbounds.firstOrNull { isTransport(it) && tagOf(it) == AppConfig.TAG_PROXY }
            ?: outbounds.firstOrNull { isTransport(it) }
            ?: return null
        val byTag = outbounds.filter { !tagOf(it).isNullOrBlank() }.associateBy { tagOf(it)!! }

        val lifted = mutableListOf<JsonObject>()
        // Original tag -> tag in the receiving config. Filled before descending, so a cycle in
        // the references ends instead of recursing forever.
        val renamed = HashMap<String, String>()

        fun copy(original: JsonObject, newTag: String) {
            val outbound = original.deepCopy()
            outbound.addProperty("tag", newTag)
            lifted.add(outbound)
            for ((holderPath, field) in DIALER_REFERENCES) {
                val holder = holderPath.fold(outbound as JsonObject?) { obj, key ->
                    obj?.get(key)?.takeIf { it.isJsonObject }?.asJsonObject
                } ?: continue
                val ref = holder.get(field)?.takeIf { it.isJsonPrimitive && it.asJsonPrimitive.isString }?.asString
                    ?: continue
                val target = renamed[ref] ?: byTag[ref]?.let { dependency ->
                    "$tag/$ref".also {
                        renamed[ref] = it
                        copy(dependency, it)
                    }
                } ?: continue
                holder.addProperty(field, target)
            }
        }

        tagOf(main)?.takeIf { it.isNotBlank() }?.let { renamed[it] = tag }
        copy(main, tag)
        return lifted
    }

    /** Where one outbound names another it has to dial through: path to the holder, then the field. */
    private val DIALER_REFERENCES = listOf(
        listOf("streamSettings", "sockopt") to "dialerProxy",
        listOf("proxySettings") to "tag",
    )

    /**
     * Put outbounds lifted for the typed config path in place of their placeholders (protocol
     * [V2rayConfig.VERBATIM_PLACEHOLDER]): each target where its placeholder stood, whatever it
     * dials through after everything else. A placeholder with nothing to put in is removed: the
     * core refuses a config with an unknown protocol, and a rule naming a missing tag only falls
     * back to the default route.
     */
    internal fun spliceVerbatimOutbounds(json: JsonObject, verbatim: Map<String, List<JsonObject>>) {
        val outbounds = json.get("outbounds")?.takeIf { it.isJsonArray }?.asJsonArray ?: return
        val spliced = JsonArray()
        val dependencies = mutableListOf<JsonObject>()
        for (element in outbounds) {
            val placeholder = element.takeIf { it.isJsonObject }?.asJsonObject?.get("protocol")
                ?.takeIf { it.isJsonPrimitive }?.asString == V2rayConfig.VERBATIM_PLACEHOLDER
            if (!placeholder) {
                spliced.add(element)
                continue
            }
            val lifted = verbatim[tagOf(element)]?.takeIf { it.isNotEmpty() } ?: continue
            spliced.add(lifted.first())
            dependencies.addAll(lifted.drop(1))
        }
        val present = spliced.mapNotNull { tagOf(it) }.toMutableSet()
        dependencies.forEach { if (present.add(tagOf(it).orEmpty())) spliced.add(it) }
        json.add("outbounds", spliced)
    }

    private fun isTransport(outbound: JsonObject): Boolean {
        val protocol = outbound.get("protocol")
            ?.takeIf { it.isJsonPrimitive && it.asJsonPrimitive.isString }?.asString?.lowercase()
            ?: return false
        return protocol !in NON_PROXY_PROTOCOLS
    }

    /**
     * Find what "proxy" means in this config, in descending order of confidence: an outbound
     * already tagged "proxy"; the balancer a balancer-style config sends everything through; or
     * the first outbound whose protocol is an actual transport.
     */
    private fun resolveProxyTarget(json: JsonObject): RuleTarget? {
        val outbounds = json.get("outbounds")?.takeIf { it.isJsonArray }?.asJsonArray ?: JsonArray()

        if (outbounds.any { tagOf(it) == AppConfig.TAG_PROXY }) {
            return RuleTarget("outboundTag", AppConfig.TAG_PROXY)
        }

        val balancerTag = json.get("routing")?.takeIf { it.isJsonObject }?.asJsonObject
            ?.get("balancers")?.takeIf { it.isJsonArray }?.asJsonArray
            ?.firstOrNull { it.isJsonObject }
            ?.asJsonObject?.get("tag")
            ?.takeIf { it.isJsonPrimitive && it.asJsonPrimitive.isString }?.asString
            ?.takeIf { it.isNotBlank() }
        if (balancerTag != null) {
            return RuleTarget("balancerTag", balancerTag)
        }

        val proxyTag = outbounds.firstOrNull { elem ->
            val obj = elem.takeIf { it.isJsonObject }?.asJsonObject ?: return@firstOrNull false
            val protocol = obj.get("protocol")
                ?.takeIf { it.isJsonPrimitive && it.asJsonPrimitive.isString }?.asString?.lowercase()
            protocol != null && protocol !in NON_PROXY_PROTOCOLS && !tagOf(elem).isNullOrBlank()
        }?.let { tagOf(it) }

        // An untagged transport outbound is the config's default handler and reachable only by
        // being first — naming it is impossible, and tagging it here could break the provider's
        // own rules that rely on the default.
        return proxyTag?.let { RuleTarget("outboundTag", it) }
    }

    private fun tagOf(elem: com.google.gson.JsonElement): String? = elem.takeIf { it.isJsonObject }
        ?.asJsonObject?.get("tag")
        ?.takeIf { it.isJsonPrimitive && it.asJsonPrimitive.isString }?.asString

    /**
     * @param alias a differently-cased spelling providers commonly use for the same role; tags are
     *   case-sensitive in Xray, so an existing "DIRECT" has to be referenced as written rather than
     *   shadowed by a second outbound.
     * @return the tag that ended up in the config and can safely be named by a rule.
     */
    private fun ensureOutbound(json: JsonObject, tag: String, protocol: String, alias: String): String {
        val outbounds = json.get("outbounds")?.takeIf { it.isJsonArray }?.asJsonArray
            ?: JsonArray().also { json.add("outbounds", it) }

        outbounds.forEach { elem ->
            when (tagOf(elem)) {
                tag -> return tag
                alias -> return alias
            }
        }
        // Appended, never prepended: the first outbound is Xray's default handler, and reordering
        // a provider's outbounds would silently change where its unmatched traffic goes.
        outbounds.add(JsonObject().apply {
            addProperty("protocol", protocol)
            addProperty("tag", tag)
        })
        return tag
    }
}
