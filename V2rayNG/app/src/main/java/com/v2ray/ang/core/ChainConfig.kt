package com.v2ray.ang.core

import com.google.gson.JsonArray
import com.google.gson.JsonElement
import com.google.gson.JsonObject

/**
 * A chain of two servers: the phone connects to the entry, and the selected server (the exit)
 * is reached through it, so the internet sees the exit while the network around the phone sees
 * only the entry.
 *
 * Works on the final config, the same JSON either core gets: each proxy outbound of the exit
 * dials through the entry with `streamSettings.sockopt.dialerProxy`, which Xray and ryNet both
 * follow, and the entry's outbounds are appended under [ENTRY_PREFIX] names.
 *
 * An entry may be a balancer. dialerProxy can only name an outbound, never a balancer, so each
 * exit outbound is copied once per entry server (`<tag>-via1`, `<tag>-via2`, …) and a leastPing
 * balancer over the copies takes the outbound's place in the routing: the cores' own probes then
 * pick the best whole path, entry and exit together, and fail over between them. The copies keep
 * their original tag as a prefix, so an exit balancer (whose selectors match by prefix) and its
 * observatory cover them with no change.
 */
object ChainConfig {

    /** The entry's outbounds, renamed so they cannot collide with the exit's. */
    const val ENTRY_PREFIX = "chain-in-"

    /** Balancers this adds in place of an exit outbound that was copied per entry server. */
    const val BALANCER_PREFIX = "chain-"

    private const val VIA = "-via"

    private val NOT_PROXY = setOf("freedom", "blackhole", "dns", "loopback")

    /** Exits that cannot be dialled through another server: they ride UDP of their own. */
    private val UNCHAINABLE_EXIT = mapOf(
        "hysteria" to "Hysteria",
        "hysteria2" to "Hysteria",
        "wireguard" to "WireGuard",
    )

    sealed interface Outcome {
        data object Chained : Outcome

        /** The exit is left as it was. [protocol] names an exit that cannot go through another. */
        data class Skipped(val reason: Reason, val protocol: String = "") : Outcome
    }

    enum class Reason { EXIT_NO_PROXY, EXIT_PROTOCOL, ENTRY_NO_PROXY }

    /**
     * Route [exit] through [entry] (a config of its own, only its outbounds and balancers are
     * read). [exit] is changed in place, and only when the outcome is [Outcome.Chained].
     */
    fun apply(exit: JsonObject, entry: JsonObject, probeUrl: String): Outcome {
        val outbounds = exit.array("outbounds") ?: return Outcome.Skipped(Reason.EXIT_NO_PROXY)
        val exitProxies = outbounds.objects().filter { it.isProxy() }
        if (exitProxies.isEmpty()) return Outcome.Skipped(Reason.EXIT_NO_PROXY)
        exitProxies.firstNotNullOfOrNull { UNCHAINABLE_EXIT[it.protocol()] }?.let {
            return Outcome.Skipped(Reason.EXIT_PROTOCOL, it)
        }

        val entryOutbounds = entry.array("outbounds")?.objects().orEmpty()
        val members = entryMembers(entry, entryOutbounds)
        if (members.isEmpty()) return Outcome.Skipped(Reason.ENTRY_NO_PROXY)

        // The members and whatever they dial through themselves (a fragmenting freedom, a chain
        // of the entry's own), under names of their own.
        val byTag = entryOutbounds.associateBy { it.tag() }
        val needed = LinkedHashMap<String, JsonObject>()
        fun take(ob: JsonObject) {
            val tag = ob.tag()
            if (needed.containsKey(tag)) return
            needed[tag] = ob
            ob.dialerProxy()?.let { byTag[it] }?.let(::take)
        }
        members.forEach(::take)
        val renamed = needed.values.map { ob ->
            ob.deepCopy().apply {
                addProperty("tag", ENTRY_PREFIX + ob.tag())
                dialerProxy()?.let { setDialerProxy(ENTRY_PREFIX + it) }
                remove("proxySettings")
            }
        }
        val memberTags = members.map { ENTRY_PREFIX + it.tag() }

        if (memberTags.size == 1) {
            exitProxies.forEach { it.setDialerProxy(memberTags[0]) }
        } else {
            copyPerEntryServer(exit, outbounds, exitProxies, memberTags, probeUrl)
        }
        renamed.forEach { outbounds.add(it) }
        return Outcome.Chained
    }

    /**
     * The entry servers: those of its balancers when it has any (an "auto" server of several
     * locations), else its main outbound, the one tagged "proxy" or the first proxy.
     */
    private fun entryMembers(entry: JsonObject, outbounds: List<JsonObject>): List<JsonObject> {
        val proxies = outbounds.filter { it.isProxy() }
        val selectors = entry.obj("routing")?.array("balancers")?.objects().orEmpty()
            .flatMap { it.array("selector")?.strings().orEmpty() }
        if (selectors.isNotEmpty()) {
            val inBalancer = proxies.filter { ob -> selectors.any { ob.tag().startsWith(it) } }
            if (inBalancer.isNotEmpty()) return inBalancer
        }
        return listOfNotNull(proxies.firstOrNull { it.tag() == "proxy" } ?: proxies.firstOrNull())
    }

    private fun copyPerEntryServer(
        exit: JsonObject,
        outbounds: JsonArray,
        exitProxies: List<JsonObject>,
        memberTags: List<String>,
        probeUrl: String,
    ) {
        val defaultWasProxy = outbounds.size() > 0 && outbounds[0].asJsonObject.isProxy()
        val replaced = LinkedHashMap<String, String>() // exit tag -> its first copy
        exitProxies.forEachIndexed { i, ob ->
            val tag = ob.tag().ifEmpty { "chain-exit${i + 1}" }
            val copies = memberTags.mapIndexed { j, member ->
                ob.deepCopy().apply {
                    addProperty("tag", "$tag$VIA${j + 1}")
                    setDialerProxy(member)
                }
            }
            val at = (0 until outbounds.size()).first { outbounds[it] === ob }
            outbounds.remove(at)
            copies.reversed().forEach { outbounds.insert(at, it) }
            replaced[tag] = copies[0].tag()
        }

        val routing = exit.obj("routing") ?: JsonObject().also { exit.add("routing", it) }
        val rules = routing.array("rules") ?: JsonArray().also { routing.add("rules", it) }
        val balancers = routing.array("balancers") ?: JsonArray().also { routing.add("balancers", it) }

        for (rule in rules.objects()) {
            val target = rule.string("outboundTag") ?: continue
            if (target in replaced) {
                rule.remove("outboundTag")
                rule.addProperty("balancerTag", BALANCER_PREFIX + target)
            }
        }
        for (balancer in balancers.objects()) {
            balancer.string("fallbackTag")?.let { replaced[it] }?.let { balancer.addProperty("fallbackTag", it) }
        }
        for (ob in outbounds.objects()) {
            ob.dialerProxy()?.let { replaced[it] }?.let { ob.setDialerProxy(it) }
        }
        replaced.forEach { (tag, first) ->
            balancers.add(JsonObject().apply {
                addProperty("tag", BALANCER_PREFIX + tag)
                add("selector", JsonArray().apply { add("$tag$VIA") })
                add("strategy", JsonObject().apply { addProperty("type", "leastPing") })
                addProperty("fallbackTag", first)
            })
        }
        // Traffic no rule takes goes to the first outbound, which can only be one of the copies;
        // a last rule hands it to the balancer instead.
        if (defaultWasProxy) {
            val first = exitProxies[0].tag().ifEmpty { "chain-exit1" }
            rules.add(JsonObject().apply {
                addProperty("type", "field")
                addProperty("network", "tcp,udp")
                addProperty("balancerTag", BALANCER_PREFIX + first)
            })
        }

        // leastPing needs measurements: Xray from an observatory, ryNet probes on its own.
        val selectors = replaced.keys.map { "$it$VIA" }
        val observatory = exit.obj("observatory") ?: exit.obj("burstObservatory")
        if (observatory != null) {
            val subjects = observatory.array("subjectSelector")
                ?: JsonArray().also { observatory.add("subjectSelector", it) }
            val have = subjects.strings().toSet()
            selectors.filter { s -> have.none { s.startsWith(it) } }.forEach { subjects.add(it) }
        } else {
            exit.add("observatory", JsonObject().apply {
                add("subjectSelector", JsonArray().apply { selectors.forEach { add(it) } })
                addProperty("probeUrl", probeUrl)
                addProperty("probeInterval", "1m")
                addProperty("enableConcurrency", true)
            })
        }
    }

    private fun JsonObject.isProxy() = protocol() !in NOT_PROXY
    private fun JsonObject.protocol() = string("protocol").orEmpty().lowercase()
    private fun JsonObject.tag() = string("tag").orEmpty()

    private fun JsonObject.dialerProxy(): String? =
        obj("streamSettings")?.obj("sockopt")?.string("dialerProxy")?.takeIf { it.isNotEmpty() }
            ?: obj("proxySettings")?.string("tag")?.takeIf { it.isNotEmpty() }

    private fun JsonObject.setDialerProxy(tag: String) {
        remove("proxySettings")
        val stream = obj("streamSettings") ?: JsonObject().also { add("streamSettings", it) }
        val sockopt = stream.obj("sockopt") ?: JsonObject().also { stream.add("sockopt", it) }
        sockopt.addProperty("dialerProxy", tag)
    }

    private fun JsonObject.obj(key: String): JsonObject? = get(key)?.takeIf { it.isJsonObject }?.asJsonObject
    private fun JsonObject.array(key: String): JsonArray? = get(key)?.takeIf { it.isJsonArray }?.asJsonArray
    private fun JsonObject.string(key: String): String? =
        get(key)?.takeIf { it.isJsonPrimitive && it.asJsonPrimitive.isString }?.asString

    private fun JsonArray.objects(): List<JsonObject> = filter(JsonElement::isJsonObject).map { it.asJsonObject }
    private fun JsonArray.strings(): List<String> =
        filter { it.isJsonPrimitive && it.asJsonPrimitive.isString }.map { it.asString }

    private fun JsonArray.insert(index: Int, element: JsonElement) {
        val tail = (index until size()).map { this[it] }
        while (size() > index) remove(size() - 1)
        add(element)
        tail.forEach { add(it) }
    }
}
