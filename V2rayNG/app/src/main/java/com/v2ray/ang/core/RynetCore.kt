package com.v2ray.ang.core

import android.app.Service
import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.os.ParcelFileDescriptor
import android.os.PowerManager
import com.google.gson.JsonArray
import com.google.gson.JsonPrimitive
import com.v2ray.ang.AppConfig
import com.v2ray.ang.dto.OutboundTrafficStat
import com.v2ray.ang.handler.MmkvManager
import com.v2ray.ang.handler.SettingsManager
import com.v2ray.ang.util.JsonUtil
import com.v2ray.ang.util.LogUtil
import dev.yzewe.rynet.core.Native
import java.io.File
import java.io.IOException
import java.io.RandomAccessFile
import java.nio.ByteOrder
import java.nio.MappedByteBuffer
import java.nio.channels.FileChannel
import java.security.KeyStore
import java.security.cert.X509Certificate
import org.json.JSONArray
import org.json.JSONObject

/**
 * The ryNet core (github.com/yzewe/ryNet, vendored in third_party/rynet): it reads a tun itself,
 * with its own TCP/IP stack and DNS — the VpnService's in VPN mode, its own root-made one in root
 * mode (root/RootTun.kt) — or, in proxy-only mode, serves a local SOCKS5/HTTP proxy with the
 * login, UDP and listening address of the settings (ShrimpNG's patch, rv-android local_proxy.rs).
 * It is started on the same Xray JSON the Xray core would get — outbounds, routing and DNS — and
 * ignores the inbounds. In VPN mode it keeps no local port.
 *
 * What it does not have, and why [CoreEngine] keeps Xray for those cases: WireGuard, Hysteria 1,
 * and the per-app inbound ports the root-mode firewall tells apps apart by.
 */
internal data class PreparedRynetConfig(
    val json: String,
    val hasProcessRules: Boolean,
    val droppedRules: Int = 0,
)

internal fun prepareRynetConfig(
    content: String,
    profile: String,
    resolveUid: ((Int) -> List<String>?)?,
): PreparedRynetConfig {
    val json = JsonUtil.parseString(content) ?: return PreparedRynetConfig(content, false)
    json.addProperty("remarks", profile)
    val rules = json.getAsJsonObject("routing")?.get("rules")?.takeIf { it.isJsonArray }?.asJsonArray
    var hasProcessRules = false
    var droppedRules = 0
    if (rules != null) {
        val kept = JsonArray()
        rules.forEach { rule ->
            val obj = rule.takeIf { it.isJsonObject }?.asJsonObject
            val process = obj?.get("process")?.takeIf { it.isJsonArray }?.asJsonArray
            if (obj == null || process == null) {
                kept.add(rule)
                return@forEach
            }
            hasProcessRules = true
            if (resolveUid == null) {
                kept.add(rule)
                return@forEach
            }
            val names = JsonArray()
            process.forEach { p ->
                val text = p.takeIf { it.isJsonPrimitive }?.asString ?: return@forEach
                val uid = text.toIntOrNull()
                if (uid == null) {
                    names.add(text)
                } else {
                    resolveUid(uid)?.forEach { names.add(JsonPrimitive(it)) }
                }
            }
            if (names.size() == 0) {
                droppedRules++
                return@forEach
            }
            obj.add("process", names)
            kept.add(obj)
        }
        if (resolveUid != null) json.getAsJsonObject("routing").add("rules", kept)
    }
    return PreparedRynetConfig(JsonUtil.toJson(json), hasProcessRules, droppedRules)
}

internal fun shouldEnableFakeDns(localDnsEnabled: Boolean, fakeDnsEnabled: Boolean): Boolean =
    localDnsEnabled && fakeDnsEnabled

internal fun computeRynetTrafficDelta(
    generation: Long,
    up: Long,
    down: Long,
    lastGeneration: Long,
    lastUp: Long,
    lastDown: Long,
): Pair<Long, Long> {
    val (dUp, dDown) = if (generation != lastGeneration) up to down else (up - lastUp) to (down - lastDown)
    return dUp.coerceAtLeast(0L) to dDown.coerceAtLeast(0L)
}

object RynetCore {
    /** The tun addresses the core's stack is built for (rv-android `TUN_V4`, and its v6 pair). */
    const val TUN_V4 = "172.19.0.1"
    const val TUN_V6 = "fdfe:dcba:9876::1"

    /**
     * What third_party/rynet is: the upstream release it follows and the commit taken (the core
     * itself carries no version of its own, its crates say 0.1.0). Updated with the sources.
     */
    const val VERSION = "1.20.5+e1f2703"

    /** The tun fd that starts the core as a local proxy (proxy-only mode) instead. */
    const val NO_TUN = -1

    /** The name the config is started under: the core picks its profile by `remarks`. */
    private const val PROFILE = "ShrimpNG"

    /** rv_core::ping::Mode: a real request through the server, like Xray's measureDelay. */
    private const val PING_THROUGH_SERVER = 1
    private const val PING_TIMEOUT_MS = 5000

    /** rv_stats slots (u64, little-endian) in the shared counters file. */
    private const val SLOT_GENERATION = 1
    private const val SLOT_UP = 3
    private const val SLOT_DOWN = 4

    val isAvailable: Boolean by lazy {
        try {
            // Touching the object loads librynet.so. There is none for 32-bit x86.
            // English: what the core says ends up in this app's log, which is English.
            Native.setEnglish(true)
            true
        } catch (t: Throwable) {
            LogUtil.w(AppConfig.TAG, "ryNet: library not available: ${t.message}")
            false
        }
    }

    @Volatile
    private var handle = 0L

    /** What the running core was started with, for the delay probe. */
    @Volatile
    private var running: Started? = null

    private class Started(val service: Service, val config: String, val options: String, val proxy: Boolean)

    @Volatile
    private var preparedCache: Pair<String, PreparedRynetConfig>? = null

    private var rootsSet = false
    private var stats: MappedByteBuffer? = null
    private var lastGeneration = -1L
    private var lastUp = 0L
    private var lastDown = 0L

    val isRunning: Boolean get() = handle != 0L

    /** Why the core cannot run [config], or null when it can. */
    fun unsupportedReason(config: String): String? = try {
        val all = JSONArray(Native.describe(prepare(config, null)))
        val profile = (0 until all.length()).map { all.getJSONObject(it) }.firstOrNull { it.optString("remarks") == PROFILE }
        when {
            profile == null -> "no profile in the config"
            profile.optBoolean("supported") -> null
            else -> profile.optString("reason").ifBlank { "not supported" }
        }
    } catch (t: Throwable) {
        t.message?.takeUnless { it.isBlank() } ?: t.javaClass.simpleName
    }

    /**
     * Start on [tunFd], of which the core gets its own copy to own and close; the caller keeps
     * [tunFd]. [NO_TUN] starts the local proxy of proxy-only mode instead. Throws with the core's
     * reason when it does not come up.
     *
     * @param service called back by name (see [Native]): a VpnService, or a RynetHostService
     */
    @Synchronized
    fun start(service: Service, content: String, tunFd: Int) {
        check(handle == 0L) { "ryNet is already running" }
        ensureRoots()
        val config = prepare(content, service)
        RynetGeo.prepare(service, config)
        val proxy = tunFd == NO_TUN
        val options = options(service, proxy)
        val fd = if (proxy) NO_TUN else ParcelFileDescriptor.fromFd(tunFd).detachFd()
        val h = try {
            Native.start(service, fd, config, PROFILE, "", SettingsManager.getVpnMtu(), RynetGeo.dir(service).path, options)
        } catch (t: Throwable) {
            // Not taken over when the core fails before its tun loop (the case ryNet's own app
            // handles the same way).
            if (!proxy) runCatching { ParcelFileDescriptor.adoptFd(fd).close() }
            throw IllegalStateException(t.message?.takeUnless { it.isBlank() } ?: t.javaClass.simpleName, t)
        }
        if (h == 0L) {
            if (!proxy) runCatching { ParcelFileDescriptor.adoptFd(fd).close() }
            error("ryNet did not start")
        }
        handle = h
        running = Started(service, config, options, proxy)
        lastGeneration = -1L
        setQuiet(service.getSystemService(PowerManager::class.java)?.isInteractive == false)
        LogUtil.i(AppConfig.TAG, "ryNet: started")
    }

    @Synchronized
    fun reconfigure(service: Service, content: String) {
        val h = handle
        val prev = running
        check(h != 0L && prev != null) { "ryNet is not running" }
        val config = prepare(content, service)
        RynetGeo.prepare(service, config)
        val options = options(service, prev.proxy)
        try {
            Native.reconfigure(service, h, config, PROFILE, "", RynetGeo.dir(service).path, options)
        } catch (t: Throwable) {
            throw IllegalStateException(t.message?.takeUnless { it.isBlank() } ?: t.javaClass.simpleName, t)
        }
        running = Started(service, config, options, prev.proxy)
        LogUtil.i(AppConfig.TAG, "ryNet: reconfigured in place")
    }

    @Synchronized
    fun stop() {
        val h = handle
        if (h == 0L) return
        handle = 0L
        running = null
        runCatching { Native.setQuiet(false) }
        preparedCache = null
        try {
            Native.stop(h)
        } catch (t: Throwable) {
            LogUtil.e(AppConfig.TAG, "ryNet: stop failed", t)
        }
        LogUtil.i(AppConfig.TAG, "ryNet: stopped")
    }

    fun setQuiet(quiet: Boolean) {
        if (!isRunning) return
        try {
            Native.setQuiet(quiet)
        } catch (t: Throwable) {
            LogUtil.w(AppConfig.TAG, "ryNet: setQuiet($quiet) failed: ${t.message}")
        }
    }

    /** The underlying network changed: the core drops its pooled connections and takes the new DNS. */
    fun networkChanged(context: Context, network: Network?) {
        if (!isRunning) return
        val dnsJson = try {
            JSONArray(systemDns(context, network)).toString()
        } catch (t: Throwable) {
            LogUtil.w(AppConfig.TAG, "ryNet: system DNS lookup failed: ${t.message}")
            return
        }
        synchronized(this) {
            val h = handle
            if (h == 0L) return
            try {
                Native.networkChanged(h, dnsJson)
            } catch (t: Throwable) {
                LogUtil.w(AppConfig.TAG, "ryNet: network change not delivered: ${t.message}")
            }
        }
    }

    /**
     * Milliseconds for a request through the running config's server, as Xray's measureDelay
     * answers. The core has no in-tunnel probe; this dials the same server afresh, which is what
     * the watchdog and the fingerprint check want to know.
     */
    fun measureDelay(url: String): Long {
        val r = running ?: return -1L
        val out = Native.ping(
            r.service, r.config, JSONArray(listOf(PROFILE)).toString(),
            PING_THROUGH_SERVER, 1, PING_TIMEOUT_MS, null, url, r.options,
        )
        return when (val v = JSONObject(out).opt(PROFILE)) {
            is Number -> v.toLong()
            null -> throw IOException("no result")
            else -> throw IOException(v.toString())
        }
    }

    /**
     * Traffic since the last call, in Xray's `tag,direction,value;` form. The core counts the
     * whole tunnel, so everything is reported as proxy traffic.
     */
    @Synchronized
    fun queryTrafficStats(): List<OutboundTrafficStat> {
        val buf = statsBuffer() ?: return emptyList()
        val generation = buf.getLong(SLOT_GENERATION * 8)
        val up = buf.getLong(SLOT_UP * 8)
        val down = buf.getLong(SLOT_DOWN * 8)
        val (dUp, dDown) = computeRynetTrafficDelta(generation, up, down, lastGeneration, lastUp, lastDown)
        lastGeneration = generation
        lastUp = up
        lastDown = down
        if (dUp == 0L && dDown == 0L) return emptyList()
        return listOf(
            OutboundTrafficStat(AppConfig.TAG_PROXY, AppConfig.UPLINK, dUp),
            OutboundTrafficStat(AppConfig.TAG_PROXY, AppConfig.DOWNLINK, dDown),
        )
    }

    @Synchronized
    fun queryTraffic(): String {
        val buf = statsBuffer() ?: return ""
        val generation = buf.getLong(SLOT_GENERATION * 8)
        val up = buf.getLong(SLOT_UP * 8)
        val down = buf.getLong(SLOT_DOWN * 8)
        val (dUp, dDown) = computeRynetTrafficDelta(generation, up, down, lastGeneration, lastUp, lastDown)
        lastGeneration = generation
        lastUp = up
        lastDown = down
        return "${AppConfig.TAG_PROXY},${AppConfig.UPLINK},$dUp;" +
            "${AppConfig.TAG_PROXY},${AppConfig.DOWNLINK},$dDown;"
    }

    private fun statsFile(context: Context) = File(context.filesDir, "rynet.stats")

    private fun statsBuffer(): MappedByteBuffer? {
        stats?.let { return it }
        val service = running?.service ?: return null
        val file = statsFile(service)
        if (!file.isFile || file.length() < 4096) return null
        return try {
            RandomAccessFile(file, "r").use { raf ->
                raf.channel.map(FileChannel.MapMode.READ_ONLY, 0, 4096).apply { order(ByteOrder.LITTLE_ENDIAN) }
            }.also { stats = it }
        } catch (e: Exception) {
            null
        }
    }

    /**
     * [content] as the core takes it: under the one name it is started by, with any UIDs in
     * `process` rules — the form the Xray tun needs — turned back into the package names the
     * core compares against (see CoreVpnService.ownerPackage).
     *
     * A rule whose apps all fail to resolve (uninstalled since the config was built) is dropped
     * whole: ryNet reads an empty `process` as no condition at all, so a firewall block for one
     * app would block every app.
     */
    private fun prepare(content: String, context: Context?): String {
        val cached = preparedCache
        if (cached != null && cached.first == content && (context == null || !cached.second.hasProcessRules)) {
            return cached.second.json
        }
        val pm = context?.packageManager
        val prepared = prepareRynetConfig(
            content = content,
            profile = PROFILE,
            resolveUid = pm?.let { mgr -> { uid -> mgr.getPackagesForUid(uid)?.toList() } },
        )
        repeat(prepared.droppedRules) {
            LogUtil.w(AppConfig.TAG, "ryNet: dropping a per-app rule, none of its apps is installed")
        }
        if (context == null || !prepared.hasProcessRules) {
            preparedCache = content to prepared
        }
        return prepared.json
    }

    private fun options(service: Context, proxy: Boolean): String = JSONObject().apply {
        // The config's own routing (ShrimpNG has already built it from the user's rules).
        put("routingMode", "subscription")
        put("serverDns", "auto")
        put("statsPath", statsFile(service).path)
        val fakeDns = shouldEnableFakeDns(
            MmkvManager.decodeSettingsBool(AppConfig.PREF_LOCAL_DNS_ENABLED, false),
            MmkvManager.decodeSettingsBool(AppConfig.PREF_FAKE_DNS_ENABLED, false),
        )
        if (fakeDns) {
            put("fakeDnsPath", File(service.filesDir, "rynet.fakedns").path)
        }
        put("systemDns", JSONArray(systemDns(service, null)))
        put("ipv4Only", !MmkvManager.decodeSettingsBool(AppConfig.PREF_IPV6_ENABLED, false))
        put("fakeDns", fakeDns)
        if (proxy) {
            // What Xray's SOCKS inbound gets from the same settings (CoreConfigManager.configureInbounds).
            put("proxyPort", SettingsManager.getSocksPort())
            put("proxyListen", if (MmkvManager.decodeSettingsBool(AppConfig.PREF_PROXY_SHARING)) "0.0.0.0" else AppConfig.LOOPBACK)
            put("proxyUser", SettingsManager.getSocksUsername().orEmpty())
            put("proxyPass", SettingsManager.getSocksPassword().orEmpty())
            put("proxyUdp", MmkvManager.decodeSettingsBool(AppConfig.PREF_SOCKS_ENABLE_UDP, true))
        }
    }.toString()

    /** The physical network's resolvers: this process is outside its own VPN, so that is the active one. */
    private fun systemDns(context: Context, network: Network?): List<String> {
        val cm = context.getSystemService(ConnectivityManager::class.java) ?: return emptyList()
        val net = network ?: cm.activeNetwork ?: return emptyList()
        return cm.getLinkProperties(net)?.dnsServers?.mapNotNull { it.hostAddress } ?: emptyList()
    }

    /**
     * rustls brings no trust store on Android; hand it the system's. Only the system roots: a
     * user-installed CA is trusted by apps only when they opt in, and the proxy's TLS is not one
     * to open to it.
     */
    private fun ensureRoots() {
        if (rootsSet) return
        val ks = KeyStore.getInstance("AndroidCAStore")
        ks.load(null)
        val certs = ks.aliases().toList()
            .filter { it.startsWith("system:") }
            .mapNotNull { (ks.getCertificate(it) as? X509Certificate)?.encoded }
        val n = Native.setRoots(certs.toTypedArray())
        LogUtil.i(AppConfig.TAG, "ryNet: $n system roots of ${certs.size}")
        rootsSet = true
    }
}
