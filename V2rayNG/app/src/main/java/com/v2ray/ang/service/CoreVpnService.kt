package com.v2ray.ang.service

import android.annotation.SuppressLint
import android.app.Service
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.ProxyInfo
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.os.StrictMode
import android.system.OsConstants
import androidx.annotation.Keep
import androidx.annotation.RequiresApi
import androidx.core.content.ContextCompat
import com.v2ray.ang.AppConfig
import com.v2ray.ang.AppConfig.LOOPBACK
import com.v2ray.ang.BuildConfig
import com.v2ray.ang.R
import com.v2ray.ang.contracts.ServiceControl
import com.v2ray.ang.contracts.Tun2SocksControl
import com.v2ray.ang.core.CoreEngine
import com.v2ray.ang.core.CoreServiceManager
import com.v2ray.ang.core.RynetCore
import com.v2ray.ang.enums.EConfigType
import com.v2ray.ang.handler.ConnectionLogRecorder
import com.v2ray.ang.handler.FirewallManager
import com.v2ray.ang.handler.MmkvManager
import com.v2ray.ang.handler.NotificationManager
import com.v2ray.ang.handler.RoutingDefaults
import com.v2ray.ang.handler.SettingsManager
import com.v2ray.ang.root.RootLanSharing
import com.v2ray.ang.util.FirewallTunnelSelection
import com.v2ray.ang.util.LogUtil
import com.v2ray.ang.util.MessageUtil
import com.v2ray.ang.util.MyContextWrapper
import com.v2ray.ang.util.PackageUidResolver
import com.v2ray.ang.util.Utils
import com.v2ray.ang.util.WifiSsidUtil
import com.v2ray.ang.util.WireguardRoutes
import java.lang.ref.SoftReference
import java.net.InetSocketAddress

@SuppressLint("VpnServicePolicy")
class CoreVpnService : VpnService(), ServiceControl {
    /** The interface the tunnel runs on. Replaced whole by a refresh, never closed while in use. */
    @Volatile
    private var mInterface: ParcelFileDescriptor? = null

    /** The interface a refresh replaced, kept open until the core has moved off it. */
    private var retiredInterface: ParcelFileDescriptor? = null

    @Volatile
    private var isRunning = false
    private var tun2SocksService: Tun2SocksControl? = null
    private var networkCallbackRegistered = false

    /**
     * Guards the interface, the tunnel helper and the running flag: the start and stop run on the
     * main thread, a reload of the core (see [CoreServiceManager.requestRestart]) on its own.
     */
    private val lock = Any()

    /**destroy
     * Unfortunately registerDefaultNetworkCallback is going to return our VPN interface: https://android.googlesource.com/platform/frameworks/base/+/dda156ab0c5d66ad82bdcf76cda07cbc0a9c8a2e
     *
     * This makes doing a requestNetwork with REQUEST necessary so that we don't get ALL possible networks that
     * satisfies default network capabilities but only THE default network. Unfortunately we need to have
     * android.permission.CHANGE_NETWORK_STATE to be able to call requestNetwork.
     *
     * Source: https://android.googlesource.com/platform/frameworks/base/+/2df4c7d/services/core/java/com/android/server/ConnectivityService.java#887
     */
    @delegate:RequiresApi(Build.VERSION_CODES.P)
    private val defaultNetworkRequest by lazy {
        NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_RESTRICTED)
            .build()
    }

    private val connectivity by lazy { getSystemService(CONNECTIVITY_SERVICE) as ConnectivityManager }

    // Trusted-Wi-Fi routing is re-evaluated fresh every time the core config is (re)built — this
    // just detects that the connected SSID actually changed while the VPN keeps running, and
    // triggers the ordinary restart so the config gets rebuilt against the new SSID. Initialized
    // once when the interface is established (see configureVpnService()) so the network
    // callback's first report doesn't look like a spurious change from "unknown".
    private var lastKnownSsid: String? = null
    private var lastNetworkKind: com.v2ray.ang.util.NetworkMeteredUtil.Kind? = null

    // The last network the VPN ran over, kept across onLost so that the one arriving after it
    // can be recognised as a replacement rather than the first ever.
    private var lastUnderlyingNetwork: Network? = null
    private var lastCapabilityKey: UnderlyingCapabilityKey? = null
    private var lastServerNetworkKind: com.v2ray.ang.util.NetworkMeteredUtil.Kind =
        com.v2ray.ang.util.NetworkMeteredUtil.Kind.UNKNOWN

    @delegate:RequiresApi(Build.VERSION_CODES.P)
    private val defaultNetworkCallback by lazy {
        object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                lastCapabilityKey = null
                setUnderlyingNetworks(arrayOf(network))
                checkTrustedWifiTransition()
                checkFirewallNetworkTransition()
                checkNetworkServerTransition()
                checkUnderlyingNetworkReplaced(network)
            }

            override fun onCapabilitiesChanged(network: Network, networkCapabilities: NetworkCapabilities) {
                val key = capabilityKey(network, networkCapabilities)
                if (key == lastCapabilityKey) return
                lastCapabilityKey = key
                // it's a good idea to refresh capabilities
                setUnderlyingNetworks(arrayOf(network))
                checkTrustedWifiTransition()
                checkFirewallNetworkTransition()
                checkNetworkServerTransition()
            }

            override fun onLost(network: Network) {
                lastCapabilityKey = null
                setUnderlyingNetworks(null)
                checkTrustedWifiTransition()
                checkFirewallNetworkTransition()
            }
        }
    }

    /**
     * A different default network means every connection the core had is gone — if not closed by
     * the system, then dead at the far end — so have the tunnel checked rather than waiting for
     * the core to find out the slow way.
     */
    private fun checkUnderlyingNetworkReplaced(network: Network) {
        val previous = lastUnderlyingNetwork
        lastUnderlyingNetwork = network
        if (previous != null && previous != network && isRunning) {
            // ryNet's pooled connections and resolvers belong to the old network.
            RynetCore.networkChanged(applicationContext, network)
            CoreServiceManager.checkTunnelHealth("network changed")
        }
    }

    /**
     * Rebuilds the connection if the SSID actually changed. A refresh, not just a new core: on
     * trusted Wi-Fi the interface hands out the Wi-Fi's own DNS, so the interface changes too.
     */
    private fun checkTrustedWifiTransition() {
        if (!MmkvManager.decodeSettingsBool(AppConfig.PREF_ROUTING_TRUSTED_WIFI_ENABLED, false)) return
        val currentSsid = WifiSsidUtil.currentSsid(applicationContext)
        if (currentSsid == lastKnownSsid) return
        LogUtil.w(AppConfig.TAG, "TrustedWifi: SSID changed \"$lastKnownSsid\" -> \"$currentSsid\", isRunning=$isRunning")
        lastKnownSsid = currentSsid
        if (isRunning) {
            CoreServiceManager.requestRestart("trusted Wi-Fi", refresh = true)
        }
    }

    /**
     * WIFI_ONLY / MOBILE_ONLY policies are baked into the Xray config at build time, so a
     * Wi‑Fi↔cellular flip needs a new core. Only the core: nothing about the interface changes.
     */
    private fun checkFirewallNetworkTransition() {
        if (!FirewallManager.isEnabled()) return
        if (!FirewallManager.hasNetworkRestrictedPolicies()) return
        val kind = com.v2ray.ang.util.NetworkMeteredUtil.currentKind(applicationContext)
        if (kind == lastNetworkKind) return
        LogUtil.w(AppConfig.TAG, "Firewall: network kind \"$lastNetworkKind\" -> \"$kind\", isRunning=$isRunning")
        lastNetworkKind = kind
        if (isRunning) {
            CoreServiceManager.requestRestart("network kind changed", refresh = false)
        }
    }

    private fun checkNetworkServerTransition() {
        if (!isRunning) return
        if (!MmkvManager.decodeSettingsBool(AppConfig.PREF_AUTO_SWITCH_NETWORK_SERVER, true)) return
        val kind = com.v2ray.ang.util.NetworkMeteredUtil.currentKind(applicationContext)
        if (kind == com.v2ray.ang.util.NetworkMeteredUtil.Kind.UNKNOWN || kind == lastServerNetworkKind) return
        lastServerNetworkKind = kind

        val currentGuid = MmkvManager.getSelectServer().orEmpty()
        val current = CoreServiceManager.currentProfile()
            ?: currentGuid.takeIf { it.isNotEmpty() }?.let { MmkvManager.decodeServerConfig(it) }
            ?: return
        if (com.v2ray.ang.util.NetworkServerTag.isCompatible(current.remarks, kind)) return

        val candidates = MmkvManager.decodeServerList(current.subscriptionId).mapNotNull { guid ->
            MmkvManager.decodeServerConfig(guid)?.let { guid to it }
        }
        val replacement = com.v2ray.ang.util.NetworkServerTag.findReplacementForNetwork(
            currentGuid = currentGuid,
            currentProfile = current,
            candidates = candidates,
            favoriteKeys = com.v2ray.ang.handler.FavoritesManager.all(),
            kind = kind,
        ) ?: return
        LogUtil.i(AppConfig.TAG, "NetworkServerTag: switching to $replacement for $kind")
        MmkvManager.setSelectServer(replacement)
        CoreServiceManager.requestRestart("network server switch ($kind)", refresh = false)
    }

    private val appChanges = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            if (!isRunning || intent.getBooleanExtra(Intent.EXTRA_REPLACING, false)) return
            val name = intent.data?.schemeSpecificPart ?: return
            PackageUidResolver.invalidatePackage(name)
            if (!RoutingDefaults.perAppEnabled() || !RoutingDefaults.bypassApps() ||
                name !in RoutingDefaults.selectedPackages(context) || name in FirewallManager.packagesRequiringTunnel()
            ) return
            // The active Builder only knew about packages installed when it built the interface.
            CoreServiceManager.requestRestart("VPN app installed or removed", refresh = true)
        }
    }

    override fun onCreate() {
        super.onCreate()
        LogUtil.i(AppConfig.TAG, "StartCore-VPN: Service created")
        val policy = StrictMode.ThreadPolicy.Builder().permitAll().build()
        StrictMode.setThreadPolicy(policy)
        CoreServiceManager.serviceControl = SoftReference(this)
        ContextCompat.registerReceiver(this, appChanges, IntentFilter().apply {
            addAction(Intent.ACTION_PACKAGE_ADDED)
            addAction(Intent.ACTION_PACKAGE_REMOVED)
            addDataScheme("package")
        }, ContextCompat.RECEIVER_NOT_EXPORTED)
    }

    override fun onRevoke() {
        LogUtil.w(AppConfig.TAG, "StartCore-VPN: Permission revoked")
        stopAllService()
    }

//    override fun onLowMemory() {
//        stopV2Ray()
//        super.onLowMemory()
//    }

    override fun onDestroy() {
        runCatching { unregisterReceiver(appChanges) }
        super.onDestroy()
        LogUtil.i(AppConfig.TAG, "StartCore-VPN: Service destroyed")

        // Ensure VPN interface is properly closed when the service is destroyed without
        // going through stopAllService() (e.g. when killed unexpectedly). isRunning is
        // set to false at the start of stopAllService(), so this guard prevents a double-close.
        if (isRunning) {
            stopAllService(isForced = false)
            closeInterfaces()
            LogUtil.i(AppConfig.TAG, "StartCore-VPN: VPN interface closed in onDestroy")
        }

        // Only while still the current service: after a switch of run mode the service that took
        // over owns the notification, and removing it would end that one's foreground state.
        if (CoreServiceManager.serviceControl?.get() === this) {
            NotificationManager.cancelNotification()
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        LogUtil.i(AppConfig.TAG, "StartCore-VPN: Service command received")
        synchronized(lock) {
            if (isRunning && CoreServiceManager.isRunning()) {
                // Already connected. A second start — the tile and the app at once, a stop and a
                // start delivered out of order, the system re-sending a start — used to build a
                // new interface under the running core, fail to start a second core next to it,
                // and take the whole VPN down. The notification is posted again only because a
                // start through startForegroundService() has to be answered with one.
                LogUtil.i(AppConfig.TAG, "StartCore-VPN: already running, start command ignored")
                NotificationManager.showNotification(CoreServiceManager.currentProfile())
                return START_STICKY
            }
            NotificationManager.showNotification(null)
            // Before the interface: its addresses and the hev tunnel depend on the core.
            CoreServiceManager.planEngine()
            if (!setupVpnService()) return START_NOT_STICKY
            startService()
        }
        return START_STICKY
        //return super.onStartCommand(intent, flags, startId)
    }

    override fun getService(): Service {
        return this
    }

    override fun startService() {
        val vpnInterface = mInterface
        if (vpnInterface == null) {
            LogUtil.e(AppConfig.TAG, "StartCore-VPN: Interface not initialized")
            return
        }
        if (!CoreServiceManager.startCoreLoop(vpnInterface)) {
            LogUtil.e(AppConfig.TAG, "StartCore-VPN: Failed to start core loop")
            stopAllService()
            return
        }

        // Start LAN sharing if enabled in settings
        RootLanSharing.startClientSharing(this, intoVpnTun = usesRynet())
    }

    override fun stopService() {
        stopAllService(true)
    }

    override fun vpnProtect(socket: Int): Boolean {
        return protect(socket)
    }

    override fun prepareCoreReload(refresh: Boolean): Int {
        synchronized(lock) {
            return prepareVpnCoreReload(isRunning, refresh, ::refreshInterface, { mInterface?.fd }, ::usesHevTun) { e ->
                LogUtil.e(AppConfig.TAG, "StartCore-VPN: new interface could not be prepared", e)
            }
        }
    }

    /** ryNet reads the tun itself; Xray only when the hev tunnel is off. */
    private fun usesRynet() = CoreServiceManager.activeEngine() == CoreEngine.Kind.RYNET

    private fun usesHevTun() = CoreServiceManager.runsHev()

    // Called by name from the ryNet core (librynet.so); see dev.yzewe.rynet.core.Native.

    /** The core's thread ended on its own: its tun loop failed. */
    @Keep
    fun onCoreExit(tid: Int, why: String) {
        CoreServiceManager.onRynetExited(why)
    }

    /** Requests through the server keep failing. */
    @Keep
    fun onServerFailing() {
        LogUtil.w(AppConfig.TAG, "ryNet: the server is failing")
        CoreServiceManager.checkTunnelHealth("server failing")
    }

    @Keep
    fun onKeepAlive(on: Boolean) {
    }

    /**
     * The package a connection comes from, for `process` routing rules. Also feeds the connection
     * journal, as Xray's process finder does: [host] is the name ryNet routes the connection by
     * (its fake-DNS name or the sniffed SNI/Host), null when it has none. The callback carries it
     * through a ShrimpNG patch of ryNet (third_party/README.md).
     */
    @Keep
    fun ownerPackage(tcp: Boolean, src: String, srcPort: Int, dst: String, dstPort: Int, host: String?): String? {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) return null
        return try {
            val uid = connectivity.getConnectionOwnerUid(
                if (tcp) OsConstants.IPPROTO_TCP else OsConstants.IPPROTO_UDP,
                InetSocketAddress(src, srcPort),
                InetSocketAddress(dst, dstPort),
            )
            ConnectionLogRecorder.offer(
                network = if (tcp) "tcp" else "udp",
                srcPort = srcPort,
                destIp = dst,
                destPort = dstPort,
                uid = uid,
                domain = host,
            )
            PackageUidResolver.uidToFirstPackage(applicationContext, uid)
        } catch (_: Exception) {
            null
        }
    }

    override fun onCoreReloaded(refresh: Boolean) {
        synchronized(lock) {
            retiredInterface?.let { closeQuietly(it) }
            retiredInterface = null
        }
    }

    /**
     * Rebuild the interface, and what is bound to it, from the current settings without a gap.
     *
     * The new interface is established while the old one still exists — Android hands the
     * traffic over to the new one — and the old one is closed only once the core has moved off
     * it. If a new interface cannot be built, the current one is kept.
     */
    private fun refreshInterface(): Boolean {
        val fresh = try {
            buildInterface()
        } catch (e: Exception) {
            LogUtil.e(AppConfig.TAG, "StartCore-VPN: Failed to rebuild the interface", e)
            null
        }
        if (fresh == null) {
            LogUtil.w(AppConfig.TAG, "StartCore-VPN: keeping the current interface")
            return false
        }
        // Once establish() succeeds Android has switched to the new interface. Track both FDs
        // before any further operation so the stop path can close them even if a helper fails.
        retiredInterface?.let { closeQuietly(it) }
        retiredInterface = mInterface
        mInterface = fresh
        // A new interface starts with no underlying network; carry the current one over.
        lastUnderlyingNetwork?.let { setUnderlyingNetworks(arrayOf(it)) }
        lastKnownSsid = WifiSsidUtil.currentSsid(applicationContext)

        tun2SocksService?.stopTun2Socks()
        tun2SocksService = null
        runTun2socks()

        // Sharing reads its settings when it starts.
        RootLanSharing.stopClientSharing(this)
        RootLanSharing.startClientSharing(this, intoVpnTun = usesRynet())
        LogUtil.i(AppConfig.TAG, "StartCore-VPN: interface rebuilt")
        return true
    }

    override fun attachBaseContext(newBase: Context?) {
        val context = newBase?.let {
            MyContextWrapper.wrap(newBase, SettingsManager.getLocale())
        }
        super.attachBaseContext(context)
    }

    /**
     * Sets up the VPN service.
     * Prepares the VPN and configures it if preparation is successful.
     */
    private fun setupVpnService(): Boolean {
        val prepare = prepare(this)
        if (prepare != null) {
            LogUtil.e(AppConfig.TAG, "StartCore-VPN: Permission not granted")
            stopSelf()
            return false
        }

        if (configureVpnService() != true) {
            LogUtil.e(AppConfig.TAG, "StartCore-VPN: Configuration failed")
            stopSelf()
            return false
        }

        return try {
            runTun2socks()
            true
        } catch (e: Exception) {
            LogUtil.e(AppConfig.TAG, "StartCore-VPN: Failed to start the tunnel", e)
            MessageUtil.sendMsg2UI(this, AppConfig.MSG_STATE_START_FAILURE, getString(R.string.toast_services_failure))
            stopAllService()
            false
        }
    }

    /**
     * Configures the VPN service.
     * @return True if the VPN service was configured successfully, false otherwise.
     */
    private fun configureVpnService(): Boolean {
        // Close the old interface since the parameters have been changed
        closeInterfaces()

        // Snapshot the current SSID before registering the network callback below, so its first
        // capabilities report doesn't look like a change from "unknown" and trigger a spurious restart.
        lastKnownSsid = WifiSsidUtil.currentSsid(applicationContext)
        lastUnderlyingNetwork = null
        lastCapabilityKey = null
        lastServerNetworkKind = com.v2ray.ang.util.NetworkMeteredUtil.currentKind(applicationContext)
        registerNetworkCallback()

        // Create a new interface using the builder and save the parameters
        try {
            mInterface = buildInterface()!!
            isRunning = true
            return true
        } catch (e: Exception) {
            LogUtil.e(AppConfig.TAG, "Failed to establish VPN interface", e)
            stopAllService()
        }
        return false
    }

    /** Establish an interface from the current settings. The current one, if any, is left alone. */
    private fun buildInterface(): ParcelFileDescriptor? {
        val builder = Builder()

        // Configure network settings (addresses, routing and DNS)
        configureNetworkSettings(builder)

        // Configure app-specific settings (session name and per-app proxy)
        configurePerAppProxy(builder)

        // Configure platform-specific features
        configurePlatformFeatures(builder)

        return builder.establish()
    }

    /**
     * Configures the basic network settings for the VPN.
     * This includes IP addresses, routing rules, and DNS servers.
     *
     * @param builder The VPN Builder to configure
     */
    /**
     * Routes the active WireGuard profile's own private subnets into the tunnel.
     *
     * "Bypass LAN" deliberately keeps RFC1918 out of the VPN, but a WireGuard peer's network lives
     * there, so without this the tunnel carries internet traffic while its own hosts (10.66.66.x
     * and friends) stay unreachable — packets for them go to the physical LAN instead. The
     * official WireGuard client has no conflict here because it simply routes the peer's
     * AllowedIPs; this recovers the same subnets so both settings can hold at once.
     */
    private fun addWireguardPrivateRoutes(builder: Builder) {
        val guid = MmkvManager.getSelectServer() ?: return
        val profile = MmkvManager.decodeServerConfig(guid) ?: return
        if (profile.configType != EConfigType.WIREGUARD) return

        WireguardRoutes.privateRoutesFor(profile.allowedIps, profile.localAddress).forEach { cidr ->
            val parts = cidr.split('/')
            val prefix = parts.getOrNull(1)?.toIntOrNull() ?: return@forEach
            try {
                builder.addRoute(parts[0], prefix)
                LogUtil.i(AppConfig.TAG, "WireGuard: routing $cidr into the tunnel")
            } catch (e: Exception) {
                LogUtil.w(AppConfig.TAG, "WireGuard: skipping unusable route $cidr", e)
            }
        }
    }

    private fun configureNetworkSettings(builder: Builder) {
        val vpnConfig = SettingsManager.getCurrentVpnInterfaceAddressConfig()
        val bypassLan = SettingsManager.routingRulesetsBypassLan()
        // ryNet's TCP/IP stack is built for its own pair of addresses.
        val rynet = usesRynet()

        // Configure IPv4 settings
        builder.setMtu(SettingsManager.getVpnMtu())
        builder.addAddress(if (rynet) RynetCore.TUN_V4 else vpnConfig.ipv4Client, 30)

        // Configure routing rules
        if (bypassLan) {
            AppConfig.ROUTED_IP_LIST.forEach {
                val addr = it.split('/')
                builder.addRoute(addr[0], addr[1].toInt())
            }
            addWireguardPrivateRoutes(builder)
        } else {
            builder.addRoute("0.0.0.0", 0)
        }

        // Configure IPv6 if enabled
        if (MmkvManager.decodeSettingsBool(AppConfig.PREF_IPV6_ENABLED) == true) {
            builder.addAddress(if (rynet) RynetCore.TUN_V6 else vpnConfig.ipv6Client, 126)
            if (bypassLan) {
                builder.addRoute("2000::", 3) // Currently only 1/8 of total IPv6 is in use
                builder.addRoute("fc00::", 18) // Xray-core default FakeIPv6 Pool
            } else {
                builder.addRoute("::", 0)
            }
        }

        // Configure DNS servers
        //if (MmkvManager.decodeSettingsBool(AppConfig.PREF_LOCAL_DNS_ENABLED) == true) {
        //  builder.addDnsServer(PRIVATE_VLAN4_ROUTER)
        //} else {
        // On trusted Wi-Fi, hand out the Wi-Fi's own DHCP DNS (the router) instead of the app's
        // configured DNS — so resolution flows through the router's dnsmasq exactly like with the
        // VPN off, keeping router-side DNS-based policy routing (OpenWrt/podkop) working.
        val dnsServers = if (WifiSsidUtil.isOnTrustedWifi(applicationContext)) {
            WifiSsidUtil.wifiDnsServers(applicationContext).ifEmpty { SettingsManager.getVpnDnsServers() }
        } else {
            SettingsManager.getVpnDnsServers()
        }
        dnsServers.forEach {
            if (Utils.isPureIpAddress(it)) {
                builder.addDnsServer(it)
            }
        }

        //builder.setSession(V2RayServiceManager.getRunningServerName())
    }

    /**
     * Configures platform-specific VPN features for different Android versions.
     *
     * @param builder The VPN Builder to configure
     */
    private fun configurePlatformFeatures(builder: Builder) {
        runCatching {
            initialUnderlyingNetworks(connectivity.activeNetwork)?.let { builder.setUnderlyingNetworks(it) }
        }
        // Android Q (API 29) and above: Configure metering and HTTP proxy
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            builder.setMetered(resolveVpnMetered(MmkvManager.decodeSettingsBool(AppConfig.PREF_VPN_METERED, false)))
            // ryNet keeps no local HTTP port to point the system proxy at.
            if (MmkvManager.decodeSettingsBool(AppConfig.PREF_APPEND_HTTP_PROXY) && !usesRynet()) {
                builder.setHttpProxy(ProxyInfo.buildDirectProxy(LOOPBACK, SettingsManager.getXrayHttpPort()))
            }
        }
    }

    /** Android P (API 28) and above: follow the default network underneath the VPN. */
    private fun registerNetworkCallback() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.P || networkCallbackRegistered) return
        try {
            connectivity.requestNetwork(defaultNetworkRequest, defaultNetworkCallback)
            networkCallbackRegistered = true
        } catch (e: Exception) {
            LogUtil.e(AppConfig.TAG, "StartCore-VPN: Failed to request network", e)
        }
    }

    /**
     * Configures per-app proxy rules for the VPN builder.
     *
     * - If per-app proxy is not enabled, disallow the VPN service's own package.
     * - If no apps are selected, disallow the VPN service's own package.
     * - If bypass mode is enabled, disallow all selected apps (including self).
     * - If proxy mode is enabled, only allow the selected apps (excluding self).
     *
     * @param builder The VPN Builder to configure.
     */
    private fun configurePerAppProxy(builder: Builder) {
        val selfPackageName = BuildConfig.APPLICATION_ID
        val apps = if (RoutingDefaults.perAppEnabled()) RoutingDefaults.selectedPackages(this) else emptySet()
        if (apps.isEmpty()) {
            builder.addDisallowedApplication(selfPackageName)
            return
        }

        val bypassApps = RoutingDefaults.bypassApps()
        val firewallApps = FirewallManager.packagesRequiringTunnel()
        // A package cannot be filtered after Android routes it around the VPN. Preserve the
        // user's saved selection and apply firewall requirements only to this Builder instance.
        val effectiveApps = if (bypassApps) {
            FirewallTunnelSelection.disallowedVpnApps(
                apps, firewallApps, PackageUidResolver.installedUidByPackage(this).keys, selfPackageName,
            )
        } else {
            FirewallTunnelSelection.apply(apps, bypassMode = false, firewallApps) - selfPackageName
        }

        var added = false
        effectiveApps.forEach {
            try {
                if (bypassApps) {
                    builder.addDisallowedApplication(it)
                } else {
                    builder.addAllowedApplication(it)
                }
                added = true
            } catch (e: PackageManager.NameNotFoundException) {
                if (it == selfPackageName) throw e
                // In bypass mode a package may have disappeared since the installed-app snapshot.
                if (!bypassApps) LogUtil.e(AppConfig.TAG, "StartCore-VPN: Failed to configure app", e)
            }
        }
        // With no successful allow-list additions Android would include the VPN app as well.
        if (!added) builder.addDisallowedApplication(selfPackageName)
    }

    /**
     * Runs the tun2socks process.
     * Starts the tun2socks process with the appropriate parameters.
     */
    private fun runTun2socks() {
        if (!usesHevTun()) return
        try {
            tun2SocksService = TProxyService(
                context = applicationContext,
                vpnInterface = checkNotNull(mInterface),
                isRunningProvider = { isRunning },
                restartCallback = { runTun2socks() }
            ).also { it.startTun2Socks() }
        } catch (e: LinkageError) {
            // Treat a missing or incompatible library like any other failed tunnel start.
            throw IllegalStateException("Could not load the HEV tunnel", e)
        }
    }

    private fun closeQuietly(pfd: ParcelFileDescriptor) {
        try {
            pfd.close()
        } catch (e: Exception) {
            LogUtil.w(AppConfig.TAG, "StartCore-VPN: Failed to close an interface", e)
        }
    }

    /** Close the current interface and any one a refresh left behind. */
    private fun closeInterfaces() {
        retiredInterface?.let { closeQuietly(it) }
        retiredInterface = null
        mInterface?.let { closeQuietly(it) }
        mInterface = null
    }

    private fun stopAllService(isForced: Boolean = true) {
//        val configName = defaultDPreference.getPrefString(PREF_CURR_CONFIG_GUID, "")
//        val emptyInfo = VpnNetworkInfo()
//        val info = loadVpnNetworkInfo(configName, emptyInfo)!! + (lastNetworkInfo ?: emptyInfo)
//        saveVpnNetworkInfo(configName, info)
        synchronized(lock) {
            isRunning = false
            lastCapabilityKey = null
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P && networkCallbackRegistered) {
                try {
                    connectivity.unregisterNetworkCallback(defaultNetworkCallback)
                } catch (e: Exception) {
                    LogUtil.w(AppConfig.TAG, "StartCore-VPN: Failed to unregister callback", e)
                }
                networkCallbackRegistered = false
            }

            tun2SocksService?.stopTun2Socks()
            tun2SocksService = null

            CoreServiceManager.stopCoreLoop()

            if (isForced) {
                //stopSelf has to be called ahead of mInterface.close(). otherwise v2ray core cannot be stooped
                //It's strage but true.
                //This can be verified by putting stopself() behind and call stopLoop and startLoop
                //in a row for several times. You will find that later created v2ray core report port in use
                //which means the first v2ray core somehow failed to stop and release the port.
                stopSelf()

                // Add a small delay to allow the async core stop operation to complete
                // before closing the VPN interface, preventing a race condition that can
                // leave the VPN icon in the status bar after stopping the service.
                try {
                    Thread.sleep(100)
                } catch (e: InterruptedException) {
                    LogUtil.w(AppConfig.TAG, "StartCore-VPN: Sleep interrupted", e)
                }

                closeInterfaces()
                LogUtil.i(AppConfig.TAG, "StartCore-VPN: VPN interface closed")
            }

            // Last: hotspot sharing's teardown is a run of iptables calls that takes seconds on
            // a phone, and the app showed the connection up until it was done. Tethered clients
            // meanwhile reach a helper with no core behind it, so they are cut off, not sent out
            // directly. It still blocks this thread, on purpose: the next start of any of this
            // process's services (VPN, root mode) waits for it instead of having its fresh rules
            // removed by a teardown still running.
            RootLanSharing.stopClientSharing(this)
        }
    }
}

internal fun prepareVpnCoreReload(
    running: Boolean,
    refresh: Boolean,
    refreshInterface: () -> Boolean,
    interfaceFd: () -> Int?,
    usesHev: () -> Boolean,
    onFailure: (Exception) -> Unit = {},
): Int {
    if (!running) return -1
    if (refresh) {
        try {
            if (!refreshInterface()) return ServiceControl.RELOAD_INTERFACE_FAILED
        } catch (e: Exception) {
            onFailure(e)
            return ServiceControl.RELOAD_INTERFACE_BROKEN
        }
    }
    val fd = interfaceFd() ?: return -1
    return if (usesHev()) 0 else fd
}

internal data class UnderlyingCapabilityKey(
    val networkHandle: Long,
    val notMetered: Boolean,
    val tempNotMetered: Boolean,
    val validated: Boolean,
    val notRoaming: Boolean,
    val wifi: Boolean,
    val cellular: Boolean,
    val ethernet: Boolean,
    val bluetooth: Boolean,
)

internal fun capabilityKey(network: Network, caps: NetworkCapabilities): UnderlyingCapabilityKey =
    UnderlyingCapabilityKey(
        networkHandle = network.networkHandle,
        notMetered = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED),
        tempNotMetered = Build.VERSION.SDK_INT >= Build.VERSION_CODES.R &&
            caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_TEMPORARILY_NOT_METERED),
        validated = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED),
        notRoaming = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_ROAMING),
        wifi = caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI),
        cellular = caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR),
        ethernet = caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET),
        bluetooth = caps.hasTransport(NetworkCapabilities.TRANSPORT_BLUETOOTH),
    )
internal fun initialUnderlyingNetworks(activeNetwork: Network?): Array<Network>? =
    activeNetwork?.let { arrayOf(it) }

internal fun resolveVpnMetered(forceMetered: Boolean): Boolean = forceMetered
