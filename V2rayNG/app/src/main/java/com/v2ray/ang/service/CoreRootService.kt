package com.v2ray.ang.service

import android.app.Service
import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.ParcelFileDescriptor
import com.v2ray.ang.AppConfig
import com.v2ray.ang.contracts.ServiceControl
import com.v2ray.ang.core.CoreEngine
import com.v2ray.ang.core.CoreServiceManager
import com.v2ray.ang.handler.FirewallManager
import com.v2ray.ang.handler.NotificationManager
import com.v2ray.ang.handler.SettingsManager
import com.v2ray.ang.root.RootFirewall
import com.v2ray.ang.root.RootProxyManager
import com.v2ray.ang.root.RootTun
import com.v2ray.ang.util.LogUtil
import com.v2ray.ang.util.MyContextWrapper
import com.v2ray.ang.util.NetworkMeteredUtil
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import java.lang.ref.SoftReference

/**
 * Foreground service for the root (system-wide) run modes. Unlike [CoreVpnService] it
 * does not use Android VpnService — traffic is routed by iptables instead
 * (see [RootProxyManager]).
 *
 * The in-process core is started first (so its listener is up and the foreground
 * notification is posted promptly), then the root routing rules are installed off the
 * main thread. On teardown the rules are removed before the core stops.
 *
 * On ryNet there is no listener: the core reads a tun of its own, which a root helper makes
 * ([RootTun]) when the core is about to start on it, and which this service keeps open across
 * reloads on the same core. The rules then point at that tun instead of hev's.
 */
class CoreRootService : RynetHostService(), ServiceControl {

    private var setupJob: Job? = null

    /** The core and the rules belong to this instance and have not been torn down yet. */
    @Volatile
    private var active = false
    private var acceptingTun = false

    /** Guards [active] and [setupJob]: the start and stop run on the main thread, a reload on its own. */
    private val lock = Any()
    private val mainHandler = Handler(Looper.getMainLooper())

    /** ryNet's tun while the core runs on it; the core holds a copy of its own. */
    private var rynetTun: ParcelFileDescriptor? = null

    private fun usesRynet() = CoreServiceManager.activeEngine() == CoreEngine.Kind.RYNET

    /** The fd of ryNet's tun, made on first use; -1 when the helper could not make one or service is tearing down. */
    fun rynetTunFd(): Int = synchronized(lock) {
        if (!acceptingTun) return -1
        rynetTun?.let { return it.fd }
        val tun = RootTun.open(this) ?: return -1
        rynetTun = tun
        tun.fd
    }

    /**
     * Let go of ryNet's tun: once the core has let go of its copy too, the interface and its
     * routes are gone. Done when the core is no longer ryNet, so hev's tunnel is the only one.
     */
    private fun closeRynetTun() = synchronized(lock) {
        rynetTun?.let { runCatching { it.close() } }
        rynetTun = null
    }

    override fun onCreate() {
        super.onCreate()
        LogUtil.i(AppConfig.TAG, "StartCore-Root: Service created")
        CoreServiceManager.serviceControl = SoftReference(this)
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        LogUtil.i(AppConfig.TAG, "StartCore-Root: command received")

        synchronized(lock) {
            if (active && CoreServiceManager.isRunning()) {
                // Already connected: a second start used to fail to start a second core and stop
                // the service, rules and all. The notification is posted again only because a
                // start through startForegroundService() has to be answered with one.
                LogUtil.i(AppConfig.TAG, "StartCore-Root: already running, start command ignored")
                NotificationManager.showNotification(CoreServiceManager.currentProfile())
                return START_STICKY
            }

            // Start the in-process core first (this also posts the foreground notification),
            // then install the root routing off the main thread.
            acceptingTun = true
            if (!CoreServiceManager.startCoreLoop(null)) {
                LogUtil.e(AppConfig.TAG, "StartCore-Root: core failed to start")
                // Rules left over from a run that died with them installed would cut the device
                // off; nothing else of this start exists yet but what the failed start registered.
                acceptingTun = false
                RootProxyManager.stop(this)
                RootFirewall.clear()
                CoreServiceManager.stopCoreLoop()
                closeRynetTun()
                stopSelf()
                return START_NOT_STICKY
            }
            active = true
            installRules()
            watchNetwork(true)
        }

        return START_STICKY
    }

    /** Install the routing off the main thread; it can take seconds (it waits for the tun). */
    private fun installRules() {
        val rynet = usesRynet()
        if (!rynet) closeRynetTun()
        setupJob = CoroutineScope(Dispatchers.IO).launch {
            if (!RootProxyManager.start(this@CoreRootService, rynet)) {
                LogUtil.e(AppConfig.TAG, "StartCore-Root: failed to start root mode, stopping")
                // Posted: stopping waits for this very job to finish.
                mainHandler.post { stopService() }
            }
        }
    }

    override fun onDestroy() {
        super.onDestroy()
        teardown()
    }

    /**
     * Remove the routing and stop the core. Done when the stop is asked for, not left to
     * [onDestroy]: that runs only after whatever called [stopService] has returned, so a restart
     * that stopped and then started again found the old core still running, skipped the start,
     * and the teardown arriving afterwards left the device with no connection at all.
     */
    private fun teardown() {
        synchronized(lock) {
            if (!active) return
            active = false
            acceptingTun = false
            // Wait for any in-flight async setup to finish before tearing down. The rules are
            // installed off the main thread and can take seconds (the setup script waits for the
            // tun to appear); if a stop arrives during that window, teardown would run first and
            // the setup would then re-install the rules + tun pointing at a now-dead core,
            // blackholing all traffic until the next start/stop cycle clears it.
            runBlocking { setupJob?.cancelAndJoin() }
            setupJob = null
            // Remove routing rules BEFORE stopping the core so traffic is never redirected
            // to a dead listener. Synchronous on purpose — leaving rules behind breaks the net.
            watchNetwork(false)
            RootProxyManager.stop(this)
            RootFirewall.clear()
            CoreServiceManager.stopCoreLoop()
            closeRynetTun()
        }
    }

    override fun getService(): Service = this

    override fun startService() {
        // do nothing
    }

    override fun stopService() {
        teardown()
        stopSelf()
    }

    override fun prepareCoreReload(refresh: Boolean): Int = if (active) 0 else -1

    /**
     * The rules stay as they are across a plain reload: the tunnel helper reconnects to the same
     * local port on its own. Only the firewall's chains are redone, since the config they go with
     * was rebuilt — the network may have changed kind, apps may have moved. A refresh hands
     * everything to [RootProxyManager.start], since the settings it is built from — apps, IPv6,
     * sharing, the port — may have changed; it replaces the tunnel only if they did.
     */
    override fun onCoreReloaded(refresh: Boolean) {
        if (!refresh) {
            if (active && RootFirewall.active) RootFirewall.reinstall(this)
            return
        }
        synchronized(lock) {
            if (!active) return
            runBlocking { setupJob?.cancelAndJoin() }
            setupJob = null
            // A move between the cores comes here too: the old one has stopped by now.
            val rynet = usesRynet()
            if (!rynet) closeRynetTun()
            if (!RootProxyManager.start(this, rynet)) {
                LogUtil.e(AppConfig.TAG, "StartCore-Root: rules could not be reinstalled, stopping")
                mainHandler.post { stopService() }
            }
        }
    }

    /**
     * Wi-Fi-only and mobile-only apps are judged by the network in use when the rules were made,
     * so a switch between the two needs them made again — and the core's own rules for the apps
     * it sees, hence a reload rather than just the chains.
     */
    private val networkCallback = object : ConnectivityManager.NetworkCallback() {
        override fun onCapabilitiesChanged(network: Network, networkCapabilities: NetworkCapabilities) = checkNetworkKind()
        override fun onLost(network: Network) = checkNetworkKind()
    }

    @Volatile
    private var lastNetworkKind: NetworkMeteredUtil.Kind? = null

    private fun checkNetworkKind() {
        val kind = NetworkMeteredUtil.currentKind(applicationContext)
        if (kind == lastNetworkKind) return
        lastNetworkKind = kind
        if (!active || !RootFirewall.active || !FirewallManager.hasNetworkRestrictedPolicies()) return
        LogUtil.i(AppConfig.TAG, "StartCore-Root: network is now $kind, redoing the firewall")
        CoreServiceManager.requestRestart("network kind changed", refresh = false)
    }

    private fun watchNetwork(watch: Boolean) {
        val cm = getSystemService(ConnectivityManager::class.java) ?: return
        try {
            if (watch) {
                lastNetworkKind = NetworkMeteredUtil.currentKind(applicationContext)
                cm.registerDefaultNetworkCallback(networkCallback)
            } else {
                cm.unregisterNetworkCallback(networkCallback)
            }
        } catch (e: Exception) {
            // Unregistering one that was never registered, or a platform refusing the callback:
            // either way the firewall just does not follow network changes.
            LogUtil.w(AppConfig.TAG, "StartCore-Root: network callback: ${e.message}")
        }
    }

    override fun vpnProtect(socket: Int): Boolean = true

    override fun onBind(intent: Intent?): IBinder? = null

    override fun attachBaseContext(newBase: Context?) {
        val context = newBase?.let {
            MyContextWrapper.wrap(newBase, SettingsManager.getLocale())
        }
        super.attachBaseContext(context)
    }
}
