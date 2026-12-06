package com.v2ray.ang.root

import android.content.Context
import com.v2ray.ang.AppConfig
import com.v2ray.ang.handler.MmkvManager
import com.v2ray.ang.util.LogUtil
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking


object RootLanSharing {

    private val lock = Any()
    private var lanSharingStarted = false
    private var lanShareJob: Job? = null

    /**
     * Optional root feature: share the proxy with tethered LAN/USB clients while the
     * device itself stays on the VpnService. Runs a dedicated client hev-socks5-tunnel
     * off the main thread so the su calls don't block service startup.
     * The cheap, usually-false preference is checked first so the common path
     * short-circuits before touching root state.
     *
     * Root is probed inside that job rather than read from [RootManager.cachedRoot]. The cache
     * belongs to one process, and this runs in the VPN service's, where nothing else asks for
     * root in VPN mode — the settings screen probes in the UI process, the start path only for
     * root mode. Gated on the cache, sharing in VPN mode never started at all.
     *
     * @param intoVpnTun the connection runs on ryNet: route the clients into the VPN's own
     *   interface (RootProxyManager.startClientSharing).
     */
    fun startClientSharing(context: Context, intoVpnTun: Boolean = false): Boolean {
        if (!MmkvManager.decodeSettingsBool(AppConfig.PREF_ROOT_LAN_SHARING)) return true
        synchronized(lock) {
            if (lanShareJob?.isActive == true || lanSharingStarted) return false
            lanSharingStarted = true
            lanShareJob = CoroutineScope(Dispatchers.IO).launch {
                var installed = false
                try {
                    // A "no" is asked again rather than trusted: the first su of a process can time out
                    // on the root manager's consent prompt, and a cached refusal would then outlive it.
                    if (!RootManager.cachedRoot() && !RootManager.isRootAvailable(forceRefresh = true)) {
                        LogUtil.w(AppConfig.TAG, "RootLanSharing: hotspot sharing is on, but there is no root access")
                        return@launch
                    }
                    if (!isActive) return@launch
                    installed = RootProxyManager.startClientSharing(context, intoVpnTun)
                } finally {
                    synchronized(lock) {
                        lanShareJob = null
                        if (!installed) lanSharingStarted = false
                    }
                }
            }
        }

        return true
    }

    /**
     * Remove LAN/tethering sharing rules + helper before stopping the core. Wait for the
     * async setup to finish first, otherwise a stop during setup tears down before the
     * rules are installed and they leak (orphan FORWARD/policy-routing rules + client tun).
     */
    fun stopClientSharing(context: Context) {
        val job = synchronized(lock) {
            if (!lanSharingStarted && lanShareJob == null) return
            lanSharingStarted = false
            lanShareJob.also { lanShareJob = null }
        }
        runBlocking { job?.cancelAndJoin() }
        // Without root nothing was installed, and the teardown would only spawn a su that fails.
        if (RootManager.cachedRoot()) {
            RootProxyManager.stop(context)
        }
    }
}
