package com.v2ray.ang.service

import android.app.Service
import androidx.annotation.Keep
import com.v2ray.ang.AppConfig
import com.v2ray.ang.core.CoreServiceManager
import com.v2ray.ang.util.LogUtil

/**
 * What the ryNet core calls by name on the service it is started with (see
 * dev.yzewe.rynet.core.Native), for the services that are not a VpnService: root mode and
 * proxy-only mode. CoreVpnService has its own.
 *
 * Here no socket needs protecting: root mode's marking leaves this app's own traffic out of its
 * tun, and proxy-only mode has no tunnel. Nor is there an owner to name: Android tells a
 * connection's app only to the active VPN, so `process` rules and the connection log get none.
 */
abstract class RynetHostService : Service() {

    @Keep
    fun protect(fd: Int): Boolean = true

    /** The core's thread ended on its own: its tun or listener failed. */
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

    @Keep
    fun ownerPackage(tcp: Boolean, src: String, srcPort: Int, dst: String, dstPort: Int, host: String?): String? = null
}
