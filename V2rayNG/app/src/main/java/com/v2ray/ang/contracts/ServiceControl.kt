package com.v2ray.ang.contracts

import android.app.Service

interface ServiceControl {
    companion object {
        const val RELOAD_INTERFACE_FAILED = -2
        const val RELOAD_INTERFACE_BROKEN = -3
    }

    /**
     * Gets the service instance.
     * @return The service instance.
     */
    fun getService(): Service

    /**
     * Starts the service.
     */
    fun startService()

    /**
     * Stops the service.
     */
    fun stopService()

    /**
     * Protects the VPN socket.
     * @param socket The socket to protect.
     * @return True if the socket is protected, false otherwise.
     */
    fun vpnProtect(socket: Int): Boolean

    /**
     * Get ready for the core to be replaced while the service keeps running, and say which tun
     * descriptor the new core should read.
     *
     * Called off the main thread, before the old core is stopped.
     *
     * @param refresh also rebuild what was derived from the settings when the connection came up
     *   (the VPN interface, the tunnel helper, the root rules), because the user changed them.
     *   Without it everything the service owns stays exactly as it is.
     * @return the tun fd for the new core, 0 when the core reads no tun, or -1 when the service is
     *   no longer running. [RELOAD_INTERFACE_FAILED] means the old interface was kept and must
     *   not be used by the new core. [RELOAD_INTERFACE_BROKEN] means the interface changed but
     *   could not be made usable; the VPN must stop rather than report a working connection.
     */
    fun prepareCoreReload(refresh: Boolean): Int = 0

    /**
     * The new core is up. Called off the main thread.
     *
     * @param refresh as passed to [prepareCoreReload].
     */
    fun onCoreReloaded(refresh: Boolean) {}
}
