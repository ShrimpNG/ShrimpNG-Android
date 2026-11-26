package com.v2ray.ang.root

import android.content.Context
import android.net.LocalServerSocket
import android.net.LocalSocket
import android.net.LocalSocketAddress
import android.os.ParcelFileDescriptor
import android.system.Os
import com.v2ray.ang.AppConfig
import com.v2ray.ang.util.LogUtil
import java.io.File
import java.io.FileDescriptor
import java.util.UUID
import java.util.concurrent.atomic.AtomicReference

/**
 * The tun of root mode when the connection runs on ryNet, which reads a tun itself rather than
 * taking connections on a local SOCKS port the way Xray does behind hev.
 *
 * The app may not open /dev/tun; it may only use a tun it is handed, as a VpnService is. A root
 * helper (libshrimptun.so, built from shrimptun/shrimptun.c) creates the interface [NAME] and
 * passes its descriptor over an abstract unix socket. The interface is not persistent: it lives
 * while a copy of the descriptor is open, so closing the one [open] returns after the core has
 * stopped (the core closes its own) removes it, its addresses and routes.
 *
 * Its addresses, routes and the marking of the device's traffic into it are set up like hev's
 * (RootProxyManager), once the core runs on it.
 */
object RootTun {
    const val NAME = AppConfig.ROOT_RYNET_TUN_NAME

    private const val HANDOVER_WAIT_MS = 6000L

    /** A new tun interface [NAME], or null with the reason logged. */
    fun open(context: Context): ParcelFileDescriptor? {
        val helper = File(context.applicationInfo.nativeLibraryDir, AppConfig.ROOT_TUN_HELPER_BIN)
        if (!helper.exists()) {
            LogUtil.e(AppConfig.TAG, "RootTun: helper missing at ${helper.absolutePath}")
            return null
        }
        val socketName = "shrimpng-tun-${UUID.randomUUID()}"
        val server = try {
            LocalServerSocket(socketName)
        } catch (e: Exception) {
            LogUtil.e(AppConfig.TAG, "RootTun: cannot listen for the helper", e)
            return null
        }
        val received = AtomicReference<ParcelFileDescriptor?>()
        val receiver = Thread({ receive(server, received) }, "root-tun")
        receiver.start()
        val result = RootShell.exec("'${helper.absolutePath}' $NAME $socketName")
        if (receiver.isAlive) {
            // The helper never connected (it failed first): wake accept(), which a close() does
            // not do on Android, with a connection of our own that receive() turns away.
            runCatching { LocalSocket().use { it.connect(LocalSocketAddress(socketName)) } }
        }
        receiver.join(HANDOVER_WAIT_MS)
        runCatching { server.close() }
        val tun = received.get()
        if (tun == null || !result.success) {
            LogUtil.e(AppConfig.TAG, "RootTun: no tun from the helper (exit ${result.code}): ${result.output.trim()}")
            tun?.let { runCatching { it.close() } }
            return null
        }
        LogUtil.i(AppConfig.TAG, "RootTun: $NAME created")
        return tun
    }

    /**
     * Take one descriptor from the helper. Only from root: anything on the device can connect to
     * an abstract socket, and a descriptor from elsewhere must not become the core's tun.
     */
    private fun receive(server: LocalServerSocket, into: AtomicReference<ParcelFileDescriptor?>) {
        try {
            server.accept().use { socket ->
                val uid = socket.peerCredentials.uid
                if (uid != 0) {
                    LogUtil.w(AppConfig.TAG, "RootTun: refused a connection from uid $uid")
                    return
                }
                if (socket.inputStream.read() < 0) return
                val fds: Array<FileDescriptor> = socket.ancillaryFileDescriptors ?: return
                try {
                    fds.firstOrNull()?.let { into.set(ParcelFileDescriptor.dup(it)) }
                } finally {
                    fds.forEach { runCatching { Os.close(it) } }
                }
                if (into.get() != null) socket.outputStream.write('K'.code)
            }
        } catch (e: Exception) {
            LogUtil.w(AppConfig.TAG, "RootTun: handover failed: ${e.message}")
        }
    }
}
