package com.v2ray.ang.service

import android.content.Context
import android.os.ParcelFileDescriptor
import com.v2ray.ang.AppConfig
import com.v2ray.ang.contracts.Tun2SocksControl
import com.v2ray.ang.handler.LogLevel
import com.v2ray.ang.handler.MmkvManager
import com.v2ray.ang.handler.SettingsManager
import com.v2ray.ang.util.LogUtil
import java.io.File

internal fun buildHevTunnelYaml(
    mtu: Int,
    ipv4Client: String,
    ipv6Client: String?,
    socksPort: Int,
    socksUsername: String?,
    socksPassword: String?,
    tcpTimeoutSec: Int,
    udpTimeoutSec: Int,
    hevLevel: String?,
): String {
    val escapedSocksUsername = socksUsername?.replace("'", "''")
    val escapedSocksPassword = socksPassword?.replace("'", "''")
    return buildString {
        appendLine("tunnel:")
        appendLine("  mtu: $mtu")
        appendLine("  ipv4: $ipv4Client")
        if (!ipv6Client.isNullOrBlank()) {
            appendLine("  ipv6: '$ipv6Client'")
        }
        appendLine("socks5:")
        appendLine("  port: $socksPort")
        appendLine("  address: ${AppConfig.LOOPBACK}")
        appendLine("  udp: 'udp'")
        if (escapedSocksUsername != null && escapedSocksPassword != null) {
            appendLine("  username: '$escapedSocksUsername'")
            appendLine("  password: '$escapedSocksPassword'")
        }
        appendLine("misc:")
        appendLine("  tcp-buffer-size: 65536")
        appendLine("  tcp-read-write-timeout: ${tcpTimeoutSec * 1000}")
        appendLine("  udp-read-write-timeout: ${udpTimeoutSec * 1000}")
        appendLine("  log-level: ${hevLevel ?: "error"}")
        if (hevLevel == null) appendLine("  log-file: /dev/null")
    }
}

/**
 * Manages the tun2socks process that handles VPN traffic
 */
class TProxyService(
    private val context: Context,
    private val vpnInterface: ParcelFileDescriptor,
    private val isRunningProvider: () -> Boolean,
    private val restartCallback: () -> Unit
) : Tun2SocksControl {
    companion object {
        @JvmStatic
        @Suppress("FunctionName")
        private external fun TProxyStartService(configPath: String, fd: Int): Int

        @JvmStatic
        @Suppress("FunctionName")
        private external fun TProxyStopService()

        @JvmStatic
        @Suppress("FunctionName")
        private external fun TProxyGetStats(): LongArray?

        init {
            System.loadLibrary("hev-socks5-tunnel")
        }
    }

    /**
     * Starts the tun2socks process with the appropriate parameters.
     */
    override fun startTun2Socks() {
        val configFile = File(context.filesDir, "hev-socks5-tunnel.yaml").apply {
            writeText(buildConfig())
        }
        val result = TProxyStartService(configFile.absolutePath, vpnInterface.fd)
        check(result == 0) { "HEV tunnel startup failed ($result)" }
    }

    private fun buildConfig(): String {
        val vpnConfig = SettingsManager.getCurrentVpnInterfaceAddressConfig()
        val ipv6Client = if (MmkvManager.decodeSettingsBool(AppConfig.PREF_IPV6_ENABLED)) vpnConfig.ipv6Client else null
        val timeoutSetting = MmkvManager.decodeSettingsString(AppConfig.PREF_HEV_TUNNEL_RW_TIMEOUT) ?: AppConfig.HEVTUN_RW_TIMEOUT
        val parts = timeoutSetting.split(",")
            .map { it.trim() }
            .filter { it.isNotEmpty() }
        val tcpTimeout = parts.getOrNull(0)?.toIntOrNull() ?: 300
        val udpTimeout = parts.getOrNull(1)?.toIntOrNull() ?: 60
        return buildHevTunnelYaml(
            mtu = SettingsManager.getVpnMtu(),
            ipv4Client = vpnConfig.ipv4Client,
            ipv6Client = ipv6Client,
            socksPort = SettingsManager.getSocksPort(),
            socksUsername = SettingsManager.getSocksUsername(),
            socksPassword = SettingsManager.getSocksPassword(),
            tcpTimeoutSec = tcpTimeout,
            udpTimeoutSec = udpTimeout,
            hevLevel = LogLevel.hevTunnelLevel(),
        )
    }

    /**
     * Stops the tun2socks process
     */
    override fun stopTun2Socks() {
        try {
            LogUtil.i(AppConfig.TAG, "TProxyStopService...")
            TProxyStopService()
        } catch (e: Exception) {
            LogUtil.e(AppConfig.TAG, "Failed to stop hev-socks5-tunnel", e)
        }
    }
}
