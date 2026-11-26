package com.v2ray.ang.core

import com.v2ray.ang.AppConfig
import com.v2ray.ang.dto.entities.ProfileItem
import com.v2ray.ang.enums.EConfigType
import com.v2ray.ang.handler.FirewallManager
import com.v2ray.ang.handler.MmkvManager
import com.v2ray.ang.handler.SettingsManager
import com.v2ray.ang.util.LogUtil

/**
 * Which core a connection runs on. ryNet unless the user picked Xray in the settings, or the
 * connection needs something only Xray has:
 *
 * - proxy-only and root modes: ryNet's local proxy has no UDP and no login;
 * - WireGuard and Hysteria 1, which ryNet does not speak;
 * - the browser dialer, the firewall, the connection log and hotspot sharing, all built on
 *   Xray's process callback or its SOCKS inbound.
 *
 * A config ryNet turns down, or a ryNet start that fails, moves that server to Xray for the
 * rest of the process's life ([reject]) rather than failing the connection.
 */
object CoreEngine {
    enum class Kind { XRAY, RYNET }

    @Volatile
    private var rejected: Pair<String, String>? = null

    fun preferred(): Kind =
        when (MmkvManager.decodeSettingsString(AppConfig.PREF_CORE_ENGINE, AppConfig.CORE_ENGINE_RYNET)) {
            AppConfig.CORE_ENGINE_XRAY -> Kind.XRAY
            else -> Kind.RYNET
        }

    /** The core for [profile] ([guid]) in a VPN service, judged before its config is built. */
    fun plan(guid: String?, profile: ProfileItem?): Kind {
        if (preferred() == Kind.XRAY || guid == null || profile == null) return Kind.XRAY
        // Warning level, as the other connection-shaping decisions are: it is what a user's log
        // has to show when a connection does not behave like the setting says.
        val reason = xrayReason(guid, profile)
        if (reason == null) {
            LogUtil.w(AppConfig.TAG, "Core: ryNet for '${profile.remarks}'")
            return Kind.RYNET
        }
        LogUtil.w(AppConfig.TAG, "Core: Xray for '${profile.remarks}': $reason")
        return Kind.XRAY
    }

    /** ryNet turned [guid] down: keep it on Xray from now on. */
    fun reject(guid: String?, reason: String) {
        LogUtil.w(AppConfig.TAG, "Core: ryNet cannot run this server, using Xray: $reason")
        if (guid != null) rejected = guid to reason
    }

    private fun xrayReason(guid: String, profile: ProfileItem): String? = when {
        SettingsManager.isRootMode() -> "root mode"
        !SettingsManager.isVpnMode() -> "proxy-only mode"
        profile.configType == EConfigType.WIREGUARD -> "WireGuard"
        profile.configType == EConfigType.HYSTERIA -> "Hysteria 1"
        !profile.browserDialerMode.isNullOrEmpty() -> "browser dialer"
        SettingsManager.isFirewallEffective() -> "firewall"
        FirewallManager.isLogEnabled() -> "connection log"
        MmkvManager.decodeSettingsBool(AppConfig.PREF_ROOT_LAN_SHARING) -> "hotspot sharing"
        rejected?.first == guid -> "turned down earlier: ${rejected?.second}"
        !RynetCore.isAvailable -> "no ryNet library for this device"
        else -> null
    }
}
