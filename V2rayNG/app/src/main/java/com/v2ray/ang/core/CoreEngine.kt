package com.v2ray.ang.core

import com.v2ray.ang.AppConfig
import com.v2ray.ang.dto.entities.ProfileItem
import com.v2ray.ang.enums.EConfigType
import com.v2ray.ang.handler.MmkvManager
import com.v2ray.ang.handler.SettingsManager
import com.v2ray.ang.root.RootFirewall
import com.v2ray.ang.util.LogUtil

/**
 * Which core a connection runs on, in every mode: VPN, root and proxy-only. ryNet unless the user
 * picked Xray in the settings, or the connection needs something only Xray has:
 *
 * - WireGuard and Hysteria 1, which ryNet does not speak;
 * - the browser dialer;
 * - in root mode, a firewall that tells apps apart ([configReason]).
 *
 * The firewall and the connection log run on either: ryNet asks for the owner of a connection
 * itself and hands over its host too (CoreVpnService.ownerPackage). Hotspot sharing routes the
 * tethered clients straight into ryNet's tun instead of into Xray's SOCKS inbound
 * (RootProxyManager.startClientSharing).
 *
 * A config ryNet turns down, or a ryNet start that fails, moves that server to Xray for the
 * rest of the process's life ([reject]) rather than failing the connection.
 */
object CoreEngine {
    enum class Kind { XRAY, RYNET }

    const val RYNET_NAME = "ryNet"
    const val XRAY_NAME = "Xray"

    @Volatile
    private var rejected: Pair<String, String>? = null

    fun preferred(): Kind =
        when (MmkvManager.decodeSettingsString(AppConfig.PREF_CORE_ENGINE, AppConfig.CORE_ENGINE_RYNET)) {
            AppConfig.CORE_ENGINE_XRAY -> Kind.XRAY
            else -> Kind.RYNET
        }

    /** The core for [profile] ([guid]), judged before its config is built. */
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

    /**
     * What the built config asks of the core that only Xray has, or null. Judged once the config
     * exists, since that is when root mode's firewall makes its plan: apps it must tell apart by
     * name (per-app domain rules, isolated apps beside trusted domains, everyone while the
     * connection log is on) reach the core on per-app inbound ports, and ryNet has no inbounds.
     */
    fun configReason(): String? =
        if (SettingsManager.isRootMode() && RootFirewall.currentPlan()?.portByUid?.isNotEmpty() == true) {
            "root-mode firewall tells apps apart (per-app domain rules or the connection log)"
        } else {
            null
        }

    /** ryNet turned [guid] down: keep it on Xray from now on. */
    fun reject(guid: String?, reason: String) {
        LogUtil.w(AppConfig.TAG, "Core: ryNet cannot run this server, using Xray: $reason")
        if (guid != null) rejected = guid to reason
    }

    private fun xrayReason(guid: String, profile: ProfileItem): String? = when {
        profile.configType == EConfigType.WIREGUARD -> "WireGuard"
        profile.configType == EConfigType.HYSTERIA -> "Hysteria 1"
        !profile.browserDialerMode.isNullOrEmpty() -> "browser dialer"
        rejected?.first == guid -> "turned down earlier: ${rejected?.second}"
        !RynetCore.isAvailable -> "no ryNet library for this device"
        else -> null
    }
}
