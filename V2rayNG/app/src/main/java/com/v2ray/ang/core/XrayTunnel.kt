package com.v2ray.ang.core

import android.os.Build
import com.v2ray.ang.AppConfig
import com.v2ray.ang.dto.entities.RulesetItem
import com.v2ray.ang.handler.MmkvManager
import com.v2ray.ang.handler.SettingsManager

/** A snapshot used for both the config and the VPN interface that carries it. */
data class XrayTunnel(
    val engine: CoreEngine.Kind,
    val configUsesHev: Boolean,
    val nativeInbound: Boolean,
    val processForm: RuleProcess.Form,
    val preserveDestination: Boolean,
) {
    val runsHev get() = engine == CoreEngine.Kind.XRAY && configUsesHev

    companion object {
        internal fun useHev(preferred: Boolean, ownerCapableVpn: Boolean, expert: Boolean, rules: List<RulesetItem>): Boolean =
            preferred && !(ownerCapableVpn && expert && rules.any { rule -> rule.enabled && rule.process.orEmpty().any { it.isNotBlank() } })

        fun selected(preferred: Boolean = SettingsManager.isUsingHevTun()): XrayTunnel {
            val guid = MmkvManager.getSelectServer()
            return plan(CoreEngine.plan(guid, guid?.let { MmkvManager.decodeServerConfig(it) }), preferred)
        }

        fun plan(engine: CoreEngine.Kind, preferred: Boolean = SettingsManager.isUsingHevTun()): XrayTunnel {
            val root = SettingsManager.isRootMode()
            val vpn = SettingsManager.isVpnMode() && !root
            val supported = Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q
            val eligible = supported && vpn && engine == CoreEngine.Kind.XRAY
            val expert = eligible && MmkvManager.decodeSettingsString(AppConfig.PREF_ROUTING_UI_MODE) == AppConfig.ROUTING_UI_MODE_EXPERT
            val rules = if (expert) MmkvManager.decodeRoutingRulesets().orEmpty() else emptyList()
            val needsOwner = !useHev(true, eligible, expert, rules)
            val hev = preferred && !needsOwner
            val form = when {
                !supported -> RuleProcess.Form.UNAVAILABLE
                engine == CoreEngine.Kind.RYNET && (vpn || root) -> RuleProcess.Form.NAMES
                vpn && !hev -> RuleProcess.Form.UIDS
                else -> RuleProcess.Form.UNAVAILABLE
            }
            return XrayTunnel(engine, hev, vpn && !hev, form, needsOwner)
        }
    }
}
