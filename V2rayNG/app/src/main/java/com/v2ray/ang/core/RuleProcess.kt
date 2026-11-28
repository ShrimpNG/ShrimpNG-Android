package com.v2ray.ang.core

import android.content.Context
import android.os.Build
import com.v2ray.ang.dto.entities.RulesetItem
import com.v2ray.ang.handler.MmkvManager
import com.v2ray.ang.handler.SettingsManager
import com.v2ray.ang.util.PackageUidResolver

/**
 * What an Expert rule's app list can actually do on the core that will run.
 *
 * Dropping the whole rule when apps cannot be matched also threw away its domains and ports,
 * so a rule that named one app and a site never matched the site. A process-only rule is still
 * left out: clearing `process` on a rule with nothing else would make it match every connection.
 */
object RuleProcess {

    enum class Form { NAMES, UIDS, UNAVAILABLE }

    enum class SkipWhy { NONE, TUNNEL, PROXY_ONLY, OLD_ANDROID }

    data class Outcome(
        val emitRule: Boolean,
        val processValues: List<String>?,
        val inactive: Boolean,
        val appsSkipped: Boolean,
        val missing: List<String>,
    )

    fun outcome(
        packages: List<String>,
        otherMatchers: Boolean,
        form: Form,
        installed: List<String>,
        uids: List<String>,
    ): Outcome {
        if (packages.isEmpty()) {
            return Outcome(otherMatchers, null, !otherMatchers, false, emptyList())
        }
        val missing = packages.filter { it !in installed }
        if (form == Form.UNAVAILABLE) {
            return Outcome(otherMatchers, null, !otherMatchers, true, missing)
        }
        val values = if (form == Form.NAMES) installed else uids
        if (values.isEmpty()) {
            return Outcome(otherMatchers, null, !otherMatchers, false, missing.ifEmpty { packages })
        }
        return Outcome(true, values, false, false, missing)
    }

    /** Package names on ryNet (it does not use the fast tunnel). UIDs on Xray's own tun. */
    fun form(): Form {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) return Form.UNAVAILABLE
        val guid = MmkvManager.getSelectServer()
        val profile = guid?.let { MmkvManager.decodeServerConfig(it) }
        val rynet = CoreEngine.plan(guid, profile) == CoreEngine.Kind.RYNET
        if (rynet && (SettingsManager.isVpnMode() || SettingsManager.isRootMode())) return Form.NAMES
        if (SettingsManager.isUsingHevTun() || !SettingsManager.isVpnMode()) return Form.UNAVAILABLE
        return Form.UIDS
    }

    fun skipWhy(): SkipWhy {
        if (form() != Form.UNAVAILABLE) return SkipWhy.NONE
        return when {
            Build.VERSION.SDK_INT < Build.VERSION_CODES.Q -> SkipWhy.OLD_ANDROID
            !SettingsManager.isVpnMode() && !SettingsManager.isRootMode() -> SkipWhy.PROXY_ONLY
            else -> SkipWhy.TUNNEL
        }
    }

    fun forItem(context: Context, item: RulesetItem): Outcome {
        val packages = item.process?.filter { it.isNotBlank() }.orEmpty()
        val other = !item.domain.isNullOrEmpty() || !item.ip.isNullOrEmpty() || !item.protocol.isNullOrEmpty()
            || !item.port.isNullOrBlank() || !item.network.isNullOrBlank()
        val installed = packages.filter { PackageUidResolver.packageNamesToUids(context, listOf(it)).isNotEmpty() }
        val uids = PackageUidResolver.packageNamesToUids(context, packages)
        return outcome(packages, other, form(), installed, uids)
    }
}
