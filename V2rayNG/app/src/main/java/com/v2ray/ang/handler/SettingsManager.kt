package com.v2ray.ang.handler

import android.content.Context
import android.content.res.AssetManager
import android.os.Build
import android.text.TextUtils
import androidx.appcompat.app.AppCompatDelegate
import com.v2ray.ang.AngApplication
import com.v2ray.ang.AppConfig
import com.v2ray.ang.AppConfig.ANG_PACKAGE
import com.v2ray.ang.AppConfig.DEFAULT_SUBSCRIPTION_ID
import com.v2ray.ang.AppConfig.GEOIP_PRIVATE
import com.v2ray.ang.AppConfig.GEOSITE_PRIVATE
import com.v2ray.ang.AppConfig.TAG_DIRECT
import com.v2ray.ang.AppConfig.VPN
import com.v2ray.ang.R
import com.v2ray.ang.dto.V2rayConfig
import com.v2ray.ang.dto.entities.ProfileItem
import com.v2ray.ang.dto.entities.RulesetItem
import com.v2ray.ang.dto.entities.SubscriptionItem
import com.v2ray.ang.enums.EConfigType
import com.v2ray.ang.enums.Language
import com.v2ray.ang.enums.RoutingType
import com.v2ray.ang.enums.VpnInterfaceAddressConfig
import com.v2ray.ang.handler.MmkvManager.decodeAllServerList
import com.v2ray.ang.handler.MmkvManager.decodeServerConfig
import com.v2ray.ang.handler.MmkvManager.decodeSubsList
import com.v2ray.ang.handler.MmkvManager.decodeSubscription
import com.v2ray.ang.handler.MmkvManager.encodeSubscription
import com.v2ray.ang.handler.MmkvManager.removeSubscription
import com.v2ray.ang.util.JsonUtil
import com.v2ray.ang.util.GeoDatIndex
import com.v2ray.ang.util.LogUtil
import com.v2ray.ang.util.Utils
import java.io.File
import java.util.Collections
import java.util.Locale
import kotlin.random.Random

internal fun resolveEffectiveVpnMtu(
    configuredMtu: Int,
    isWireGuard: Boolean,
    wireGuardMtu: Int? = null,
): Int {
    val clamped = configuredMtu.coerceIn(AppConfig.VPN_MTU_MIN, AppConfig.VPN_MTU_MAX)
    if (!isWireGuard) return clamped
    val wgCap = (wireGuardMtu ?: AppConfig.VPN_MTU_WIREGUARD)
        .coerceIn(AppConfig.VPN_MTU_MIN, AppConfig.VPN_MTU_WIREGUARD)
    return minOf(clamped, wgCap)
}

object SettingsManager {

    @Volatile
    private var runtimeSocksPort: Int? = null

    fun initApp(context: Context) {
        ensureDefaultSettings()
        ensureDefaultSubscription()
        initRoutingRulesets(context)
        migrateServerListToSubscriptions()
        migrateHysteria2PinSHA256()
        // One-shot MMKV → SQLite firewall policy migration (idempotent).
        if (!MmkvManager.decodeSettingsBool(AppConfig.PREF_FIREWALL_POLICY_MIGRATED, false)) {
            com.v2ray.ang.data.firewall.FirewallPolicyStore.get(context)
        }
        // Earlier builds silently enabled logging with the firewall. Move everyone to explicit
        // opt-in once; after this marker the user's switch choice is preserved.
        if (!MmkvManager.decodeSettingsBool(AppConfig.PREF_FIREWALL_LOG_OPT_IN_MIGRATED, false)) {
            MmkvManager.encodeSettings(AppConfig.PREF_FIREWALL_LOG_ENABLED, false)
            MmkvManager.encodeSettings(AppConfig.PREF_FIREWALL_LOG_OPT_IN_MIGRATED, true)
        }
    }

    /**
     * Initialize routing rulesets.
     * @param context The application context.
     */
    private fun initRoutingRulesets(context: Context) {
        val exist = MmkvManager.decodeRoutingRulesets()
        if (exist.isNullOrEmpty()) {
            // Not one of the presets the user can pick later: a fresh install gets a single ad
            // block rule and nothing else, so Expert mode starts out as "proxy everything, minus
            // ads" rather than an opinionated split it never asked for.
            val assets = Utils.readTextFromAssets(context, "custom_routing_default")
            val rulesetList = JsonUtil.fromJsonSafe(assets, Array<RulesetItem>::class.java)?.toMutableList()
            MmkvManager.encodeRoutingRulesets(rulesetList)
        }
    }

    private var ruDirectScenarioPackages: List<String>? = null

    /**
     * The apps the "Russian services direct" scenario sends past the proxy, on top of its
     * domains. Kept in one asset file so the list can be maintained as a list.
     */
    fun ruDirectScenarioPackages(context: Context): List<String> {
        ruDirectScenarioPackages?.let { return it }
        val list = Utils.readTextFromAssets(context, "routing_scenario_ru_direct_packages.txt")
            .lineSequence()
            .map { it.trim() }
            .filter { it.isNotEmpty() && !it.startsWith("#") }
            .toList()
        ruDirectScenarioPackages = list
        return list
    }

    /**
     * Get preset routing rulesets.
     * @param context The application context.
     * @param index The index of the routing type.
     * @return A mutable list of RulesetItem.
     */
    private fun getPresetRoutingRulesets(context: Context, index: Int = 0): MutableList<RulesetItem>? {
        val fileName = RoutingType.fromIndex(index).fileName
        val assets = Utils.readTextFromAssets(context, fileName)
        if (TextUtils.isEmpty(assets)) {
            return null
        }

        return JsonUtil.fromJsonSafe(assets, Array<RulesetItem>::class.java)?.toMutableList()
    }

    /**
     * Reset routing rulesets from presets.
     * @param context The application context.
     * @param index The index of the routing type.
     */
    fun resetRoutingRulesetsFromPresets(context: Context, index: Int) {
        val rulesetList = getPresetRoutingRulesets(context, index) ?: return
        resetRoutingRulesetsCommon(rulesetList)
    }

    /**
     * Reset routing rulesets.
     * @param content The content of the rulesets.
     * @return True if successful, false otherwise.
     */
    fun resetRoutingRulesets(content: String?): Boolean {
        if (content.isNullOrEmpty()) {
            return false
        }

        try {
            val rulesetList = JsonUtil.fromJsonSafe(content, Array<RulesetItem>::class.java)?.toMutableList()
            if (rulesetList.isNullOrEmpty()) {
                return false
            }

            resetRoutingRulesetsCommon(rulesetList)
            return true
        } catch (e: Exception) {
            LogUtil.e(ANG_PACKAGE, "Failed to reset routing rulesets", e)
            return false
        }
    }

    /**
     * Common method to reset routing rulesets.
     * @param rulesetList The list of rulesets.
     */
    private fun resetRoutingRulesetsCommon(rulesetList: MutableList<RulesetItem>) {
        val rulesetNew: MutableList<RulesetItem> = mutableListOf()
        MmkvManager.decodeRoutingRulesets()?.forEach { key ->
            if (key.locked == true) {
                rulesetNew.add(key)
            }
        }

        rulesetNew.addAll(rulesetList)
        MmkvManager.encodeRoutingRulesets(rulesetNew)
    }

    /**
     * Get a routing ruleset by index.
     * @param index The index of the ruleset.
     * @return The RulesetItem.
     */
    fun getRoutingRuleset(index: Int): RulesetItem? {
        if (index < 0) return null

        val rulesetList = MmkvManager.decodeRoutingRulesets()
        if (rulesetList.isNullOrEmpty()) return null

        return rulesetList[index]
    }

    /**
     * Save a routing ruleset.
     * @param index The index of the ruleset.
     * @param ruleset The RulesetItem to save.
     */
    fun saveRoutingRuleset(index: Int, ruleset: RulesetItem?) {
        if (ruleset == null) return

        var rulesetList = MmkvManager.decodeRoutingRulesets()
        if (rulesetList.isNullOrEmpty()) {
            rulesetList = mutableListOf()
        }

        if (index < 0 || index >= rulesetList.count()) {
            rulesetList.add(0, ruleset)
        } else {
            rulesetList[index] = ruleset
        }
        MmkvManager.encodeRoutingRulesets(rulesetList)
    }

    /**
     * Remove a routing ruleset by index.
     * @param index The index of the ruleset.
     */
    fun removeRoutingRuleset(index: Int) {
        if (index < 0) return

        val rulesetList = MmkvManager.decodeRoutingRulesets()
        if (rulesetList.isNullOrEmpty()) return

        rulesetList.removeAt(index)
        MmkvManager.encodeRoutingRulesets(rulesetList)
    }

    /**
     * Check if routing rulesets bypass LAN.
     * @return True if bypassing LAN, false otherwise.
     */
    fun routingRulesetsBypassLan(): Boolean {
        val vpnBypassLan = MmkvManager.decodeSettingsString(AppConfig.PREF_VPN_BYPASS_LAN) ?: "1"
        if (vpnBypassLan == "1") {
            return true
        } else if (vpnBypassLan == "2") {
            return false
        }

        val guid = MmkvManager.getSelectServer() ?: return false
        val config = decodeServerConfig(guid) ?: return false
        if (config.configType == EConfigType.CUSTOM) {
            val raw = MmkvManager.decodeServerRaw(guid) ?: return false
            val v2rayConfig = JsonUtil.fromJsonSafe(raw, V2rayConfig::class.java)
            val exist = v2rayConfig?.routing?.rules?.filter { it.outboundTag == TAG_DIRECT }?.any {
                it.domain?.contains(GEOSITE_PRIVATE) == true || it.ip?.contains(GEOIP_PRIVATE) == true
            }
            return exist == true
        }

        val rulesetItems = MmkvManager.decodeRoutingRulesets()
        val exist = rulesetItems?.filter { it.enabled && it.outboundTag == TAG_DIRECT }?.any {
            it.domain?.contains(GEOSITE_PRIVATE) == true || it.ip?.contains(GEOIP_PRIVATE) == true
        }
        return exist == true
    }

    /**
     * Swap routing rulesets.
     * @param fromPosition The position to swap from.
     * @param toPosition The position to swap to.
     */
    fun swapRoutingRuleset(fromPosition: Int, toPosition: Int) {
        val rulesetList = MmkvManager.decodeRoutingRulesets()
        if (rulesetList.isNullOrEmpty()) return

        Collections.swap(rulesetList, fromPosition, toPosition)
        MmkvManager.encodeRoutingRulesets(rulesetList)
    }

    /**
     * Swap subscriptions.
     * @param fromPosition The position to swap from.
     * @param toPosition The position to swap to.
     */
    fun swapSubscriptions(fromPosition: Int, toPosition: Int) {
        val subsList = decodeSubsList()
        if (subsList.isEmpty()) return

        Collections.swap(subsList, fromPosition, toPosition)
        MmkvManager.encodeSubsList(subsList)
    }

    /**
     * Get server via remarks.
     * @param remarks The remarks of the server.
     * @return The ProfileItem.
     */
    fun getServerViaRemarks(remarks: String?): ProfileItem? {
        if (remarks.isNullOrEmpty()) {
            return null
        }
        val serverList = decodeAllServerList()
        return serverList
            .mapNotNull { guid -> decodeServerConfig(guid) }
            .firstOrNull { it.remarks == remarks }
    }

    /**
     * The profile a routing rule's outbound tag names, with its GUID.
     *
     * Rules name a profile by its remarks as the picker shows them — trimmed, see
     * [getRoutingOutboundOptions] — so a profile whose remarks carry stray whitespace is matched
     * trimmed when nothing matches exactly. Where several profiles share the name, one that can
     * serve as a single outbound wins over a balancer entry, which the config builders refuse.
     */
    fun findRoutingTargetProfile(tag: String?): Pair<String, ProfileItem>? {
        if (tag.isNullOrBlank()) return null
        val profiles = decodeAllServerList().mapNotNull { guid -> decodeServerConfig(guid)?.let { guid to it } }
        return pickRoutingTarget(tag, profiles)
    }

    /** The matching half of [findRoutingTargetProfile], over (GUID, profile) pairs in list order. */
    internal fun pickRoutingTarget(tag: String, profiles: List<Pair<String, ProfileItem>>): Pair<String, ProfileItem>? {
        val exact = profiles.filter { it.second.remarks == tag }
        val candidates = exact.ifEmpty { profiles.filter { it.second.remarks.trim() == tag.trim() } }
        return candidates.firstOrNull { !it.second.isBalancerEntry() } ?: candidates.firstOrNull()
    }

    private fun ProfileItem.isBalancerEntry(): Boolean =
        configType == EConfigType.CUSTOM && (balancerMemberCount ?: 0) >= 2

    /**
     * One row of the routing-rule outbound picker: the tag a rule would carry, plus the
     * subscription the profile came from.
     */
    data class RoutingOutboundOption(
        val tag: String,
        val subscription: String?,
    ) {
        // AutoCompleteTextView filters on, and commits, the adapter item's toString().
        override fun toString(): String = tag
    }

    /**
     * Profiles that can serve as a routing rule's outbound, grouped by subscription in the
     * subscriptions' own order instead of the arbitrary order storage happens to hold them in.
     *
     * Unlike [getProfileRemarks] this keeps raw CUSTOM profiles. They used to be excluded for an
     * honest reason — nothing could turn one into an outbound, so offering them would have made
     * rules that silently fell back to proxy — but CoreOutboundBuilder can now lift the proxy
     * outbound out of a stored raw config, which for a provider subscription that ships every
     * server as its own raw config is the difference between listing every server and almost none.
     *
     * Balancer entries stay out: there is no single outbound for a rule to point at, and the
     * config builders drop rules naming one, so listing them would be a dead end.
     */
    fun getRoutingOutboundOptions(): List<RoutingOutboundOption> {
        val profiles = decodeAllServerList().mapNotNull { guid -> decodeServerConfig(guid) }
            .filter { it.remarks.isNotBlank() }
            .filterNot { it.configType == EConfigType.CUSTOM && (it.balancerMemberCount ?: 0) >= 2 }

        val subscriptionOrder = decodeSubsList()
        val bySubscription = profiles.groupBy { it.subscriptionId }
        val ordered = mutableListOf<RoutingOutboundOption>()

        subscriptionOrder.forEach { subId ->
            val members = bySubscription[subId] ?: return@forEach
            val name = decodeSubscription(subId)?.remarks?.trim()?.takeIf { it.isNotEmpty() }
            members.forEach { ordered.add(RoutingOutboundOption(it.remarks.trim(), name)) }
        }
        // Anything whose subscription is gone or was never set, kept last rather than dropped.
        profiles.filter { it.subscriptionId !in subscriptionOrder }
            .forEach { ordered.add(RoutingOutboundOption(it.remarks.trim(), null)) }

        // Rules address a profile by its remarks, so duplicates are indistinguishable anyway.
        return ordered.distinctBy { it.tag }
    }

    /**
     * Get the raw JSON of a CUSTOM server named by its remarks.
     *
     * Routing rules address a profile by its remarks, but a CUSTOM profile's substance lives in
     * separate raw-config storage keyed by GUID, so resolving one as a routing target needs the
     * GUID that [getServerViaRemarks] throws away.
     *
     * @return the stored JSON, or null if no CUSTOM profile has these remarks.
     */
    fun getCustomServerRawViaRemarks(remarks: String?): String? {
        if (remarks.isNullOrEmpty()) {
            return null
        }
        val guid = decodeAllServerList().firstOrNull { guid ->
            val profile = decodeServerConfig(guid)
            profile != null && profile.configType == EConfigType.CUSTOM && profile.remarks == remarks
        } ?: return null
        return MmkvManager.decodeServerRaw(guid)
    }

    /**
     * Collects non-empty profile remarks while excluding specific config types.
     */
    fun getProfileRemarks(excludeConfigTypes: Set<EConfigType> = setOf(EConfigType.CUSTOM)): List<String> {
        return decodeAllServerList()
            .asSequence()
            .mapNotNull { guid -> decodeServerConfig(guid) }
            .filter { profile -> profile.configType !in excludeConfigTypes }
            .map { it.remarks.trim() }
            .filter { it.isNotEmpty() }
            .distinct()
            .toList()
    }

    /**
     * Removes the subscription.
     * If there are no remaining subscriptions,
     * it creates a new default subscription to ensure that ungroup
     **/
    fun removeSubscriptionWithDefault(subid: String) {
        SubscriptionUpdater.cancelOne(subId = subid)
        // Remove the subscription
        removeSubscription(subid)

        // After removal, check if there are any subscriptions left. If not, create a default subscription.
        val subsList2 = decodeSubsList()
        if (subsList2.isNotEmpty()) {
            return
        }

        val defaultSub = SubscriptionItem(
            remarks = AngApplication.application.getString(R.string.shrimp_default_subscription_name),
            description = AngApplication.application.getString(R.string.shrimp_default_subscription_description),
        )
        encodeSubscription(DEFAULT_SUBSCRIPTION_ID, defaultSub)
    }

    /**
     * Get the SOCKS port.
     * @return The SOCKS port.
     */
    fun getSocksPort(): Int {
        val port =
            if (IsDynamicSocksPort()) {
                runtimeSocksPort ?: refreshRuntimeSocksPort()
            } else {
                Utils.parseInt(MmkvManager.decodeSettingsString(AppConfig.PREF_SOCKS_PORT), AppConfig.PORT_SOCKS.toInt())
            }
        return port ?: AppConfig.PORT_SOCKS.toInt()
    }

    @Synchronized
    fun refreshRuntimeSocksPort(): Int? {
        if (IsDynamicSocksPort()) {
            runtimeSocksPort = generateRandomSocksPort()
            return runtimeSocksPort
        }
        return null
    }

    fun getSocksUsername(): String? {
        return MmkvManager.decodeSettingsString(AppConfig.PREF_SOCKS_USERNAME)?.trim()?.takeIf { it.isNotEmpty() }
    }

    fun getSocksPassword(): String? {
        return MmkvManager.decodeSettingsString(AppConfig.PREF_SOCKS_PASSWORD)?.trim()?.takeIf { it.isNotEmpty() }
    }

    /**
     * Get Xray's dedicated local HTTP inbound port (`socksPort + 1`).
     */
    fun getXrayHttpPort(): Int = getSocksPort() + 1

    /**
     * Get the active local HTTP proxy port for app HTTP clients, or `0` when the active core
     * has no local HTTP listener (e.g. ryNet in VPN/root mode).
     */
    fun getHttpPort(): Int = resolveHttpPort(
        socksPort = getSocksPort(),
        runningEnginePref = MmkvManager.decodeSettingsString(AppConfig.PREF_CORE_ENGINE_RUNNING),
        isProxyOnly = !isRootMode() && !isVpnMode(),
    )

    internal fun resolveHttpPort(socksPort: Int, runningEnginePref: String?, isProxyOnly: Boolean): Int {
        val engine = runningEnginePref?.substringBefore(':')?.takeIf { it.isNotBlank() }
        return when {
            engine == AppConfig.CORE_ENGINE_RYNET && isProxyOnly -> socksPort
            engine == AppConfig.CORE_ENGINE_RYNET -> 0
            else -> socksPort + 1
        }
    }

    private fun IsDynamicSocksPort(): Boolean {
        return MmkvManager.decodeSettingsBool(AppConfig.PREF_DYNAMIC_SOCKS_PORT, false)
    }

    private fun generateRandomSocksPort(): Int {
        return Random.nextInt(10000, 65535)
    }

    /**
     * Initialize assets.
     * @param context The application context.
     * @param assets The AssetManager.
     */
    fun initAssets(context: Context, assets: AssetManager) {
        val extFolder = Utils.userAssetPath(context)

        try {
            val geo = arrayOf(AppConfig.GEOSITE_DAT, AppConfig.GEOIP_DAT, AppConfig.GEOIP_ONLY_CN_PRIVATE_DAT)
            assets.list("")
                ?.filter { geo.contains(it) }
                // Not only a missing file: one that is no longer a readable geo list is as good as
                // missing to the core, and would otherwise stay until someone downloads by hand.
                ?.filter { GeoDatIndex.codes(File(extFolder, it)) == null }
                ?.forEach {
                    if (GeoAssetUpdater.restoreBundled(context, it)) {
                        LogUtil.i(AppConfig.TAG, "Copied $it from the apk assets to $extFolder")
                    }
                }
        } catch (e: Exception) {
            LogUtil.e(ANG_PACKAGE, "asset copy failed", e)
        }
    }

    /**
     * Get domestic DNS servers from preference.
     * @return A list of domestic DNS servers.
     */
    fun getDomesticDnsServers(): List<String> {
        val domesticDns =
            MmkvManager.decodeSettingsString(AppConfig.PREF_DOMESTIC_DNS) ?: AppConfig.DNS_DIRECT
        val ret = domesticDns.split(",").filter { Utils.isPureIpAddress(it) || Utils.isCoreDNSAddress(it) }
        if (ret.isEmpty()) {
            return listOf(AppConfig.DNS_DIRECT)
        }
        return ret
    }

    /**
     * Get remote DNS servers from preference.
     * @return A list of remote DNS servers.
     */
    fun getRemoteDnsServers(): List<String> {
        val remoteDns =
            MmkvManager.decodeSettingsString(AppConfig.PREF_REMOTE_DNS) ?: AppConfig.DNS_PROXY
        val ret = remoteDns.split(",").filter { Utils.isPureIpAddress(it) || Utils.isCoreDNSAddress(it) }
        if (ret.isEmpty()) {
            return listOf(AppConfig.DNS_PROXY)
        }
        return ret
    }

    /**
     * Get VPN DNS servers from preference.
     * @return A list of VPN DNS servers.
     */
    fun getVpnDnsServers(): List<String> {
        val vpnDns = MmkvManager.decodeSettingsString(AppConfig.PREF_VPN_DNS) ?: AppConfig.DNS_VPN
        return vpnDns.split(",").filter { Utils.isPureIpAddress(it) }
    }

    /**
     * Get delay test URL.
     * @param second Whether to use the second URL.
     * @return The delay test URL.
     */
    fun getDelayTestUrl(second: Boolean = false): String {
        return if (second) {
            AppConfig.DELAY_TEST_URL2
        } else {
            MmkvManager.decodeSettingsString(AppConfig.PREF_DELAY_TEST_URL)
                ?: AppConfig.DELAY_TEST_URL
        }
    }

    /**
     * Get real ping concurrency.
     * @return The number of concurrent real-ping tests (clamped to 1..64).
     */
    enum class PingMethod(val prefValue: String) {
        /** A real request through the server: proves it works, slowest. */
        HTTP("http"),
        /** Time to open a TCP connection to the server itself. */
        TCP("tcp"),
        /** TCP plus the TLS handshake with the server's SNI. */
        TLS("tls");

        companion object {
            fun from(value: String?): PingMethod = entries.firstOrNull { it.prefValue == value } ?: HTTP
        }
    }

    fun getPingMethod(): PingMethod = PingMethod.from(MmkvManager.decodeSettingsString(AppConfig.PREF_PING_METHOD))

    fun getRealPingConcurrency(): Int {
        val value = MmkvManager.decodeSettingsString(AppConfig.PREF_REAL_PING_CONCURRENCY)?.toIntOrNull() ?: 16
        return value.coerceIn(1, 128)
    }

    /**
     * Get the locale.
     * @return The locale.
     */
    fun getLocale(): Locale {
        val langCode =
            MmkvManager.decodeSettingsString(AppConfig.PREF_LANGUAGE) ?: Language.AUTO.code
        val language = Language.fromCode(langCode)

        return when (language) {
            Language.AUTO -> Utils.getSysLocale()
            Language.ENGLISH -> Locale.ENGLISH
            Language.CHINA -> Locale.CHINA
            Language.TRADITIONAL_CHINESE -> Locale.TRADITIONAL_CHINESE
            Language.VIETNAMESE -> Locale.forLanguageTag("vi")
            Language.RUSSIAN -> Locale.forLanguageTag("ru")
            Language.PERSIAN -> Locale.forLanguageTag("fa")
            Language.ARABIC -> Locale.forLanguageTag("ar")
            Language.BANGLA -> Locale.forLanguageTag("bn")
            Language.BAKHTIARI -> Locale.forLanguageTag("bqi-IR")
        }
    }

    /**
     * Set night mode.
     */
    fun setNightMode() {
        when (MmkvManager.decodeSettingsString(AppConfig.PREF_UI_MODE_NIGHT, "0")) {
            "0" -> AppCompatDelegate.setDefaultNightMode(AppCompatDelegate.MODE_NIGHT_FOLLOW_SYSTEM)
            "1" -> AppCompatDelegate.setDefaultNightMode(AppCompatDelegate.MODE_NIGHT_NO)
            "2" -> AppCompatDelegate.setDefaultNightMode(AppCompatDelegate.MODE_NIGHT_YES)
        }
    }

    /**
     * Retrieves the currently selected VPN interface address configuration.
     * This method reads the user's preference for VPN interface addressing and returns
     * the corresponding configuration containing IPv4 and IPv6 addresses.
     *
     * @return The selected VpnInterfaceAddressConfig instance, or the default configuration
     *         if no valid selection is found or if the stored index is invalid.
     */
    fun getCurrentVpnInterfaceAddressConfig(): VpnInterfaceAddressConfig {
        val selectedIndex = MmkvManager.decodeSettingsString(AppConfig.PREF_VPN_INTERFACE_ADDRESS_CONFIG_INDEX, "0")?.toInt()
        return VpnInterfaceAddressConfig.getConfigByIndex(selectedIndex ?: 0)
    }

    /**
     * Get the VPN MTU from settings, defaulting to AppConfig.VPN_MTU.
     */
    fun getVpnMtu(): Int {
        val configured = Utils.parseInt(MmkvManager.decodeSettingsString(AppConfig.PREF_VPN_MTU), AppConfig.VPN_MTU)
        val selected = MmkvManager.getSelectServer()?.let { MmkvManager.decodeServerConfig(it) }
        return resolveEffectiveVpnMtu(
            configuredMtu = configured,
            isWireGuard = selected?.configType == EConfigType.WIREGUARD,
            wireGuardMtu = selected?.mtu,
        )
    }

    /**
     * Check if HEV TUN is being used.
     * @return True if HEV TUN is used, false otherwise.
     */
    fun isUsingHevTun(): Boolean {
        return MmkvManager.decodeSettingsBool(AppConfig.PREF_USE_HEV_TUNNEL, true)
    }

    /**
     * Check if VPN mode is enabled.
     * @return True if VPN mode is enabled, false otherwise.
     */
    fun isVpnMode(): Boolean {
        val mode = MmkvManager.decodeSettingsString(AppConfig.PREF_MODE)
        return mode == null || mode == VPN
    }

    /**
     * Check if a root (system-wide) run mode is selected.
     */
    fun isRootMode(): Boolean {
        return MmkvManager.decodeSettingsBool(AppConfig.PREF_ROOT_MODE_ENABLE, false)
    }

    /**
     * Whether firewall rules should actually be emitted right now.
     *
     * This — not [AppConfig.PREF_FIREWALL_ENABLED] — is what the config builder consults. It
     * re-checks the underlying conditions every time, so if the user later flips the tunnel
     * backend back in the developer menu, the firewall reports itself inactive (and the UI can
     * say so) instead of silently emitting nothing while still looking enabled.
     */
    fun isFirewallEffective(): Boolean {
        if (!MmkvManager.decodeSettingsBool(AppConfig.PREF_FIREWALL_ENABLED, false)) return false
        // Root mode attributes connections itself: iptables by UID, and a port per app for the
        // TCP the core has to judge (RootFirewall).
        if (isRootMode()) return true
        // No tun, no UIDs: proxy-only mode can't attribute a connection to an app.
        if (!isVpnMode()) return false
        return canUseProcessRouting()
    }

    /**
     *  Check if process routing can be used.
     */
    fun canUseProcessRouting(): Boolean {
        // Android 10+
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) {
            return false
        }

        // Must xray tun
        if (isUsingHevTun()) {
            return false
        }

        // Must have route only enabled
        if (MmkvManager.decodeSettingsBool(AppConfig.PREF_ROUTE_ONLY_ENABLED, false) == false) {
            return false
        }

        return true
    }

    /**
     * Ensure default settings are present in MMKV.
     */
    private fun ensureDefaultSettings() {
        // Write defaults in the exact order requested by the user
        ensureDefaultValue(AppConfig.PREF_MODE, VPN)
        ensureDefaultValue(AppConfig.PREF_VPN_DNS, AppConfig.DNS_VPN)
        ensureDefaultValue(AppConfig.PREF_VPN_MTU, AppConfig.VPN_MTU.toString())
        if (!MmkvManager.decodeSettingsBool(AppConfig.PREF_VPN_MTU_DEFAULT_MIGRATED, false)) {
            if (MmkvManager.decodeSettingsString(AppConfig.PREF_VPN_MTU)?.trim() == AppConfig.VPN_MTU_LEGACY.toString()) {
                MmkvManager.encodeSettings(AppConfig.PREF_VPN_MTU, AppConfig.VPN_MTU.toString())
            }
            MmkvManager.encodeSettings(AppConfig.PREF_VPN_MTU_DEFAULT_MIGRATED, true)
        }
        ensureDefaultValue(AppConfig.PREF_SOCKS_PORT, AppConfig.PORT_SOCKS)
        ensureDefaultValue(AppConfig.PREF_REMOTE_DNS, AppConfig.DNS_PROXY)
        ensureDefaultValue(AppConfig.PREF_DOMESTIC_DNS, AppConfig.DNS_DIRECT)
        // Only the untouched upstream default moves; a list or any other server someone typed stays.
        if (MmkvManager.decodeSettingsString(AppConfig.PREF_DOMESTIC_DNS)?.trim() == AppConfig.DNS_DIRECT_LEGACY) {
            MmkvManager.encodeSettings(AppConfig.PREF_DOMESTIC_DNS, AppConfig.DNS_DIRECT)
        }
        ensureDefaultValue(AppConfig.PREF_DELAY_TEST_URL, AppConfig.DELAY_TEST_URL)
        ensureDefaultValue(AppConfig.PREF_IP_API_URL, AppConfig.IP_API_URL)
        ensureDefaultValue(AppConfig.PREF_HEV_TUNNEL_RW_TIMEOUT, AppConfig.HEVTUN_RW_TIMEOUT)
        ensureDefaultValue(AppConfig.PREF_MUX_CONCURRENCY, "8")
        ensureDefaultValue(AppConfig.PREF_MUX_XUDP_CONCURRENCY, "8")
        ensureDefaultValue(AppConfig.PREF_FRAGMENT_LENGTH, "50-100")
        ensureDefaultValue(AppConfig.PREF_FRAGMENT_INTERVAL, "10-20")
        ensureDefaultValue(AppConfig.PREF_FRAGMENT_MAXSPLIT, "10")
    }

    private fun ensureDefaultValue(key: String, default: String) {
        if (MmkvManager.decodeSettingsString(key).isNullOrEmpty()) {
            MmkvManager.encodeSettings(key, default)
        }
    }

    private fun migrateHysteria2PinSHA256() {
        // Check if migration has already been done
        val migrationKey = "hysteria2_pin_sha256_migrated"
        if (MmkvManager.decodeSettingsBool(migrationKey, false)) {
            return
        }

        val serverList = decodeAllServerList()

        for (guid in serverList) {
            val profile = decodeServerConfig(guid) ?: continue
            if (profile.configType != EConfigType.HYSTERIA2) {
                continue
            }
            if (profile.pinSHA256.isNullOrEmpty() || !profile.pinnedCA256.isNullOrEmpty()) {
                continue
            }
            profile.pinnedCA256 = profile.pinSHA256
            profile.pinSHA256 = null
            MmkvManager.encodeServerConfig(guid, profile)
        }

        MmkvManager.encodeSettings(migrationKey, true)
    }

    /**
     * Migrates server list from legacy KEY_ANG_CONFIGS to subscription-based storage.
     * This method should be called once during app initialization after the storage structure change.
     * Servers are grouped by their subscriptionId into respective subscription's serverList.
     * Servers without subscription are moved to the default subscription.
     * After migration, KEY_ANG_CONFIGS is removed.
     */
    private fun migrateServerListToSubscriptions() {
        // Check if migration has already been done
        val migrationKey = "server_list_to_subscriptions_migrated"
        if (MmkvManager.decodeSettingsBool(migrationKey, false)) {
            return
        }

        // Ensure default subscription exists before migration
        ensureDefaultSubscription()

        // Read existing server list from legacy KEY_ANG_CONFIGS
        val oldJson = MmkvManager.readLegacyServerList()
        if (oldJson.isNullOrBlank()) {
            // No data to migrate, mark as done
            MmkvManager.encodeSettings(migrationKey, true)
            return
        }

        val guids = JsonUtil.fromJsonSafe(oldJson, Array<String>::class.java) ?: run {
            MmkvManager.encodeSettings(migrationKey, true)
            return
        }

        val subscriptionServerMap = mutableMapOf<String, MutableList<String>>()

        // Group servers by subscription (use default subscription for empty subscriptionId)
        guids.forEach { guid ->
            val config = decodeServerConfig(guid) ?: return@forEach
            val subId = config.subscriptionId.ifEmpty { DEFAULT_SUBSCRIPTION_ID }

            subscriptionServerMap.getOrPut(subId) { mutableListOf() }.add(guid)
        }

        // Update each subscription's serverList (including default subscription)
        subscriptionServerMap.forEach { (subId, serverGuids) ->
            MmkvManager.encodeServerList(serverGuids, subId)
        }


        // Mark migration as complete
        MmkvManager.encodeSettings(migrationKey, true)
    }

    /**
     * Ensures the default subscription exists for ungrouped servers.
     * This subscription is used internally to store servers without a subscription.
     * Made public for migration in SettingsManager.
     */
    private fun ensureDefaultSubscription() {
        val existing = decodeSubscription(DEFAULT_SUBSCRIPTION_ID)
        if (existing == null) {
            val defaultSub = SubscriptionItem(
                remarks = AngApplication.application.getString(R.string.shrimp_default_subscription_name),
                description = AngApplication.application.getString(R.string.shrimp_default_subscription_description),
            )
            encodeSubscription(DEFAULT_SUBSCRIPTION_ID, defaultSub)

            // Move top
            val subsList = decodeSubsList()
            if (subsList.count() > 1) {
                swapSubscriptions(0, subsList.count() - 1)
            }
            return
        }

        // One-time rename for installs created before this subscription had a friendlier name —
        // only touches it if it's still literally the old placeholder, so a deliberate user
        // rename to something else (including back to "Default") is left alone on later runs.
        if (existing.remarks == "Default" && existing.description.isNullOrBlank()) {
            existing.remarks = AngApplication.application.getString(R.string.shrimp_default_subscription_name)
            existing.description = AngApplication.application.getString(R.string.shrimp_default_subscription_description)
            encodeSubscription(DEFAULT_SUBSCRIPTION_ID, existing)
        }
    }

}
