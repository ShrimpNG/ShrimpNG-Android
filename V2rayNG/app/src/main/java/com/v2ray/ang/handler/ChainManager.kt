package com.v2ray.ang.handler

import android.content.Context
import com.google.gson.JsonArray
import com.google.gson.JsonObject
import com.v2ray.ang.AppConfig
import com.v2ray.ang.R
import com.v2ray.ang.core.ChainConfig
import com.v2ray.ang.core.CoreOutboundBuilder
import com.v2ray.ang.dto.entities.ProfileItem
import com.v2ray.ang.enums.EConfigType
import com.v2ray.ang.util.JsonUtil
import com.v2ray.ang.util.LogUtil

/**
 * The chain's entry server: the one the phone connects to, with the selected server reached
 * through it (ChainConfig does that to the config).
 *
 * Kept by the same key as favourites (subscription and name, see [FavoritesManager]): a
 * subscription refresh gives every server a new GUID, and the entry must outlive that.
 */
object ChainManager {

    fun entryKey(): String? = MmkvManager.decodeSettingsString(AppConfig.PREF_CHAIN_ENTRY)?.takeIf { it.isNotEmpty() }

    fun isOn(): Boolean = entryKey() != null

    fun isEntry(profile: ProfileItem): Boolean = entryKey() == FavoritesManager.keyOf(profile)

    /**
     * Whether the chain carries a connection to [profile]: not the entry itself, and not a
     * protocol that cannot be dialled through another server (ChainConfig refuses those too; this
     * is the same answer for the screen, before any config is built).
     */
    fun takes(profile: ProfileItem): Boolean {
        if (!isOn() || isEntry(profile)) return false
        val protocol = (if (profile.configType == EConfigType.CUSTOM) profile.customProtocol else profile.configType.name)
            .orEmpty().lowercase()
        return protocol !in UNCHAINABLE
    }

    private val UNCHAINABLE = setOf("hysteria", "hysteria2", "wireguard")

    /** Make [profile] the entry, or turn the chain off when it already is. @return whether it is the entry now. */
    fun toggle(profile: ProfileItem): Boolean {
        val key = FavoritesManager.keyOf(profile)
        val now = entryKey() != key
        MmkvManager.encodeSettings(AppConfig.PREF_CHAIN_ENTRY, if (now) key else "")
        return now
    }

    fun clear() {
        MmkvManager.encodeSettings(AppConfig.PREF_CHAIN_ENTRY, "")
    }

    /** The entry as it is stored now (GUID and profile), or null when it is off or gone. */
    fun entry(): Pair<String, ProfileItem>? {
        val key = entryKey() ?: return null
        val subscriptionId = key.substringBefore('|')
        val guids = if (subscriptionId.isEmpty()) MmkvManager.decodeAllServerList() else MmkvManager.decodeServerList(subscriptionId)
        for (guid in guids) {
            val profile = MmkvManager.decodeServerConfig(guid) ?: continue
            if (FavoritesManager.keyOf(profile) == key) return guid to profile
        }
        return null
    }

    /**
     * Send the config of [exitGuid] through the entry. @return what to tell the user when the
     * chain is on but this connection goes without it (the config is then left as it was).
     */
    fun attach(context: Context, exitGuid: String, exitName: String, config: JsonObject): String? {
        val (entryGuid, entry) = entry() ?: return context.getString(R.string.chain_skip_entry_gone)
        if (entryGuid == exitGuid) return context.getString(R.string.chain_skip_same)
        val entryConfig = entryConfig(entryGuid, entry) ?: return context.getString(R.string.chain_skip_entry_bad)
        return when (val outcome = ChainConfig.apply(config, entryConfig, SettingsManager.getDelayTestUrl())) {
            ChainConfig.Outcome.Chained -> {
                LogUtil.i(AppConfig.TAG, "Chain: '$exitName' through '${entry.remarks}'")
                null
            }
            is ChainConfig.Outcome.Skipped -> when (outcome.reason) {
                ChainConfig.Reason.EXIT_PROTOCOL -> context.getString(R.string.chain_skip_exit_protocol, outcome.protocol)
                ChainConfig.Reason.EXIT_NO_PROXY -> context.getString(R.string.chain_skip_exit_none)
                ChainConfig.Reason.ENTRY_NO_PROXY -> context.getString(R.string.chain_skip_entry_bad)
            }.also { LogUtil.w(AppConfig.TAG, "Chain: '$exitName' goes without it: $it") }
        }
    }

    /** The entry's own config: a raw one as stored, a typed one as its single outbound. */
    private fun entryConfig(guid: String, profile: ProfileItem): JsonObject? {
        if (profile.configType == EConfigType.CUSTOM) {
            return JsonUtil.parseString(MmkvManager.decodeServerRaw(guid))
        }
        val outbound = CoreOutboundBuilder.convert(profile) ?: return null
        val json = JsonUtil.parseString(JsonUtil.toJson(outbound)) ?: return null
        if (json.get("tag")?.asString.isNullOrEmpty()) json.addProperty("tag", AppConfig.TAG_PROXY)
        return JsonObject().apply { add("outbounds", JsonArray().apply { add(json) }) }
    }
}
