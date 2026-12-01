package com.v2ray.ang.widget

import android.content.Context
import com.v2ray.ang.AppConfig
import com.v2ray.ang.core.CoreServiceManager
import com.v2ray.ang.dto.entities.ProfileItem
import com.v2ray.ang.handler.FavoritesManager
import com.v2ray.ang.handler.MmkvManager
import com.v2ray.ang.util.JsonUtil
import com.v2ray.ang.util.MessageUtil
import com.v2ray.ang.util.Utils

internal object WidgetProfiles {
    data class Entry(val ref: WidgetProfileRef, val remarks: String, val group: String = "")
    data class Pin(val saved: WidgetProfileRef, val entry: Entry)

    private fun key(id: Int) = "launcher_widget_profiles_$id"

    fun read(id: Int): List<WidgetProfileRef> = MmkvManager.decodeSettingsString(key(id))
        ?.let { JsonUtil.fromJsonSafe(it, Array<WidgetProfileRef>::class.java) }?.toList().orEmpty()

    fun save(id: Int, entries: List<WidgetProfileRef>): Boolean =
        MmkvManager.encodeSettings(key(id), JsonUtil.toJson(entries))

    fun delete(id: Int) { MmkvManager.encodeSettings(key(id), null as String?) }

    fun selected(): Entry? {
        MmkvManager.syncFromOtherProcesses()
        val guid = MmkvManager.getSelectServer() ?: return null
        return MmkvManager.decodeServerConfig(guid)?.let { entry(guid, it) }
    }

    /** Select a GUID already validated by the widget's own picker. */
    fun select(context: Context, guid: String) {
        if (guid != MmkvManager.getSelectServer()) MmkvManager.setSelectServer(guid)
        val runningGuid = CoreServiceManager.widgetSession?.guid
        if (runningGuid != null && runningGuid != guid) MessageUtil.sendMsg2Service(context, AppConfig.MSG_STATE_RESTART, "")
    }

    fun all(): List<Entry> {
        MmkvManager.syncFromOtherProcesses()
        val favorites = FavoritesManager.all()
        val groups = MmkvManager.decodeSubscriptions().associate { it.guid to it.subscription.remarks.orEmpty() }
        return MmkvManager.decodeAllServerList().distinct().mapNotNull { guid ->
            val profile = MmkvManager.decodeServerConfig(guid) ?: return@mapNotNull null
            entry(guid, profile, groups[profile.subscriptionId].orEmpty())
        }.sortedBy { it.ref.key !in favorites }
    }

    fun configured(id: Int, loaded: List<Entry>? = null): List<Pin> {
        val refs = read(id)
        if (refs.isEmpty()) return emptyList()
        MmkvManager.syncFromOtherProcesses()
        val missing = refs.any { MmkvManager.decodeServerConfig(it.guid) == null }
        val known = loaded ?: if (missing) all() else refs.mapNotNull { ref ->
            MmkvManager.decodeServerConfig(ref.guid)?.let { entry(ref.guid, it) }
        }
        val candidates = known.map { it.ref }
        val byRef = known.associateBy { it.ref }
        return refs.mapNotNull { ref ->
            ref.resolve(candidates)?.let(byRef::get)?.let { Pin(ref, it) }
        }.distinctBy { it.entry.ref.guid }
    }

    private fun entry(guid: String, profile: ProfileItem, group: String = ""): Entry? =
        if (Utils.isPlaceholderServerAddress(profile.server)) null
        else Entry(WidgetProfileRef(guid, FavoritesManager.keyOf(profile)), profile.remarks, group)
}
