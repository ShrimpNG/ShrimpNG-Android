package com.v2ray.ang.widget

import com.v2ray.ang.AppConfig
import com.v2ray.ang.core.CoreServiceManager
import com.v2ray.ang.dto.entities.ProfileItem
import com.v2ray.ang.handler.MmkvManager
import com.v2ray.ang.util.Utils

internal object ServerWidgetData {
    data class Group(val id: String, val title: String)
    data class Row(val id: String, val title: String, val selected: Boolean)

    data class Snapshot(
        val navigation: ServerWidgetNavigation,
        val groups: List<Group>,
        val group: Group?,
        val activeGuid: String?,
        val activeName: String?,
        val running: Boolean,
    ) {
        val destination get() = if (navigation.choosing) CHOOSER else group?.id
    }

    // This is a mode marker, not an ID from the subscription store.
    const val CHOOSER = "/subscriptions"
    private fun groupKey(id: Int) = "server_widget_subscription_$id"
    private fun chooserKey(id: Int) = "server_widget_chooser_$id"

    fun snapshot(id: Int): Snapshot {
        MmkvManager.syncFromOtherProcesses()
        val session = CoreServiceManager.widgetSession
        val activeGuid = serverWidgetActiveGuid(session?.guid, MmkvManager.getSelectServer())
        val active = activeGuid?.let(MmkvManager::decodeServerConfig)
            ?.takeUnless { Utils.isPlaceholderServerAddress(it.server) }
        val groups = MmkvManager.decodeVisibleSubscriptions().filterNot { it.subscription.hiddenFromHome }
            .map { Group(it.guid, it.subscription.remarks) }
        val navigation = ServerWidgetNavigation(MmkvManager.decodeSettingsString(groupKey(id)),
            MmkvManager.decodeSettingsBool(chooserKey(id)) && groups.isNotEmpty())
        val current = navigation.subscription(groups.map(Group::id), active?.groupId())
        return Snapshot(navigation, groups, groups.firstOrNull { it.id == current }, activeGuid,
            session?.remarks ?: active?.remarks, session != null)
    }

    fun showGroups(id: Int, choosing: Boolean) {
        MmkvManager.encodeSettings(chooserKey(id), choosing)
    }

    fun browse(id: Int, group: String) {
        MmkvManager.encodeSettings(groupKey(id), group)
        showGroups(id, false)
    }

    fun delete(id: Int) {
        MmkvManager.encodeSettings(groupKey(id), null as String?)
        MmkvManager.encodeSettings(chooserKey(id), null as String?)
    }

    fun rows(snapshot: Snapshot, destination: String): List<Row> {
        if (snapshot.destination != destination) return emptyList()
        if (snapshot.navigation.choosing) {
            return snapshot.groups.map { Row(it.id, it.title, it == snapshot.group) }
        }
        return MmkvManager.decodeServerList(destination).distinct().mapNotNull { guid ->
            profile(guid, destination)?.let { Row(guid, it.remarks, guid == snapshot.activeGuid) }
        }
    }

    fun canSelect(snapshot: Snapshot, renderedGroup: String?, guid: String): Boolean {
        val group = snapshot.group?.id ?: return false
        return snapshot.navigation.allowsServerRow(group, renderedGroup) && guid != snapshot.activeGuid &&
            guid in MmkvManager.decodeServerList(group) && profile(guid, group) != null
    }

    private fun profile(guid: String, group: String): ProfileItem? = MmkvManager.decodeServerConfig(guid)
        ?.takeIf { it.groupId() == group && !Utils.isPlaceholderServerAddress(it.server) }

    private fun ProfileItem.groupId() = subscriptionId.ifBlank { AppConfig.DEFAULT_SUBSCRIPTION_ID }
}
