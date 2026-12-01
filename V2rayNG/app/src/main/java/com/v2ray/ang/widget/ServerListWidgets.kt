package com.v2ray.ang.widget

import android.app.PendingIntent
import android.appwidget.AppWidgetManager
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.util.TypedValue
import android.view.View
import android.widget.RemoteViews
import com.v2ray.ang.R
import com.v2ray.ang.handler.AppIconManager
import com.v2ray.ang.handler.SettingsManager
import com.v2ray.ang.receiver.ServersWidgetProvider
import com.v2ray.ang.receiver.WidgetProvider
import com.v2ray.ang.util.MyContextWrapper

internal object ServerListWidgets {
    private const val SHOW_GROUPS = "com.v2ray.ang.widget.SHOW_GROUPS"
    private const val SHOW_SERVERS = "com.v2ray.ang.widget.SHOW_SERVERS"
    private const val BROWSE_GROUP = "com.v2ray.ang.widget.BROWSE_GROUP"
    private const val PICK_GROUP = "com.v2ray.ang.widget.PICK_GROUP"
    private const val PICK_SERVER = "com.v2ray.ang.widget.PICK_SERVER"
    const val EXTRA_ROW = "server_widget_row"
    private const val EMPTY = "/empty"
    private val defaultArea = WidgetArea(232f, 224f)
    private val chipViews = intArrayOf(R.id.widget_servers_chip_first, R.id.widget_servers_chip_second)
    val convertsCollectionsAsynchronously get() = Build.VERSION.SDK_INT >= Build.VERSION_CODES.CINNAMON_BUN

    private fun provider(context: Context) = ComponentName(context, ServersWidgetProvider::class.java)

    fun owns(context: Context, id: Int): Boolean =
        AppWidgetManager.getInstance(context)?.getAppWidgetInfo(id)?.provider == provider(context)

    fun hasWidgets(context: Context): Boolean =
        AppWidgetManager.getInstance(context)?.getAppWidgetIds(provider(context))?.isNotEmpty() == true

    fun updateAll(context: Context) {
        val manager = AppWidgetManager.getInstance(context) ?: return
        update(context, manager, manager.getAppWidgetIds(provider(context)))
    }

    @Suppress("DEPRECATION") // Stream large subscriptions instead of parcelling every row into the widget.
    fun update(context: Context, manager: AppWidgetManager, ids: IntArray) {
        if (ids.isEmpty()) return
        val localized = MyContextWrapper.wrap(context, SettingsManager.getLocale())
        val disguise = AppIconManager.current().takeIf { it.isDisguise }
        for (id in ids) {
            val options = manager.getAppWidgetOptions(id)
            if (disguise != null) {
                manager.updateAppWidget(id, LauncherWidgets.responsiveViews(options, defaultArea) { area ->
                    LauncherWidgets.neutral(localized, id, area, disguise.statIconRes, disguise.labelRes)
                })
                continue
            }
            val snapshot = ServerWidgetData.snapshot(id)
            manager.updateAppWidget(id, LauncherWidgets.responsiveViews(options, defaultArea) { area ->
                render(localized, id, area, snapshot)
            })
            // Android 17 converts the adapter asynchronously. A notification here can read and
            // republish the previous widget (including its navigation and VPN state).
            if (!convertsCollectionsAsynchronously) {
                manager.notifyAppWidgetViewDataChanged(id, R.id.widget_servers_list)
            }
        }
    }

    @Suppress("DEPRECATION")
    private fun render(context: Context, id: Int, area: WidgetArea, snapshot: ServerWidgetData.Snapshot): RemoteViews =
        RemoteViews(context.packageName, R.layout.widget_servers_list).apply {
            val large = serverWidgetShowsChips(area.width, area.height)
            val title = snapshot.activeName?.let { WidgetProfileLabel.from(it).name.ifBlank { it } }
                ?.takeUnless(String::isBlank) ?: context.getString(R.string.widget_no_profile)
            setTextViewText(R.id.widget_servers_active, title)
            setTextViewText(R.id.widget_servers_status, context.getString(
                if (snapshot.running) R.string.connection_connected else R.string.connection_not_connected
            ))
            setOnClickPendingIntent(R.id.widget_servers_header, LauncherWidgets.action(context, id, WidgetActionActivity.OPEN))
            LauncherWidgets.bindPower(context, this, id, snapshot.running, WidgetLayout.MINI)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S && large) {
                setTextViewTextSize(R.id.widget_servers_active, TypedValue.COMPLEX_UNIT_SP, 22f)
                setViewLayoutHeight(R.id.widget_servers_top, 65f, TypedValue.COMPLEX_UNIT_DIP)
                setViewLayoutWidth(R.id.widget_power, 55f, TypedValue.COMPLEX_UNIT_DIP)
                setViewLayoutHeight(R.id.widget_power, 55f, TypedValue.COMPLEX_UNIT_DIP)
            }
            bindNavigation(context, id, snapshot, large)

            val destination = snapshot.destination ?: EMPTY
            val adapterIntent = Intent(context, ServerWidgetRowsService::class.java)
                .setData(address("rows", id, destination))
                .putExtra(AppWidgetManager.EXTRA_APPWIDGET_ID, id)
            setRemoteAdapter(R.id.widget_servers_list, adapterIntent)
            val operation = if (snapshot.navigation.choosing) PICK_GROUP else PICK_SERVER
            val template = event(context, id, operation, destination).let {
                val flags = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) PendingIntent.FLAG_MUTABLE else 0
                PendingIntent.getBroadcast(context, 0, it, flags)
            }
            setPendingIntentTemplate(R.id.widget_servers_list, template)
            setEmptyView(R.id.widget_servers_list, R.id.widget_servers_empty)
            setTextViewText(R.id.widget_servers_empty, context.getString(
                if (snapshot.groups.isEmpty()) R.string.widget_list_no_groups else R.string.widget_list_no_servers
            ))
        }

    private fun RemoteViews.bindNavigation(context: Context, id: Int, snapshot: ServerWidgetData.Snapshot, large: Boolean) {
        val choosing = snapshot.navigation.choosing
        val current = snapshot.group
        val hasGroups = current != null
        setViewVisibility(R.id.widget_servers_nav, visibility(hasGroups))
        setViewVisibility(R.id.widget_servers_nav_back, visibility(choosing))
        setViewVisibility(R.id.widget_servers_nav_title, visibility(hasGroups && !large && !choosing))
        setViewVisibility(R.id.widget_servers_nav_chips, visibility(hasGroups && large && !choosing))
        if (current == null) return
        if (choosing) {
            setOnClickPendingIntent(R.id.widget_servers_back, click(context, id, SHOW_SERVERS))
        } else if (large) {
            val chips = serverWidgetChips(snapshot.groups.map { it.id }, current.id)
            chipViews.forEachIndexed { index, view ->
                val group = snapshot.groups.firstOrNull { it.id == chips.getOrNull(index) }
                setViewVisibility(view, visibility(group != null))
                if (group != null) {
                    setTextViewText(view, groupTitle(context, group.title))
                    setInt(view, "setBackgroundResource", if (group == current) R.drawable.bg_widget_choose_face else R.drawable.bg_widget_server_chip)
                    setOnClickPendingIntent(view, click(context, id, BROWSE_GROUP, group.id))
                }
            }
            setContentDescription(R.id.widget_servers_more, context.getString(R.string.widget_list_groups))
            setOnClickPendingIntent(R.id.widget_servers_more, click(context, id, SHOW_GROUPS))
        } else {
            val name = groupTitle(context, current.title)
            setTextViewText(R.id.widget_servers_nav_title, name)
            setContentDescription(R.id.widget_servers_nav_title, context.getString(R.string.widget_list_choose_group, name))
            setOnClickPendingIntent(R.id.widget_servers_nav_title, click(context, id, SHOW_GROUPS))
        }
    }

    fun handle(context: Context, intent: Intent) {
        if (intent.action !in setOf(SHOW_GROUPS, SHOW_SERVERS, BROWSE_GROUP, PICK_GROUP, PICK_SERVER)) return
        val id = intent.getIntExtra(AppWidgetManager.EXTRA_APPWIDGET_ID, AppWidgetManager.INVALID_APPWIDGET_ID)
        if (!owns(context, id) || AppIconManager.current().isDisguise) return
        val snapshot = ServerWidgetData.snapshot(id)
        val rendered = intent.data?.pathSegments?.getOrNull(1)
        val row = intent.getStringExtra(EXTRA_ROW)
        when (intent.action) {
            SHOW_GROUPS -> if (snapshot.groups.isNotEmpty()) ServerWidgetData.showGroups(id, true)
            SHOW_SERVERS -> ServerWidgetData.showGroups(id, false)
            BROWSE_GROUP, PICK_GROUP -> {
                val choosing = intent.action == PICK_GROUP
                if (snapshot.navigation.choosing != choosing || (choosing && rendered != ServerWidgetData.CHOOSER)) return
                val group = if (choosing) row else rendered
                val choice = snapshot.groups.firstOrNull { it.id == group } ?: return
                ServerWidgetData.browse(id, choice.id)
            }
            PICK_SERVER -> {
                if (row != null && ServerWidgetData.canSelect(snapshot, rendered, row)) {
                    WidgetProfiles.select(context, row)
                    WidgetProvider.refresh(context)
                }
                return
            }
        }
        AppWidgetManager.getInstance(context)?.let { update(context, it, intArrayOf(id)) }
    }

    fun groupTitle(context: Context, title: String): String = title.ifBlank { context.getString(R.string.widget_list_groups) }

    private fun visibility(visible: Boolean) = if (visible) View.VISIBLE else View.GONE

    private fun address(kind: String, id: Int, value: String? = null): Uri =
        Uri.Builder().scheme("shrimp-widget").authority(kind).appendPath(id.toString())
            .apply { value?.let(::appendPath) }.build()

    private fun event(context: Context, id: Int, action: String, value: String? = null): Intent =
        Intent(context, ServersWidgetProvider::class.java).setAction(action).setData(address("servers", id, value))
            .addFlags(Intent.FLAG_RECEIVER_FOREGROUND)
            .putExtra(AppWidgetManager.EXTRA_APPWIDGET_ID, id)

    private fun click(context: Context, id: Int, action: String, value: String? = null): PendingIntent =
        PendingIntent.getBroadcast(context, 0, event(context, id, action, value), PendingIntent.FLAG_IMMUTABLE)
}
