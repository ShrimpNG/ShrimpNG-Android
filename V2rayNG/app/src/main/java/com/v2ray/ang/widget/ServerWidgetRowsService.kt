package com.v2ray.ang.widget

import android.appwidget.AppWidgetManager
import android.content.Intent
import android.view.View
import android.widget.RemoteViews
import android.widget.RemoteViewsService
import com.v2ray.ang.R
import com.v2ray.ang.handler.AppIconManager
import com.v2ray.ang.handler.EmojiImages
import com.v2ray.ang.handler.EmojiStyle
import com.v2ray.ang.handler.SettingsManager
import com.v2ray.ang.util.MyContextWrapper

/** Launcher rows are requested as needed; the widget update never carries a whole subscription. */
class ServerWidgetRowsService : RemoteViewsService() {
    override fun onGetViewFactory(intent: Intent): RemoteViewsFactory = Rows(
        intent.getIntExtra(AppWidgetManager.EXTRA_APPWIDGET_ID, AppWidgetManager.INVALID_APPWIDGET_ID),
        intent.data?.pathSegments?.getOrNull(1).orEmpty(),
    )

    private inner class Rows(private val id: Int, private val destination: String) : RemoteViewsFactory {
        private var rows = emptyList<ServerWidgetData.Row>()
        private var emoji: EmojiImages? = null
        private var context = applicationContext
        private val choosing get() = destination == ServerWidgetData.CHOOSER

        override fun onCreate() = Unit

        override fun onDataSetChanged() {
            if (!ServerListWidgets.convertsCollectionsAsynchronously) readRows()
        }

        private fun readRows() {
            context = MyContextWrapper.wrap(applicationContext, SettingsManager.getLocale())
            if (!ServerListWidgets.owns(context, id) || AppIconManager.current().isDisguise) {
                rows = emptyList()
                emoji = null
                return
            }
            emoji = if (choosing) null else EmojiImages.forStyle(context, EmojiStyle.current())
            rows = ServerWidgetData.rows(ServerWidgetData.snapshot(id), destination)
        }

        override fun onDestroy() {
            rows = emptyList()
            emoji = null
        }

        override fun getCount(): Int {
            // Android 17 may reuse a bound factory without calling onDataSetChanged when a
            // complete widget is updated. Conversion still calls getCount to build the list.
            if (ServerListWidgets.convertsCollectionsAsynchronously) readRows()
            return rows.size
        }
        override fun getViewTypeCount(): Int = 1
        override fun getLoadingView(): RemoteViews? = null
        override fun hasStableIds(): Boolean = true
        override fun getItemId(position: Int): Long = rows.getOrNull(position)?.id
            ?.fold(1125899906842597L) { hash, char -> 31L * hash + char.code } ?: 0L

        override fun getViewAt(position: Int): RemoteViews? {
            val row = rows.getOrNull(position) ?: return null
            if (AppIconManager.current().isDisguise) return null
            val label = if (choosing) null else WidgetProfileLabel.from(row.title)
            val name = if (choosing) ServerListWidgets.groupTitle(context, row.title) else
                label?.name?.ifBlank { row.title }?.ifBlank { context.getString(R.string.widget_list_unnamed_server) }
            val flag = label?.flag ?: context.getString(R.string.widget_no_flag)
            val image = if (choosing) null else emoji?.forText(flag)
            return RemoteViews(packageName, R.layout.widget_server_row).apply {
                setTextViewText(R.id.widget_server_row_title, name)
                setViewVisibility(R.id.widget_server_row_flag, if (choosing) View.GONE else View.VISIBLE)
                setTextViewText(R.id.widget_server_row_flag_text, flag)
                setViewVisibility(R.id.widget_server_row_flag_text, if (image == null) View.VISIBLE else View.GONE)
                setImageViewBitmap(R.id.widget_server_row_flag_image, image)
                setViewVisibility(R.id.widget_server_row_flag_image, if (image == null) View.GONE else View.VISIBLE)
                setViewVisibility(R.id.widget_server_row_mark, if (row.selected) View.VISIBLE else View.INVISIBLE)
                setInt(R.id.widget_server_row, "setBackgroundResource", if (row.selected) R.drawable.bg_widget_server_row_selected else R.drawable.bg_widget_server_row)
                setContentDescription(R.id.widget_server_row, if (row.selected) context.getString(R.string.widget_list_selected_row, name) else null)
                setOnClickFillInIntent(R.id.widget_server_row, Intent().putExtra(ServerListWidgets.EXTRA_ROW, row.id))
            }
        }
    }
}
