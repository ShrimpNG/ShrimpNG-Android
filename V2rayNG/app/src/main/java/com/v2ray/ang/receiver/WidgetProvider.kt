package com.v2ray.ang.receiver

import android.appwidget.AppWidgetManager
import android.appwidget.AppWidgetProvider
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import android.view.ViewConfiguration
import com.v2ray.ang.widget.LauncherWidgets
import com.v2ray.ang.widget.ServerListWidgets
import com.v2ray.ang.widget.ServerWidgetData
import com.v2ray.ang.widget.WidgetActionActivity
import com.v2ray.ang.widget.WidgetNameTap
import com.v2ray.ang.widget.WidgetProfiles

/** The original power widget's component is the entry point for the resizable widget. */
class WidgetProvider : LauncherWidgetProvider() {
    override fun onReceive(context: Context, intent: Intent) {
        super.onReceive(context, intent)
        when (intent.action) {
            REFRESH, Intent.ACTION_LOCALE_CHANGED -> {
                LauncherWidgets.updateAll(context)
                ServerListWidgets.updateAll(context)
            }
            PROFILE_NAME_TAP -> handleNameTap(context.applicationContext, intent)
        }
    }

    companion object {
        private const val REFRESH = "com.v2ray.ang.widget.REFRESH"
        internal const val PROFILE_NAME_TAP = "com.v2ray.ang.widget.PROFILE_NAME_TAP"
        private val timeout = ViewConfiguration.getDoubleTapTimeout().toLong()
        private val taps = WidgetNameTap(timeout)
        private val handler = Handler(Looper.getMainLooper())
        private var singleTap: Runnable? = null

        private fun handleNameTap(context: Context, intent: Intent) {
            val id = intent.getIntExtra(AppWidgetManager.EXTRA_APPWIDGET_ID, AppWidgetManager.INVALID_APPWIDGET_ID)
            val target = intent.data?.lastPathSegment ?: return
            val provider = AppWidgetManager.getInstance(context)?.getAppWidgetInfo(id)?.provider
            if (!LauncherWidgets.supportsProvider(context, provider)) return

            singleTap?.let(handler::removeCallbacks)
            singleTap = null
            if (taps.record(id, target, SystemClock.uptimeMillis())) {
                launchProfileAction(context, id, WidgetActionActivity.EDIT)
            } else {
                // Keep Home visible so the launcher can deliver a second click. The launch is a
                // direct response to the foreground launcher's widget PendingIntent.
                singleTap = Runnable {
                    cancelNameTap()
                    launchProfileAction(context, id, WidgetActionActivity.OPEN)
                }.also { handler.postDelayed(it, timeout) }
            }
        }

        private fun launchProfileAction(context: Context, id: Int, action: String) {
            context.startActivity(Intent(context, WidgetActionActivity::class.java).setAction(action)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_EXCLUDE_FROM_RECENTS)
                .putExtra(AppWidgetManager.EXTRA_APPWIDGET_ID, id))
        }

        internal fun cancelNameTap() {
            singleTap?.let(handler::removeCallbacks)
            singleTap = null
            taps.clear()
        }

        internal fun refresh(context: Context) {
            if (!LauncherWidgets.hasWidgets(context) && !ServerListWidgets.hasWidgets(context)) return
            context.sendBroadcast(Intent(context, WidgetProvider::class.java).setAction(REFRESH))
        }
    }
}

class OrbitWidgetProvider : LauncherWidgetProvider()
class PanelWidgetProvider : LauncherWidgetProvider()

class ServersWidgetProvider : AppWidgetProvider() {
    override fun onReceive(context: Context, intent: Intent) {
        super.onReceive(context, intent)
        ServerListWidgets.handle(context, intent)
    }

    override fun onUpdate(context: Context, manager: AppWidgetManager, appWidgetIds: IntArray) {
        ServerListWidgets.update(context, manager, appWidgetIds)
    }

    override fun onAppWidgetOptionsChanged(context: Context, manager: AppWidgetManager, id: Int, options: Bundle) {
        onUpdate(context, manager, intArrayOf(id))
    }

    override fun onDeleted(context: Context, appWidgetIds: IntArray) {
        appWidgetIds.forEach(ServerWidgetData::delete)
    }
}

abstract class LauncherWidgetProvider : AppWidgetProvider() {
    override fun onUpdate(context: Context, manager: AppWidgetManager, appWidgetIds: IntArray) {
        LauncherWidgets.update(context, manager, ComponentName(context, javaClass), appWidgetIds)
    }

    override fun onAppWidgetOptionsChanged(context: Context, manager: AppWidgetManager, id: Int, options: Bundle) {
        onUpdate(context, manager, intArrayOf(id))
    }

    override fun onDeleted(context: Context, appWidgetIds: IntArray) {
        appWidgetIds.forEach(WidgetProfiles::delete)
    }
}
