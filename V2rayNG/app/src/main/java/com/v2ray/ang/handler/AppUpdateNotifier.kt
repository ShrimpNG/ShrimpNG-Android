package com.v2ray.ang.handler

import android.annotation.SuppressLint
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import com.v2ray.ang.AppConfig
import com.v2ray.ang.BuildConfig
import com.v2ray.ang.R
import com.v2ray.ang.enums.AppIconVariant
import com.v2ray.ang.ui.DecoyCalculatorActivity
import com.v2ray.ang.ui.UpdatesActivity
import com.v2ray.ang.util.LogUtil
import com.v2ray.ang.util.UpdateNotesFormatter

/**
 * The one notification about a new version: posted when the user has something to do — the
 * update can't go in by itself, or Android asked for a confirmation. Once per version.
 *
 * Only the dedicated calculator build can show a generic notice under the disguise. Android
 * displays the APK's application label in the notification header, not the launcher alias.
 */
object AppUpdateNotifier {

    private const val CHANNEL_ID = "app_update_channel"
    private const val NOTIFICATION_ID = 3900

    internal data class Presentation(
        val title: Int,
        val fallbackText: Int,
        val action: Int,
        val includeReleaseDetails: Boolean,
    )

    internal fun presentation(
        disguised: Boolean,
        ready: Boolean,
        neutralApplicationLabel: Boolean = BuildConfig.DISGUISE_BY_DEFAULT,
    ): Presentation? = if (disguised && !neutralApplicationLabel) {
        null
    } else if (disguised) {
        Presentation(
            R.string.update_title,
            if (ready) R.string.update_ready else R.string.update_badge,
            R.string.update_action_open,
            includeReleaseDetails = false,
        )
    } else {
        Presentation(
            if (ready) R.string.update_notify_ready_title else R.string.update_notify_available_title,
            R.string.update_notify_text,
            if (ready) R.string.update_action_install else R.string.update_action_open,
            includeReleaseDetails = true,
        )
    }

    fun notifyAvailable(context: Context, available: AppUpdateManager.Available, ready: Boolean, force: Boolean = false) {
        val versionCode = available.manifest.versionCode
        try {
            withUpdateNoticeLock(context.filesDir) {
                if (!force && MmkvManager.decodeSettingsLong(AppConfig.PREF_UPDATE_NOTIFIED, 0L) >= versionCode) return@withUpdateNoticeLock
                val variant = AppIconManager.notificationVariant(context)
                val notice = presentation(variant.isDisguise, ready) ?: return@withUpdateNoticeLock
                if (!NotificationManagerCompat.from(context).areNotificationsEnabled()) return@withUpdateNoticeLock
                post(context, available, variant, notice)
                MmkvManager.encodeSettings(AppConfig.PREF_UPDATE_NOTIFIED, versionCode)
            }
        } catch (e: Exception) {
            LogUtil.w(AppConfig.TAG, "AppUpdate: notification not posted: ${e.message}")
        }
    }

    fun cancel(context: Context) = NotificationManagerCompat.from(context).cancel(NOTIFICATION_ID)

    @SuppressLint("MissingPermission") // areNotificationsEnabled checked by the caller
    private fun post(context: Context, available: AppUpdateManager.Available, variant: AppIconVariant, notice: Presentation) {
        ensureChannel(context)
        val manifest = available.manifest
        val fallbackText = context.getString(notice.fallbackText)
        val title = if (notice.includeReleaseDetails) context.getString(notice.title, manifest.versionName)
            else context.getString(notice.title)
        val text = if (notice.includeReleaseDetails) {
            UpdateNotesFormatter.plain(AppUpdateManager.localized(manifest.notes)).ifBlank { fallbackText }
        } else fallbackText
        val target = if (variant.isDisguise) {
            Intent(context, DecoyCalculatorActivity::class.java).setAction(DecoyCalculatorActivity.ACTION_OPEN_UPDATES)
        } else Intent(context, UpdatesActivity::class.java)
        val open = PendingIntent.getActivity(
            context, NOTIFICATION_ID,
            target.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        val builder = NotificationCompat.Builder(context, CHANNEL_ID)
            .setSmallIcon(variant.statIconRes)
            .setColor(variant.notificationColor)
            .setContentTitle(title)
            .setContentText(text.lineSequence().first())
            .setContentIntent(open)
            .setAutoCancel(true)
            .setPriority(if (manifest.critical) NotificationCompat.PRIORITY_HIGH else NotificationCompat.PRIORITY_DEFAULT)
            .addAction(0, context.getString(notice.action), open)
        if (notice.includeReleaseDetails) builder.setStyle(NotificationCompat.BigTextStyle().bigText(text))
        NotificationManagerCompat.from(context).notify(NOTIFICATION_ID, builder.build())
    }

    private fun ensureChannel(context: Context) {
        val manager = context.getSystemService(NotificationManager::class.java)
        if (manager.getNotificationChannel(CHANNEL_ID) != null) return
        manager.createNotificationChannel(
            NotificationChannel(CHANNEL_ID, context.getString(R.string.update_notify_channel), NotificationManager.IMPORTANCE_DEFAULT)
        )
    }
}
