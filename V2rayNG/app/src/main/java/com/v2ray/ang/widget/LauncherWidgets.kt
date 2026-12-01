package com.v2ray.ang.widget

import android.app.PendingIntent
import android.appwidget.AppWidgetManager
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.database.ContentObserver
import android.graphics.Bitmap
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import android.provider.Settings
import android.text.TextPaint
import android.util.SizeF
import android.util.TypedValue
import android.view.View
import android.widget.RemoteViews
import androidx.annotation.RequiresApi
import androidx.core.os.BundleCompat
import com.v2ray.ang.R
import com.v2ray.ang.core.CoreServiceManager
import com.v2ray.ang.handler.AppIconManager
import com.v2ray.ang.handler.EmojiImages
import com.v2ray.ang.handler.EmojiStyle
import com.v2ray.ang.handler.SettingsManager
import com.v2ray.ang.receiver.OrbitWidgetProvider
import com.v2ray.ang.receiver.PanelWidgetProvider
import com.v2ray.ang.receiver.WidgetProvider
import com.v2ray.ang.util.MyContextWrapper
import kotlin.math.ceil
import kotlin.math.floor

internal object LauncherWidgets {
    const val MAX_PROFILES = 12
    private var animationScaleObserver: ContentObserver? = null

    // Catalog variants differ only in their starting size; host bounds still drive every pin.
    private val providers = mapOf(
        WidgetProvider::class.java.name to WidgetArea(64f, 64f),
        OrbitWidgetProvider::class.java.name to WidgetArea(156f, 156f),
        PanelWidgetProvider::class.java.name to WidgetArea(312f, 156f),
    )
    private data class FlagViews(val target: Int, val text: Int, val image: Int)
    private val orbitFlag = FlagViews(R.id.widget_profile, R.id.widget_center_flag_text, R.id.widget_center_flag_image)
    private val orbitPicks = listOf(
        FlagViews(R.id.widget_pick_one, R.id.widget_pick_one_text, R.id.widget_pick_one_image),
        FlagViews(R.id.widget_pick_two, R.id.widget_pick_two_text, R.id.widget_pick_two_image),
        FlagViews(R.id.widget_pick_three, R.id.widget_pick_three_text, R.id.widget_pick_three_image),
    )

    fun supportsProvider(context: Context, provider: ComponentName?): Boolean =
        provider?.packageName == context.packageName && provider.className in providers

    fun hasWidgets(context: Context): Boolean {
        val manager = AppWidgetManager.getInstance(context) ?: return false
        return providers.keys.any { manager.getAppWidgetIds(ComponentName(context.packageName, it)).isNotEmpty() }
    }

    fun updateAll(context: Context) {
        val manager = AppWidgetManager.getInstance(context) ?: return
        for (name in providers.keys) {
            val provider = ComponentName(context.packageName, name)
            update(context, manager, provider, manager.getAppWidgetIds(provider))
        }
    }

    fun update(context: Context, manager: AppWidgetManager, provider: ComponentName, ids: IntArray) {
        if (ids.isEmpty()) return
        val defaultArea = providers[provider.className] ?: return
        val localized = MyContextWrapper.wrap(context, SettingsManager.getLocale())
        val disguise = AppIconManager.current().takeIf { it.isDisguise }
        val session = CoreServiceManager.widgetSession.takeIf { disguise == null }
        val selected by lazy(LazyThreadSafetyMode.NONE) { WidgetProfiles.selected() }
        val guid by lazy(LazyThreadSafetyMode.NONE) { session?.guid ?: selected?.ref?.guid }
        val label by lazy(LazyThreadSafetyMode.NONE) { (session?.remarks ?: selected?.remarks)?.let(WidgetProfileLabel::from) }
        val images by lazy(LazyThreadSafetyMode.NONE) { EmojiImages.forStyle(context, EmojiStyle.current()) }
        val emoji by lazy(LazyThreadSafetyMode.NONE) { WidgetEmojiText(images?.let { it::forText }) }
        val caption by lazy(LazyThreadSafetyMode.NONE) { label?.shortName?.takeIf(String::isNotBlank)?.let(emoji::orbit) }
        for (id in ids) {
            val pins by lazy(LazyThreadSafetyMode.NONE) { WidgetProfiles.configured(id).take(orbitPicks.size) }
            val views = responsiveViews(manager.getAppWidgetOptions(id), defaultArea) { area ->
                if (disguise != null) {
                    neutral(localized, id, area, disguise.statIconRes, disguise.labelRes)
                } else {
                    val layout = if (Build.VERSION.SDK_INT < Build.VERSION_CODES.S && area.layout == WidgetLayout.ORBIT && minOf(area.width, area.height) < 156f) {
                        WidgetLayout.CONTROLS_ROW
                    } else area.layout
                    RemoteViews(context.packageName, layoutResource(layout)).apply {
                        bindPower(localized, this, id, session != null, layout)
                        when (layout) {
                            WidgetLayout.MINI -> if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) square(R.id.widget_power, area.miniFace)
                            WidgetLayout.CONTROLS_ROW, WidgetLayout.CONTROLS_COLUMN -> bindPicker(localized, this, id)
                            WidgetLayout.ORBIT -> bindOrbit(localized, this, area, id, guid, label, caption, pins, images)
                            WidgetLayout.PANEL, WidgetLayout.PANEL_TALL -> bindPanel(localized, this, area, layout, id, label, session?.elapsedBase, emoji)
                        }
                    }
                }
            }
            manager.updateAppWidget(id, views)
        }
    }

    fun neutral(context: Context, id: Int, area: WidgetArea, icon: Int, label: Int): RemoteViews =
        RemoteViews(context.packageName, R.layout.widget_neutral).apply {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) square(R.id.widget_power, area.miniFace)
            setImageViewResource(R.id.widget_power, icon)
            setContentDescription(R.id.widget_power, context.getString(label))
            setOnClickPendingIntent(R.id.widget_power, action(context, id, WidgetActionActivity.OPEN))
        }

    fun responsiveViews(options: Bundle, fallback: WidgetArea, render: (WidgetArea) -> RemoteViews): RemoteViews {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            val sizes = BundleCompat.getParcelableArrayList(options, AppWidgetManager.OPTION_APPWIDGET_SIZES, SizeF::class.java)
                .orEmpty().filter { it.width.isFinite() && it.height.isFinite() && it.width > 0f && it.height > 0f }.distinct()
            if (sizes.isNotEmpty()) {
                // Each size can refer to a different orientation or fold state.
                return RemoteViews(sizes.take(16).associateWith { render(WidgetArea(it.width, it.height)) })
            }
        }
        fun dp(key: String, default: Float) = options.getInt(key).takeIf { it > 0 }?.toFloat() ?: default
        val portrait = WidgetArea(dp(AppWidgetManager.OPTION_APPWIDGET_MIN_WIDTH, fallback.width), dp(AppWidgetManager.OPTION_APPWIDGET_MAX_HEIGHT, fallback.height))
        val landscape = WidgetArea(dp(AppWidgetManager.OPTION_APPWIDGET_MAX_WIDTH, fallback.width), dp(AppWidgetManager.OPTION_APPWIDGET_MIN_HEIGHT, fallback.height))
        return if (portrait == landscape) render(portrait) else RemoteViews(render(landscape), render(portrait))
    }

    private fun layoutResource(layout: WidgetLayout): Int = when (layout) {
        WidgetLayout.MINI -> R.layout.widget_switch
        WidgetLayout.CONTROLS_ROW -> R.layout.widget_controls_row
        WidgetLayout.CONTROLS_COLUMN -> R.layout.widget_controls_column
        WidgetLayout.ORBIT -> R.layout.widget_orbit
        WidgetLayout.PANEL -> R.layout.widget_panel
        WidgetLayout.PANEL_TALL -> R.layout.widget_panel_tall
    }

    fun bindPower(context: Context, views: RemoteViews, id: Int, running: Boolean, layout: WidgetLayout) {
        val appearance = layout.powerAppearance(running, running && layout.hasFlowerPower && widgetMotionAllowed(context))
        val background = when (appearance) {
            WidgetPowerAppearance.OFF -> when (layout) {
                WidgetLayout.ORBIT -> R.drawable.bg_widget_orbit_power_off
                WidgetLayout.MINI, WidgetLayout.PANEL, WidgetLayout.PANEL_TALL -> R.drawable.bg_widget_power_tonal_off
                else -> R.drawable.bg_widget_mini_off
            }
            WidgetPowerAppearance.SOLID -> R.drawable.bg_widget_power_on
            else -> 0
        }
        views.setInt(R.id.widget_power, "setBackgroundResource", background)
        if (layout.hasFlowerPower) bindFlowerPower(context, views, appearance)
        val icon = if (layout.hasFlowerPower) R.id.widget_power_icon else R.id.widget_power
        val tint = if (running) R.color.widget_on_primary else R.color.widget_ink
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            // Leave the resource IDs for the launcher to resolve in the current palette.
            views.setColorStateList(icon, "setImageTintList", tint)
        } else {
            views.setInt(icon, "setColorFilter", context.getColor(tint))
        }
        views.setContentDescription(R.id.widget_power, context.getString(if (running) R.string.widget_disconnect else R.string.widget_connect))
        views.setOnClickPendingIntent(R.id.widget_power, action(context, id, if (running) WidgetActionActivity.STOP else WidgetActionActivity.START))
    }

    private fun bindFlowerPower(context: Context, views: RemoteViews, appearance: WidgetPowerAppearance) {
        val still = if (appearance == WidgetPowerAppearance.STILL_FLOWER) R.drawable.ic_widget_orbit_power_flower else 0
        views.setInt(R.id.widget_power_face, "setBackgroundResource", still)
        val slot = R.id.widget_power_motion_slot
        views.removeAllViews(slot)
        if (appearance == WidgetPowerAppearance.ROTATING_FLOWER) {
            // Don't inflate an animator while the host's duration scale is zero. Such an
            // instance can stay frozen when the setting changes, even after hiding/showing it.
            val motion = RemoteViews(context.packageName, R.layout.widget_orbit_power_motion)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) views.addStableView(slot, motion, R.layout.widget_orbit_power_motion)
            else views.addView(slot, motion)
        }
        val press = if (appearance == WidgetPowerAppearance.OFF) 0 else R.drawable.bg_widget_orbit_power_press
        views.setInt(R.id.widget_power_icon, "setBackgroundResource", press)
    }

    private fun widgetMotionAllowed(context: Context): Boolean {
        val app = context.applicationContext
        val resolver = app.contentResolver
        val setting = Settings.Global.ANIMATOR_DURATION_SCALE
        if (animationScaleObserver == null) {
            // This process owns the running core but may not have an animator window session.
            val observer = object : ContentObserver(Handler(Looper.getMainLooper())) {
                override fun onChange(selfChange: Boolean) {
                    if (CoreServiceManager.widgetSession != null) WidgetProvider.refresh(app)
                }
            }
            resolver.registerContentObserver(Settings.Global.getUriFor(setting), false, observer)
            animationScaleObserver = observer
        }
        return Settings.Global.getFloat(resolver, setting, 1f) > 0f
    }

    private fun bindPicker(context: Context, views: RemoteViews, id: Int) {
        views.setContentDescription(R.id.widget_choose, context.getString(R.string.widget_servers))
        views.setOnClickPendingIntent(R.id.widget_choose, action(context, id, WidgetActionActivity.CHOOSE))
    }

    private fun bindOrbit(context: Context, views: RemoteViews, area: WidgetArea, id: Int, guid: String?, label: WidgetProfileLabel?, caption: WidgetEmojiText.Layers?, pins: List<WidgetProfiles.Pin>, images: EmojiImages?) {
        val geometry = OrbitGeometry(area)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            views.square(android.R.id.background, geometry.side)
            views.square(R.id.widget_disk, geometry.diskSize)
            views.position(R.id.widget_disk, geometry.diskLeft, geometry.diskTop)
            // The flag is centered in the disc, not in the whole widget frame.
            views.square(R.id.widget_profile, geometry.flagTarget)
            views.square(R.id.widget_power, geometry.powerSize)
        }
        views.setImageViewBitmap(R.id.widget_orbit_caption, caption?.ink)
        views.setImageViewBitmap(R.id.widget_orbit_caption_emoji, caption?.emoji)
        views.setViewVisibility(R.id.widget_orbit_name_target, if (caption == null) View.GONE else View.VISIBLE)
        if (caption != null) {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                views.setViewLayoutWidth(R.id.widget_orbit_name_target, geometry.diskSize * .61f, TypedValue.COMPLEX_UNIT_DIP)
                views.setViewLayoutHeight(R.id.widget_orbit_name_target, geometry.diskSize * .50f, TypedValue.COMPLEX_UNIT_DIP)
            }
            bindNameTap(context, views, R.id.widget_orbit_name_target, id, "orbit", label)
        }
        val noFlag = context.getString(R.string.widget_no_flag)
        val flag = label?.flag ?: noFlag
        views.bindFlag(orbitFlag.text, orbitFlag.image, flag, images?.forOrbitFlag(flag), geometry.flagSize, flagImageDp(context, geometry.flagSize))
        views.setContentDescription(R.id.widget_profile, openDescription(context, label))
        views.setOnClickPendingIntent(R.id.widget_profile, action(context, id, WidgetActionActivity.OPEN))
        for ((index, pickViews) in orbitPicks.withIndex()) {
            val view = pickViews.target
            val pin = pins.getOrNull(index)
            views.setViewVisibility(view, if (pin == null) View.INVISIBLE else View.VISIBLE)
            if (pin != null) {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                    views.square(view, geometry.pickSize)
                    views.position(view, geometry.pickLeft(index), geometry.pickTop(index))
                }
                val pick = WidgetProfileLabel.from(pin.entry.remarks)
                val pickFlag = pick.flag ?: noFlag
                views.bindFlag(pickViews.text, pickViews.image, pickFlag, images?.forOrbitFlag(pickFlag), geometry.pickFlagSize, flagImageDp(context, geometry.pickFlagSize))
                views.setInt(view, "setBackgroundResource", if (guid == pin.entry.ref.guid) R.drawable.bg_widget_mini_on else R.drawable.bg_widget_pick)
                views.setContentDescription(view, context.getString(R.string.widget_select_named, pick.name.ifBlank { pin.entry.remarks }))
                views.setOnClickPendingIntent(view, action(context, id, WidgetActionActivity.PICK, pin.saved.guid))
            }
        }
    }

    private fun bindPanel(context: Context, views: RemoteViews, area: WidgetArea, layout: WidgetLayout, id: Int, label: WidgetProfileLabel?, base: Long?, emoji: WidgetEmojiText) {
        val short = layout == WidgetLayout.PANEL
        val adaptive = Build.VERSION.SDK_INT >= Build.VERSION_CODES.S
        val powerDp = if (adaptive) (area.height - 10f).coerceIn(1f, 54f) else 54f
        val pickerDp = if (adaptive) (area.height - 10f).coerceIn(1f, 48f) else 48f
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            if (short) {
                views.setViewLayoutHeight(android.R.id.background, area.height.coerceAtMost(76f), TypedValue.COMPLEX_UNIT_DIP)
                views.square(R.id.widget_power, powerDp)
                views.square(R.id.widget_choose, pickerDp)
            }
        }
        val name = label?.name?.takeIf { it.isNotBlank() } ?: context.getString(R.string.widget_no_profile)
        val flag = label?.flag ?: context.getString(R.string.widget_no_flag)
        val flagImage = emoji.glyph(flag)
        val textSp = if (short || !adaptive) 17f else 23f
        val metrics = context.resources.displayMetrics
        val textPx = TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_SP, textSp, metrics)
        val flagDp = if (adaptive) flagImageDp(context, textSp) else 20f
        views.bindFlag(R.id.widget_flag, R.id.widget_flag_image, flag, flagImage, textSp, flagDp)
        // Match the panel XML: card padding, the two 5 dp control margins, and flag margin.
        val reservedDp = (if (short) 12f + 5f + 10f + powerDp + pickerDp else 2f * (12f + 6f)) + 5f
        val flagWidth = flagImage?.let { ceil(flagDp * metrics.density) }
            ?: ceil(TextPaint().apply { textSize = textPx }.measureText(flag))
        val nameWidth = floor((area.width - reservedDp) * metrics.density - flagWidth).toInt()
        val rendered = emoji.title(name, nameWidth, textPx)
        if (adaptive) views.setTextViewTextSize(R.id.widget_name, TypedValue.COMPLEX_UNIT_SP, textSp)
        views.setTextViewText(R.id.widget_name, name)
        views.setViewVisibility(R.id.widget_name, if (rendered == null) View.VISIBLE else View.GONE)
        views.setViewVisibility(R.id.widget_name_ink, if (rendered == null) View.GONE else View.VISIBLE)
        views.setViewVisibility(R.id.widget_name_emoji, if (rendered?.emoji == null) View.GONE else View.VISIBLE)
        views.setImageViewBitmap(R.id.widget_name_ink, rendered?.ink)
        views.setImageViewBitmap(R.id.widget_name_emoji, rendered?.emoji)
        views.setTextViewText(R.id.widget_status, context.getString(if (base != null) R.string.connection_connected else R.string.connection_not_connected))
        views.setViewVisibility(R.id.widget_timer, if (base == null) View.GONE else View.VISIBLE)
        views.setChronometer(R.id.widget_timer, base ?: SystemClock.elapsedRealtime(), " · %s", base != null)
        views.setContentDescription(R.id.widget_profile, openDescription(context, label))
        views.setOnClickPendingIntent(R.id.widget_profile, action(context, id, WidgetActionActivity.OPEN))
        bindNameTap(context, views, R.id.widget_panel_name_target, id, "panel", label)
        bindPicker(context, views, id)
    }

    private fun flagImageDp(context: Context, textSp: Float): Float = context.resources.displayMetrics.let {
        TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_SP, textSp, it) / it.density * 1.17f
    }

    private fun RemoteViews.bindFlag(textView: Int, imageView: Int, flag: String, bitmap: Bitmap?, textSp: Float, imageDp: Float) {
        setViewVisibility(textView, if (bitmap == null) View.VISIBLE else View.GONE)
        setViewVisibility(imageView, if (bitmap == null) View.GONE else View.VISIBLE)
        setImageViewBitmap(imageView, bitmap)
        if (bitmap == null) setTextViewText(textView, flag)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            if (bitmap == null) setTextViewTextSize(textView, TypedValue.COMPLEX_UNIT_SP, textSp)
            else square(imageView, imageDp)
        }
    }

    private fun bindNameTap(context: Context, views: RemoteViews, view: Int, id: Int, target: String, label: WidgetProfileLabel?) {
        val intent = Intent(context, WidgetProvider::class.java).setAction(WidgetProvider.PROFILE_NAME_TAP)
            .setData(Uri.Builder().scheme("shrimp-widget").authority("name").appendPath(id.toString()).appendPath(target).build())
            .addFlags(Intent.FLAG_RECEIVER_FOREGROUND)
            .putExtra(AppWidgetManager.EXTRA_APPWIDGET_ID, id)
        views.setContentDescription(view, openDescription(context, label))
        views.setOnClickPendingIntent(view, PendingIntent.getBroadcast(context, 0, intent, PendingIntent.FLAG_IMMUTABLE))
    }

    private fun openDescription(context: Context, label: WidgetProfileLabel?): String =
        label?.name?.takeIf { it.isNotBlank() }?.let { context.getString(R.string.widget_open_named, it) }
            ?: context.getString(R.string.widget_no_profile)

    fun action(context: Context, id: Int, action: String, guid: String? = null): PendingIntent {
        val intent = Intent(context, WidgetActionActivity::class.java).setAction(action)
            .setData(Uri.Builder().scheme("shrimp-widget").authority("action").appendPath(id.toString())
                .apply { if (guid != null) appendPath(guid) }.build())
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_EXCLUDE_FROM_RECENTS)
            .putExtra(AppWidgetManager.EXTRA_APPWIDGET_ID, id)
            .putExtra(WidgetActionActivity.EXTRA_PROFILE, guid)
        return PendingIntent.getActivity(context, 0, intent, PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
    }


    @RequiresApi(Build.VERSION_CODES.S)
    private fun RemoteViews.square(view: Int, size: Float) {
        setViewLayoutWidth(view, size, TypedValue.COMPLEX_UNIT_DIP)
        setViewLayoutHeight(view, size, TypedValue.COMPLEX_UNIT_DIP)
    }

    @RequiresApi(Build.VERSION_CODES.S)
    private fun RemoteViews.position(view: Int, x: Float, y: Float) {
        setViewLayoutMargin(view, RemoteViews.MARGIN_LEFT, x, TypedValue.COMPLEX_UNIT_DIP)
        setViewLayoutMargin(view, RemoteViews.MARGIN_TOP, y, TypedValue.COMPLEX_UNIT_DIP)
    }
}
