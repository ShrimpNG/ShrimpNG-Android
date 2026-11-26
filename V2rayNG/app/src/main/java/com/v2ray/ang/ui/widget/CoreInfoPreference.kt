package com.v2ray.ang.ui.widget

import android.content.Context
import android.graphics.Typeface
import android.text.SpannableString
import android.text.Spanned
import android.text.style.ForegroundColorSpan
import android.text.style.StyleSpan
import android.util.AttributeSet
import android.widget.TextView
import androidx.preference.Preference
import androidx.preference.PreferenceViewHolder
import com.google.android.material.color.MaterialColors
import com.v2ray.ang.AppConfig
import com.v2ray.ang.R
import com.v2ray.ang.core.CoreEngine
import com.v2ray.ang.handler.MmkvManager
import com.v2ray.ang.util.Utils

/**
 * The line under the core picker: "Currently using the ryNet core · GitHub", the button opening
 * that core's source. While a connection runs it names the core that really carries it (Xray
 * where ryNet cannot), otherwise the one picked; [refresh] once either may have changed.
 */
class CoreInfoPreference(context: Context, attrs: AttributeSet?) :
    Preference(context, attrs), GroupedPreferenceFragment.Untiled {

    init {
        layoutResource = R.layout.preference_core_info
        isPersistent = false
        isSelectable = false
    }

    /**
     * The picker's value, [AppConfig.CORE_ENGINE_RYNET] or [AppConfig.CORE_ENGINE_XRAY], set as it
     * changes (it is stored only after its listener returns); null reads the setting.
     */
    var engine: String? = null
        set(value) {
            field = value
            notifyChanged()
        }

    fun refresh() = notifyChanged()

    private fun shownIsXray(): Boolean {
        runningEngine()?.let { return it == AppConfig.CORE_ENGINE_XRAY }
        return when (val picked = engine) {
            null -> CoreEngine.preferred() == CoreEngine.Kind.XRAY
            else -> picked == AppConfig.CORE_ENGINE_XRAY
        }
    }

    /**
     * The core of the running connection, or null when none runs. The service process is
     * killed without a word by an app update or a crash, leaving its last value behind; it
     * counts only while one of this app's services runs in a process with that pid. The
     * service list is what Android still shows an app about its own other processes:
     * getRunningAppProcesses lists only the caller, and their /proc entries are hidden.
     */
    @Suppress("DEPRECATION")
    private fun runningEngine(): String? {
        val value = MmkvManager.decodeSettingsString(AppConfig.PREF_CORE_ENGINE_RUNNING).orEmpty()
        val engine = value.substringBefore(':')
        val pid = value.substringAfter(':', "").toIntOrNull() ?: return null
        val am = context.getSystemService(Context.ACTIVITY_SERVICE) as? android.app.ActivityManager ?: return null
        val alive = runCatching {
            am.getRunningServices(Int.MAX_VALUE).orEmpty().any { it.pid == pid && it.started }
        }.getOrDefault(false)
        return engine.takeIf { alive && it.isNotEmpty() }
    }

    override fun onBindViewHolder(holder: PreferenceViewHolder) {
        super.onBindViewHolder(holder)
        holder.isDividerAllowedAbove = false
        holder.isDividerAllowedBelow = false
        val xray = shownIsXray()
        val name = if (xray) CoreEngine.XRAY_NAME else CoreEngine.RYNET_NAME
        val text = context.getString(R.string.core_in_use, name)
        val tv = holder.findViewById(R.id.tv_core_in_use) as TextView
        tv.text = SpannableString(text).apply {
            val at = text.lastIndexOf(name)
            if (at >= 0) {
                setSpan(StyleSpan(Typeface.BOLD), at, at + name.length, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
                val onSurface = MaterialColors.getColor(tv, com.google.android.material.R.attr.colorOnSurface)
                setSpan(ForegroundColorSpan(onSurface), at, at + name.length, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
            }
        }
        holder.findViewById(R.id.btn_core_github).setOnClickListener {
            Utils.openUri(context, if (xray) AppConfig.XRAY_SOURCE_URL else AppConfig.RYNET_SOURCE_URL)
        }
    }
}
