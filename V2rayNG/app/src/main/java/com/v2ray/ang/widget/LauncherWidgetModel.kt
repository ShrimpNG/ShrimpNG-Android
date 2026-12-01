package com.v2ray.ang.widget

import com.google.gson.annotations.SerializedName

internal enum class WidgetToggle { STOP, OPEN_APP, REQUEST_CONSENT, START }

internal fun widgetToggle(running: Boolean, hasProfile: Boolean, needsConsent: Boolean): WidgetToggle = when {
    running -> WidgetToggle.STOP
    !hasProfile -> WidgetToggle.OPEN_APP
    needsConsent -> WidgetToggle.REQUEST_CONSENT
    else -> WidgetToggle.START
}

/** Subscription refreshes replace GUIDs. Never guess which of two same-name rows to use. */
internal data class WidgetProfileRef(@SerializedName("guid") val guid: String, @SerializedName("key") val key: String) {
    fun resolve(candidates: List<WidgetProfileRef>): WidgetProfileRef? =
        candidates.firstOrNull { it.guid == guid } ?: if (key.startsWith('|')) null
        else candidates.singleOrNull { it.key == key }
}

internal data class WidgetProfileLabel(val flag: String?, val name: String, val shortName: String) {
    companion object {
        private val leadingFlag = Regex("""^\p{Cf}*([\x{1F1E6}-\x{1F1FF}]{2})\s*""")

        fun from(remarks: String): WidgetProfileLabel {
            val text = remarks.trim()
            val flag = leadingFlag.find(text)
            val name = if (flag == null) text else text.substring(flag.range.last + 1).trim()
            val shortName = name.split(" · ", " | ", " — ", limit = 2).first()
            return WidgetProfileLabel(flag?.groupValues?.get(1), name, shortName)
        }
    }
}
