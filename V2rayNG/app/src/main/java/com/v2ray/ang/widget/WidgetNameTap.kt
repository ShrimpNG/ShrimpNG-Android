package com.v2ray.ang.widget

/** The launcher delivers separate clicks, so pair only clicks on the same name. */
internal class WidgetNameTap(private val timeoutMillis: Long) {
    private data class Click(val widgetId: Int, val target: String, val uptime: Long)
    private var first: Click? = null

    fun record(widgetId: Int, target: String, uptime: Long): Boolean {
        val double = first?.let {
            it.widgetId == widgetId && it.target == target && uptime - it.uptime in 0 until timeoutMillis
        } == true
        first = if (double) null else Click(widgetId, target, uptime)
        return double
    }

    fun clear() { first = null }
}
