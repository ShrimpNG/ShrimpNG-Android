package com.v2ray.ang.widget

internal data class ServerWidgetNavigation(val saved: String? = null, val choosing: Boolean = false) {
    fun subscription(visible: List<String>, active: String?): String? =
        saved?.takeIf(visible::contains) ?: active?.takeIf(visible::contains) ?: visible.firstOrNull()

    fun allowsServerRow(visibleSubscription: String?, renderedSubscription: String?): Boolean =
        !choosing && visibleSubscription != null && visibleSubscription == renderedSubscription
}

internal fun serverWidgetChips(visible: List<String>, current: String?): List<String> {
    val first = visible.firstOrNull() ?: return emptyList()
    val second = current?.takeIf { it != first && it in visible } ?: visible.getOrNull(1)
    return listOfNotNull(first, second)
}

internal fun serverWidgetActiveGuid(confirmed: String?, selected: String?): String? = confirmed ?: selected

internal fun serverWidgetShowsChips(width: Float, height: Float): Boolean = width >= 300f && height >= 285f
