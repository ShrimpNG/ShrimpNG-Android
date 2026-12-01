package com.v2ray.ang.widget

import kotlin.math.min

internal enum class WidgetLayout(val hasFlowerPower: Boolean = false) {
    MINI(true), CONTROLS_ROW, CONTROLS_COLUMN, ORBIT(true), PANEL(true), PANEL_TALL(true),
}

/** Sizes are the usable bounds reported by the host, not a count of launcher cells. */
internal data class WidgetArea(val width: Float, val height: Float) {
    val layout: WidgetLayout
        get() = when {
            width >= 226f && height >= 132f -> WidgetLayout.PANEL_TALL
            width >= 226f -> WidgetLayout.PANEL
            min(width, height) >= 132f -> WidgetLayout.ORBIT
            width >= 112f -> WidgetLayout.CONTROLS_ROW
            height >= 112f -> WidgetLayout.CONTROLS_COLUMN
            else -> WidgetLayout.MINI
        }

    val miniFace: Float get() = min(width, height).coerceAtMost(68f)
}

internal class OrbitGeometry(area: WidgetArea) {
    val side = min(area.width, area.height).coerceAtMost(220f)
    val diskSize = side * 0.88f
    val diskLeft = side * 0.045f
    val diskTop = side - diskSize
    val flagCenterX = diskLeft + diskSize / 2
    val flagCenterY = diskTop + diskSize / 2
    val flagTarget = (side * 0.38f).coerceIn(48f, 76f)
    val flagSize = (side * 0.285f).coerceIn(34f, 55f)
    val powerSize = (side * 0.33f).coerceIn(48f, 64f)
    val pickSize = min(48f, (side - 4f) / 3f)
    val pickFlagSize = (pickSize * 0.57f).coerceAtMost(28f)

    fun pickLeft(index: Int): Float = index * (pickSize + min(4f, (side - 3f * pickSize) / 2f))
    fun pickTop(index: Int): Float = side * when (index) {
        0 -> 0.15f
        1 -> 0.055f
        else -> 0f
    }
}
