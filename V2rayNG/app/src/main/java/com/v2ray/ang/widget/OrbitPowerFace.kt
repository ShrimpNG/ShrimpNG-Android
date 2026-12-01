package com.v2ray.ang.widget

internal enum class WidgetPowerAppearance { OFF, SOLID, STILL_FLOWER, ROTATING_FLOWER }

internal fun WidgetLayout.powerAppearance(running: Boolean, allowMotion: Boolean): WidgetPowerAppearance = when {
    !running -> WidgetPowerAppearance.OFF
    !hasFlowerPower -> WidgetPowerAppearance.SOLID
    allowMotion -> WidgetPowerAppearance.ROTATING_FLOWER
    else -> WidgetPowerAppearance.STILL_FLOWER
}
