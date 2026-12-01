package com.v2ray.ang.widget

import org.junit.Assert.assertEquals
import org.junit.Test

class WidgetPowerAppearanceTest {
    @Test fun `mini and both panels show the rotating flower when connected`() {
        for (layout in listOf(WidgetLayout.MINI, WidgetLayout.PANEL, WidgetLayout.PANEL_TALL)) {
            assertEquals(layout.name, WidgetPowerAppearance.ROTATING_FLOWER, layout.powerAppearance(running = true, allowMotion = true))
        }
    }

    @Test fun `the flower stays visible without motion and disappears when disconnected`() {
        for (layout in listOf(WidgetLayout.MINI, WidgetLayout.PANEL, WidgetLayout.PANEL_TALL, WidgetLayout.ORBIT)) {
            assertEquals(layout.name, WidgetPowerAppearance.STILL_FLOWER, layout.powerAppearance(running = true, allowMotion = false))
            assertEquals(layout.name, WidgetPowerAppearance.OFF, layout.powerAppearance(running = false, allowMotion = true))
        }
    }

    @Test fun `the intermediate controls keep their existing connected shape`() {
        for (layout in listOf(WidgetLayout.CONTROLS_ROW, WidgetLayout.CONTROLS_COLUMN)) {
            assertEquals(layout.name, WidgetPowerAppearance.SOLID, layout.powerAppearance(running = true, allowMotion = true))
            assertEquals(layout.name, WidgetPowerAppearance.SOLID, layout.powerAppearance(running = true, allowMotion = false))
            assertEquals(layout.name, WidgetPowerAppearance.OFF, layout.powerAppearance(running = false, allowMotion = false))
        }
    }
}
