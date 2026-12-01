package com.v2ray.ang.widget

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class AdaptiveWidgetLayoutTest {
    @Test fun `one cell keeps only power and uses the space without clipping`() {
        val narrow = WidgetArea(61f, 78f)
        assertEquals(WidgetLayout.MINI, narrow.layout)
        assertEquals(61f, narrow.miniFace, 0f)
        assertEquals(68f, WidgetArea(80f, 80f).miniFace, 0f)
    }

    @Test fun `two neighbouring cells arrange the same two controls along the available axis`() {
        assertEquals(WidgetLayout.CONTROLS_ROW, WidgetArea(155f, 75f).layout)
        assertEquals(WidgetLayout.CONTROLS_COLUMN, WidgetArea(62f, 155f).layout)
    }

    @Test fun `the square layout fits three shortcut targets around the disk`() {
        for (area in listOf(WidgetArea(136f, 150f), WidgetArea(164f, 177f), WidgetArea(201f, 154f))) {
            assertEquals(WidgetLayout.ORBIT, area.layout)
            val orbit = OrbitGeometry(area)
            assertEquals(orbit.diskLeft + orbit.diskSize / 2, orbit.flagCenterX, 0.01f)
            assertEquals(orbit.diskTop + orbit.diskSize / 2, orbit.flagCenterY, 0.01f)
            assertTrue(orbit.diskLeft + orbit.diskSize <= orbit.side)
            assertTrue(orbit.diskTop + orbit.diskSize <= orbit.side)
            assertTrue(orbit.pickLeft(2) + orbit.pickSize <= orbit.side)
            assertTrue(orbit.pickLeft(1) >= orbit.pickLeft(0) + orbit.pickSize)
            assertTrue(orbit.pickTop(0) + orbit.pickSize <= orbit.flagCenterY)
        }
    }

    @Test fun `a wide widget chooses a readable panel and uses the second row when available`() {
        assertEquals(WidgetLayout.PANEL, WidgetArea(254f, 78f).layout)
        assertEquals(WidgetLayout.PANEL_TALL, WidgetArea(254f, 160f).layout)
        assertEquals(WidgetLayout.CONTROLS_ROW, WidgetArea(212f, 69f).layout)
    }
}
