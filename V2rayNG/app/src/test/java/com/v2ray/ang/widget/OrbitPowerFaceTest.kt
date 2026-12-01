package com.v2ray.ang.widget

import org.junit.Assert.assertEquals
import org.junit.Test

class OrbitPowerFaceTest {
    @Test fun `an idle connection always uses the circle`() {
        assertEquals(WidgetPowerAppearance.OFF, WidgetLayout.ORBIT.powerAppearance(running = false, allowMotion = false))
        assertEquals(WidgetPowerAppearance.OFF, WidgetLayout.ORBIT.powerAppearance(running = false, allowMotion = true))
    }

    @Test fun `a running connection uses a rotating flower when motion is allowed`() {
        assertEquals(WidgetPowerAppearance.ROTATING_FLOWER, WidgetLayout.ORBIT.powerAppearance(running = true, allowMotion = true))
    }

    @Test fun `a running connection keeps its shape when motion is disabled`() {
        assertEquals(WidgetPowerAppearance.STILL_FLOWER, WidgetLayout.ORBIT.powerAppearance(running = true, allowMotion = false))
    }
}
