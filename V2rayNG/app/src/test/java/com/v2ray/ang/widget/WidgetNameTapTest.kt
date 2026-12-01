package com.v2ray.ang.widget

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class WidgetNameTapTest {
    private val taps = WidgetNameTap(300)

    @Test fun `only a second quick tap on the same widget name opens the editor`() {
        assertFalse(taps.record(7, "orbit", 1000))
        assertTrue(taps.record(7, "orbit", 1140))
        assertFalse(taps.record(7, "orbit", 1250))
    }

    @Test fun `a late second tap starts a new gesture`() {
        assertFalse(taps.record(7, "panel", 1000))
        assertFalse(taps.record(7, "panel", 1300))
        assertTrue(taps.record(7, "panel", 1460))
    }

    @Test fun `taps on different widgets or different layouts do not combine`() {
        assertFalse(taps.record(7, "orbit", 1000))
        assertFalse(taps.record(8, "orbit", 1100))
        assertFalse(taps.record(8, "panel", 1200))
        assertTrue(taps.record(8, "panel", 1300))
    }

    @Test fun `a different action cancels a pending name tap`() {
        assertFalse(taps.record(7, "orbit", 1000))
        taps.clear()
        assertFalse(taps.record(7, "orbit", 1140))
    }
}
