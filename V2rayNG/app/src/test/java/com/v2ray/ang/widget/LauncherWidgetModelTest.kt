package com.v2ray.ang.widget

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class LauncherWidgetModelTest {
    @Test fun `the first tap asks for Android consent rather than attempting a start`() {
        assertEquals(WidgetToggle.REQUEST_CONSENT, widgetToggle(running = false, hasProfile = true, needsConsent = true))
    }

    @Test fun `stop does not depend on the selected profile or a permission check`() {
        assertEquals(WidgetToggle.STOP, widgetToggle(running = true, hasProfile = false, needsConsent = true))
    }

    @Test fun `a widget cannot start without a valid profile`() {
        assertEquals(WidgetToggle.OPEN_APP, widgetToggle(running = false, hasProfile = false, needsConsent = false))
        assertEquals(WidgetToggle.START, widgetToggle(running = false, hasProfile = true, needsConsent = false))
    }

    @Test fun `the orbit extracts a leading flag and keeps only the short profile name`() {
        val name = WidgetProfileLabel.from("🇯🇵   Токио · 01")
        assertEquals("🇯🇵", name.flag)
        assertEquals("Токио", name.shortName)
        assertEquals(null, WidgetProfileLabel.from("Automatic selection").flag)
    }

    @Test fun `only a unique subscription match can repair a stale widget pin`() {
        val saved = WidgetProfileRef("old-guid", "sub|Tokyo")
        val target = WidgetProfileRef("new-guid", "sub|Tokyo")
        val duplicate = WidgetProfileRef("other-guid", "sub|Tokyo")
        assertEquals(target, saved.resolve(listOf(target)))
        assertNull(saved.resolve(listOf(target, duplicate)))
        assertNull(saved.resolve(listOf(WidgetProfileRef("local", "|Tokyo"))))
        assertEquals(saved, saved.resolve(listOf(duplicate, saved)))
    }
}
