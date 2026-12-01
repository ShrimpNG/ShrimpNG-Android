package com.v2ray.ang.widget

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ServerWidgetModelTest {
    private val visible = listOf("a", "b", "c")

    @Test fun `a pinned subscription is independent of the active profile`() {
        assertEquals("b", ServerWidgetNavigation("b").subscription(visible, "a"))
        assertEquals("b", ServerWidgetNavigation("b").subscription(visible, "c"))
    }

    @Test fun `a removed or hidden subscription falls back to a visible one`() {
        val state = ServerWidgetNavigation("deleted")
        assertEquals("c", state.subscription(visible, "c"))
        assertEquals("a", state.subscription(visible, "hidden"))
        assertNull(state.subscription(emptyList(), "hidden"))
    }

    @Test fun `large chips keep the current subscription reachable`() {
        assertEquals(listOf("a", "b"), serverWidgetChips(visible, "b"))
        assertEquals(listOf("a", "c"), serverWidgetChips(visible, "c"))
        assertEquals(listOf("a"), serverWidgetChips(listOf("a"), "a"))
    }

    @Test fun `a cached row cannot select a server from the previous viewport`() {
        assertTrue(ServerWidgetNavigation("a").allowsServerRow("a", "a"))
        assertFalse(ServerWidgetNavigation("b").allowsServerRow("b", "a"))
        assertFalse(ServerWidgetNavigation("a", choosing = true).allowsServerRow("a", "a"))
        assertFalse(ServerWidgetNavigation().allowsServerRow(null, null))
    }

    @Test fun `a requested server cannot replace the active marker until the core confirms it`() {
        assertEquals("a", serverWidgetActiveGuid(confirmed = "a", selected = "b"))
        assertEquals("b", serverWidgetActiveGuid(confirmed = "b", selected = "b"))
        assertEquals("b", serverWidgetActiveGuid(confirmed = null, selected = "b"))
    }

    @Test fun `chips only appear when there is room for the large layout`() {
        assertFalse(serverWidgetShowsChips(299f, 320f))
        assertFalse(serverWidgetShowsChips(330f, 284f))
        assertTrue(serverWidgetShowsChips(300f, 285f))
    }
}
