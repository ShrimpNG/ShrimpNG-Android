package com.v2ray.ang.handler

import com.v2ray.ang.R
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class AppUpdateNotifierTest {
    @Test fun `calculator alias cannot notify when Android shows the branded app label`() {
        assertNull(AppUpdateNotifier.presentation(disguised = true, ready = false, neutralApplicationLabel = false))
        assertNull(AppUpdateNotifier.presentation(disguised = true, ready = true, neutralApplicationLabel = false))
    }

    @Test fun `calculator notification never includes release details`() {
        val available = requireNotNull(AppUpdateNotifier.presentation(disguised = true, ready = false, neutralApplicationLabel = true))
        val ready = requireNotNull(AppUpdateNotifier.presentation(disguised = true, ready = true, neutralApplicationLabel = true))
        for (notice in listOf(available, ready)) {
            assertFalse(notice.includeReleaseDetails)
            assertEquals(R.string.update_title, notice.title)
            assertEquals(R.string.update_action_open, notice.action)
        }
        assertEquals(R.string.update_badge, available.fallbackText)
        assertEquals(R.string.update_ready, ready.fallbackText)
    }

    @Test fun `regular notification keeps its details and actions`() {
        val available = requireNotNull(AppUpdateNotifier.presentation(disguised = false, ready = false))
        val ready = requireNotNull(AppUpdateNotifier.presentation(disguised = false, ready = true))
        assertTrue(available.includeReleaseDetails && ready.includeReleaseDetails)
        assertEquals(R.string.update_notify_available_title, available.title)
        assertEquals(R.string.update_notify_ready_title, ready.title)
        assertEquals(R.string.update_action_open, available.action)
        assertEquals(R.string.update_action_install, ready.action)
    }
}
