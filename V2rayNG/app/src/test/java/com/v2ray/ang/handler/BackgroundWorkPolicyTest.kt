package com.v2ray.ang.handler

import androidx.work.NetworkType
import com.v2ray.ang.processInitScope
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class BackgroundWorkPolicyTest {

    @Test
    fun `processInitScope gates UI-only hooks away from bg and daemon processes`() {
        val ui = processInitScope("com.v2ray.ang", "com.v2ray.ang")
        assertTrue(ui.installThemeAndNightMode)
        assertTrue(ui.installDecoyAutoLock)
        assertTrue(ui.installUiExtrasAndSchedulers)

        val daemon = processInitScope("com.v2ray.ang:RunSoLibV2RayDaemon", "com.v2ray.ang")
        assertTrue(daemon.installThemeAndNightMode)
        assertFalse(daemon.installDecoyAutoLock)
        assertFalse(daemon.installUiExtrasAndSchedulers)

        val bg = processInitScope("com.v2ray.ang:bg", "com.v2ray.ang")
        assertFalse(bg.installThemeAndNightMode)
        assertFalse(bg.installDecoyAutoLock)
        assertFalse(bg.installUiExtrasAndSchedulers)
    }

    @Test
    fun `periodic background workers require battery not low`() {
        listOf(
            GeoAssetUpdater.periodicConstraints(),
            AppUpdateManager.periodicCheckConstraints(),
            SubscriptionUpdater.backgroundUpdateConstraints(),
        ).forEach { constraints ->
            assertEquals(NetworkType.CONNECTED, constraints.requiredNetworkType)
            assertTrue(constraints.requiresBatteryNotLow())
        }

        val maintenance = ConnectionLogMaintenance.maintenanceConstraints()
        assertTrue(maintenance.requiresBatteryNotLow())
        assertTrue(maintenance.requiresDeviceIdle())
    }
}
