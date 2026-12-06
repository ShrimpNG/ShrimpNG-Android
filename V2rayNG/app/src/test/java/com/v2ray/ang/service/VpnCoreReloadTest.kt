package com.v2ray.ang.service

import android.net.Network
import com.v2ray.ang.contracts.ServiceControl
import java.io.IOException
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.mockito.Mockito.mock

import org.junit.Test

class VpnCoreReloadTest {
    @Test fun `failed rebuild cannot reload a new core on the old interface`() {
        for (nextUsesHev in listOf(false, true)) {
            val result = prepareVpnCoreReload(
                running = true,
                refresh = true,
                refreshInterface = { false },
                interfaceFd = { error("The previous interface must not be used by the new plan") },
                usesHev = { nextUsesHev },
            )
            assertEquals("HEV=$nextUsesHev", ServiceControl.RELOAD_INTERFACE_FAILED, result)
        }
    }

    @Test fun `successful rebuild uses the new driver and descriptor`() {
        for (nextUsesHev in listOf(false, true)) {
            var fd = 73
            val result = prepareVpnCoreReload(
                running = true,
                refresh = true,
                refreshInterface = { fd = 88; true },
                interfaceFd = { fd },
                usesHev = { nextUsesHev },
            )
            assertEquals(if (nextUsesHev) 0 else 88, result)
        }
    }

    @Test fun `an exception after interface replacement does not escape as an unhandled restart`() {
        val result = prepareVpnCoreReload(
            running = true,
            refresh = true,
            refreshInterface = { throw IOException("Could not write the new tunnel configuration") },
            interfaceFd = { error("Failed interface is not usable") },
            usesHev = { true },
        )
        assertEquals(ServiceControl.RELOAD_INTERFACE_BROKEN, result)
    }

    @Test fun `underlying capability key distinguishes relevant flags and ignores equality duplicates`() {
        val base = UnderlyingCapabilityKey(
            networkHandle = 42L,
            notMetered = true,
            tempNotMetered = false,
            validated = true,
            notRoaming = true,
            wifi = true,
            cellular = false,
            ethernet = false,
            bluetooth = false,
        )
        assertEquals(base, base.copy())
        assertNotEquals(base, base.copy(networkHandle = 43L))
        assertNotEquals(base, base.copy(notMetered = false))
        assertNotEquals(base, base.copy(wifi = false, cellular = true))
    }

    @Test fun `initial underlying networks and metered resolution match settings`() {
        assertNull(initialUnderlyingNetworks(null))
        val network = mock(Network::class.java)
        assertArrayEquals(arrayOf(network), initialUnderlyingNetworks(network))
        assertFalse(resolveVpnMetered(false))
        assertTrue(resolveVpnMetered(true))
    }
}