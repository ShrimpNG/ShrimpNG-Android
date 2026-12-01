package com.v2ray.ang.core

import com.v2ray.ang.dto.entities.RulesetItem
import org.junit.Assert.*
import org.junit.Test

class XrayTunnelTest {
    private val chrome = RulesetItem(process = listOf("com.android.chrome"), domain = listOf("example.org"))

    @Test fun `an enabled expert app rule selects native tun even with Hev preferred`() {
        assertFalse(XrayTunnel.useHev(true, true, true, listOf(chrome)))
    }

    @Test fun `only active app rules on an owner capable VPN override Hev`() {
        assertTrue(XrayTunnel.useHev(true, false, true, listOf(chrome)))
        assertTrue(XrayTunnel.useHev(true, true, false, listOf(chrome)))
        assertTrue(XrayTunnel.useHev(true, true, true, listOf(chrome.copy(enabled = false), chrome.copy(process = listOf(" ")))))
        assertFalse(XrayTunnel.useHev(false, true, true, emptyList()))
    }
}
