package com.v2ray.ang.handler

import com.v2ray.ang.root.RootProxyManager
import com.v2ray.ang.service.buildHevTunnelYaml
import com.v2ray.ang.util.Utils
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class VpnMtuAndHevConfigTest {

    @Test
    fun `resolveEffectiveVpnMtu clamps and caps WireGuard safely`() {
        assertEquals(8500, resolveEffectiveVpnMtu(8500, isWireGuard = false))
        assertEquals(1280, resolveEffectiveVpnMtu(500, isWireGuard = false))
        assertEquals(65535, resolveEffectiveVpnMtu(70000, isWireGuard = false))

        assertEquals(1420, resolveEffectiveVpnMtu(8500, isWireGuard = true))
        assertEquals(1280, resolveEffectiveVpnMtu(8500, isWireGuard = true, wireGuardMtu = 1280))
        assertEquals(1420, resolveEffectiveVpnMtu(8500, isWireGuard = true, wireGuardMtu = 1500))
        assertEquals(1300, resolveEffectiveVpnMtu(1300, isWireGuard = true))
    }

    @Test
    fun `buildHevTunnelYaml includes mtu tcp-buffer-size and optional fields`() {
        val yaml = buildHevTunnelYaml(
            mtu = 8500,
            ipv4Client = "10.0.0.2",
            ipv6Client = "fc00::2",
            socksPort = 10808,
            socksUsername = "u'1",
            socksPassword = "p",
            tcpTimeoutSec = 300,
            udpTimeoutSec = 60,
            hevLevel = null,
        )
        assertTrue(yaml.contains("  mtu: 8500"))
        assertTrue(yaml.contains("  ipv6: 'fc00::2'"))
        assertTrue(yaml.contains("  username: 'u''1'"))
        assertTrue(yaml.contains("  tcp-buffer-size: 65536"))
        assertTrue(yaml.contains("  tcp-read-write-timeout: 300000"))
        assertTrue(yaml.contains("  log-file: /dev/null"))

        val minimal = buildHevTunnelYaml(
            mtu = 1420,
            ipv4Client = "10.0.0.2",
            ipv6Client = null,
            socksPort = 10808,
            socksUsername = null,
            socksPassword = null,
            tcpTimeoutSec = 300,
            udpTimeoutSec = 60,
            hevLevel = "info",
        )
        assertFalse(minimal.contains("ipv6:"))
        assertFalse(minimal.contains("log-file:"))
        assertTrue(minimal.contains("  log-level: info"))
    }

    @Test
    fun `hev YAML configs escape newlines and quotes on a single line`() {
        val payload = "pass'\nHEVCFG\n\"id\""
        val scalar = Utils.formatYamlScalar(payload)
        assertFalse(scalar.contains('\n'))
        assertFalse(scalar.contains('\r'))
        assertTrue(scalar.contains("\\nHEVCFG\\n"))

        val vpnYaml = buildHevTunnelYaml(
            mtu = 8500,
            ipv4Client = "10.0.0.2",
            ipv6Client = null,
            socksPort = 10808,
            socksUsername = "u\nr",
            socksPassword = payload,
            tcpTimeoutSec = 300,
            udpTimeoutSec = 60,
            hevLevel = null,
        )
        assertFalse(vpnYaml.lines().any { it.trim() == "HEVCFG" })
        assertTrue(vpnYaml.contains("  username: \"u\\nr\""))

        val rootYaml = RootProxyManager.buildHevConfigYaml(
            mtu = 8500,
            socksPort = 10808,
            ipv6 = false,
            socksUsername = "u\nr",
            socksPassword = payload,
        )
        assertFalse(rootYaml.lines().any { it.trim() == "HEVCFG" })
        assertTrue(rootYaml.contains("  password: $scalar"))
    }
}
