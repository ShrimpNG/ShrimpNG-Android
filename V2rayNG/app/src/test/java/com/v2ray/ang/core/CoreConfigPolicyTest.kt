package com.v2ray.ang.core

import com.v2ray.ang.dto.V2rayConfig
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test

class CoreConfigPolicyTest {

    private fun sampleConfig(): V2rayConfig = V2rayConfig(
        log = V2rayConfig.LogBean(),
        inbounds = arrayListOf(),
        outbounds = arrayListOf(),
        routing = V2rayConfig.RoutingBean(domainStrategy = "AsIs", rules = arrayListOf()),
        stats = emptyMap<String, Any>(),
        policy = V2rayConfig.PolicyBean(
            levels = mapOf(
                "8" to V2rayConfig.PolicyBean.LevelBean(
                    handshake = 4,
                    connIdle = 300,
                    uplinkOnly = 1,
                    downlinkOnly = 1,
                    statsUserUplink = true,
                    statsUserDownlink = true,
                )
            ),
            system = mapOf("statsOutboundUplink" to true),
        ),
    )

    @Test
    fun `speed disabled preserves policy levels clears stats and populates level 0`() {
        val config = sampleConfig()
        applySpeedStatsPolicy(config, speedEnabled = false)

        assertNull(config.stats)
        val policy = config.policy
        assertNotNull(policy)
        assertNull(policy!!.system)

        listOf("0", "8").forEach { key ->
            val level = policy.levels[key]!!
            assertEquals(4, level.handshake)
            assertEquals(300, level.connIdle)
            assertEquals(1, level.uplinkOnly)
            assertEquals(1, level.downlinkOnly)
            assertNull(level.bufferSize)
            assertNull(level.statsUserUplink)
            assertNull(level.statsUserDownlink)
        }
    }

    @Test
    fun `speed enabled keeps stats system policy and existing custom level 0`() {
        val config = sampleConfig()
        applySpeedStatsPolicy(config, speedEnabled = true)

        assertNotNull(config.stats)
        assertNotNull(config.policy?.system)
        assertEquals(4, config.policy?.levels?.get("0")?.handshake)
        assertEquals(true, config.policy?.levels?.get("8")?.statsUserUplink)

        val customZero = V2rayConfig.PolicyBean.LevelBean(handshake = 2, connIdle = 120)
        config.policy!!.levels = config.policy!!.levels + ("0" to customZero)
        applySpeedStatsPolicy(config, speedEnabled = true)
        assertEquals(2, config.policy?.levels?.get("0")?.handshake)
        assertEquals(120, config.policy?.levels?.get("0")?.connIdle)
    }
}
