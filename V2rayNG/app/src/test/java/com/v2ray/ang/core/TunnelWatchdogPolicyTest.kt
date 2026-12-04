package com.v2ray.ang.core

import com.v2ray.ang.dto.entities.ProfileItem
import com.v2ray.ang.enums.EConfigType
import com.v2ray.ang.handler.FavoritesManager
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class TunnelWatchdogPolicyTest {

    @Test
    fun `backoffDelayMs escalates and caps at 5 minutes`() {
        assertEquals(0L, TunnelWatchdogPolicy.backoffDelayMs(1))
        assertEquals(30_000L, TunnelWatchdogPolicy.backoffDelayMs(2))
        assertEquals(60_000L, TunnelWatchdogPolicy.backoffDelayMs(3))
        assertEquals(120_000L, TunnelWatchdogPolicy.backoffDelayMs(4))
        assertEquals(300_000L, TunnelWatchdogPolicy.backoffDelayMs(5))
        assertEquals(300_000L, TunnelWatchdogPolicy.backoffDelayMs(10))

        assertTrue(TunnelWatchdogPolicy.isAllowedByBackoff(2, 100_000L, 130_000L))
        assertFalse(TunnelWatchdogPolicy.isAllowedByBackoff(2, 100_000L, 129_999L))
    }

    @Test
    fun `selectFailoverCandidates ranks favorites and same-sub while skipping invalid entries`() {
        val favSame = ProfileItem(configType = EConfigType.VLESS, remarks = "FavSame", server = "1.1.1.1", serverPort = "443", subscriptionId = "subA")
        val favOther = ProfileItem(configType = EConfigType.VLESS, remarks = "FavOther", server = "2.2.2.2", serverPort = "443", subscriptionId = "subB")
        val normalSame = ProfileItem(configType = EConfigType.VLESS, remarks = "NormalSame", server = "3.3.3.3", serverPort = "443", subscriptionId = "subA")
        val normalOther = ProfileItem(configType = EConfigType.VLESS, remarks = "NormalOther", server = "4.4.4.4", serverPort = "443", subscriptionId = "subB")
        val placeholder = ProfileItem(configType = EConfigType.VLESS, remarks = "Header", server = "0.0.0.0", serverPort = "443", subscriptionId = "subA")
        val badPort = ProfileItem(configType = EConfigType.VLESS, remarks = "BadPort", server = "5.5.5.5", serverPort = "0", subscriptionId = "subA")

        val favKeys = setOf(FavoritesManager.keyOf(favSame), FavoritesManager.keyOf(favOther))
        val candidates = TunnelWatchdogPolicy.selectFailoverCandidates(
            currentGuid = "g-cur",
            currentSubId = "subA",
            favoriteKeys = favKeys,
            profiles = listOf(
                "g-cur" to normalSame,
                "g-other-norm" to normalOther,
                "g-same-norm" to normalSame,
                "g-placeholder" to placeholder,
                "g-badport" to badPort,
                "g-other-fav" to favOther,
                "g-same-fav" to favSame,
            ),
        )
        assertEquals(listOf("g-same-fav", "g-other-fav", "g-same-norm"), candidates.map { it.first })
    }
}
