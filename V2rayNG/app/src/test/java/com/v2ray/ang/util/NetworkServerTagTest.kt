package com.v2ray.ang.util

import com.v2ray.ang.dto.entities.ProfileItem
import com.v2ray.ang.enums.EConfigType
import com.v2ray.ang.handler.FavoritesManager
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class NetworkServerTagTest {

    @Test
    fun `scopeOf and isCompatible recognize only Wi-Fi and only Mobile tags`() {
        assertEquals(NetworkServerTag.Scope.WIFI_ONLY, NetworkServerTag.scopeOf("Germany only Wi-Fi"))
        assertEquals(NetworkServerTag.Scope.WIFI_ONLY, NetworkServerTag.scopeOf("NL only wifi"))
        assertEquals(NetworkServerTag.Scope.MOBILE_ONLY, NetworkServerTag.scopeOf("Germany only Mobile"))
        assertEquals(NetworkServerTag.Scope.ANY, NetworkServerTag.scopeOf("Finland"))

        assertTrue(NetworkServerTag.isCompatible("Germany only Wi-Fi", NetworkMeteredUtil.Kind.WIFI))
        assertFalse(NetworkServerTag.isCompatible("Germany only Wi-Fi", NetworkMeteredUtil.Kind.MOBILE))
        assertTrue(NetworkServerTag.isCompatible("Germany only Mobile", NetworkMeteredUtil.Kind.MOBILE))
        assertFalse(NetworkServerTag.isCompatible("Germany only Mobile", NetworkMeteredUtil.Kind.WIFI))
        assertTrue(NetworkServerTag.isCompatible("Germany only Wi-Fi", NetworkMeteredUtil.Kind.UNKNOWN))
    }

    @Test
    fun `findReplacementForNetwork prefers matching base name and target network tag`() {
        val current = ProfileItem(configType = EConfigType.VLESS, remarks = "Germany only Wi-Fi", server = "1.1.1.1", subscriptionId = "sub1")
        val sameBaseMobile = ProfileItem(configType = EConfigType.VLESS, remarks = "Germany only Mobile", server = "2.2.2.2", subscriptionId = "sub1")
        val favMobile = ProfileItem(configType = EConfigType.VLESS, remarks = "Finland only Mobile", server = "3.3.3.3", subscriptionId = "sub1")
        val otherSub = ProfileItem(configType = EConfigType.VLESS, remarks = "Germany only Mobile", server = "4.4.4.4", subscriptionId = "sub2")
        val candidates = listOf(
            "g-cur" to current,
            "g-other-sub" to otherSub,
            "g-fav-mob" to favMobile,
            "g-same-mob" to sameBaseMobile,
        )

        assertNull(
            NetworkServerTag.findReplacementForNetwork(
                "g-cur",
                current,
                candidates,
                setOf(FavoritesManager.keyOf(favMobile)),
                NetworkMeteredUtil.Kind.WIFI,
            ),
        )
        assertEquals(
            "g-same-mob",
            NetworkServerTag.findReplacementForNetwork(
                "g-cur",
                current,
                candidates,
                setOf(FavoritesManager.keyOf(favMobile)),
                NetworkMeteredUtil.Kind.MOBILE,
            ),
        )
    }
}
