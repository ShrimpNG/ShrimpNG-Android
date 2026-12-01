package com.v2ray.ang.ui

import androidx.recyclerview.widget.ConcatAdapter
import com.v2ray.ang.dto.entities.ProfileItem
import com.v2ray.ang.dto.entities.ServersCache
import com.v2ray.ang.enums.EConfigType
import org.junit.Assert.assertEquals
import org.junit.Test
import org.mockito.kotlin.mock

@org.junit.runner.RunWith(org.robolectric.RobolectricTestRunner::class)
@org.robolectric.annotation.Config(sdk = [33], manifest = org.robolectric.annotation.Config.NONE)
class HomeSubscriptionSwitchTest {
    @Test fun switchToThreeRows() = checkFadeWindow(3)
    @Test fun switchToEightRows() = checkFadeWindow(8)

    private fun checkFadeWindow(size: Int) {
        val rows = HomeServerAdapter(mock())
        val cache = MutableList(size + 1) { i ->
            ServersCache("old$i", ProfileItem(configType = EConfigType.VLESS, remarks = "server$i"))
        }
        rows.submitList(cache)
        val concat = ConcatAdapter(ConcatAdapter.Config.Builder()
            .setStableIdMode(ConcatAdapter.Config.StableIdMode.ISOLATED_STABLE_IDS).build(), rows)
        val oldType = concat.getItemViewType(size)
        val oldId = rows.getItemId(size)
        // The view model rebuilds its existing cache before the old subscription has faded out.
        cache.clear()
        repeat(size) { i -> cache += ServersCache("new$i", ProfileItem(configType = EConfigType.VLESS)) }
        assertEquals(oldType, concat.getItemViewType(size))
        assertEquals(oldId, rows.getItemId(size))
        assertEquals(concat.itemCount, rows.itemCount)
        assertEquals("old$size", rows.getItemAt(size)?.guid)
        rows.submitList(cache)
        assertEquals(size, concat.itemCount)
        assertEquals("new0", rows.getItemAt(0)?.guid)
    }
}
