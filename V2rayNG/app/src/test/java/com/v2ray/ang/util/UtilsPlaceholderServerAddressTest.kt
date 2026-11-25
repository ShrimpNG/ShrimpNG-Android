package com.v2ray.ang.util

import com.v2ray.ang.dto.entities.ProfileItem
import com.v2ray.ang.enums.EConfigType
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Covers Utils.isPlaceholderServerAddress: the loopback/unspecified addresses some subscription
 * providers use for a category-header or announcement line rather than a real server.
 */
class UtilsPlaceholderServerAddressTest {

    @Test
    fun recognizesKnownPlaceholderAddresses() {
        assertTrue(Utils.isPlaceholderServerAddress("0.0.0.0"))
        assertTrue(Utils.isPlaceholderServerAddress("127.0.0.1"))
        assertTrue(Utils.isPlaceholderServerAddress("::"))
        assertTrue(Utils.isPlaceholderServerAddress("::1"))
        assertTrue(Utils.isPlaceholderServerAddress("localhost"))
        // Case and whitespace shouldn't matter, nor IPv6 brackets as stored by some links.
        assertTrue(Utils.isPlaceholderServerAddress("LOCALHOST"))
        assertTrue(Utils.isPlaceholderServerAddress(" 127.0.0.1 "))
        assertTrue(Utils.isPlaceholderServerAddress("[::1]"))
    }

    @Test
    fun leavesRealServersAlone() {
        assertFalse(Utils.isPlaceholderServerAddress("example.com"))
        assertFalse(Utils.isPlaceholderServerAddress("1.2.3.4"))
        assertFalse(Utils.isPlaceholderServerAddress(null))
        assertFalse(Utils.isPlaceholderServerAddress(""))
    }

    private fun profile(server: String, sub: String = "sub") =
        ProfileItem.create(EConfigType.CUSTOM).apply { this.server = server; subscriptionId = sub }

    @Test
    fun categoryMemberCounts_countsServersUpToNextHeader() {
        // The shape of the user's subscription: two servers above any header, then
        // "⇊ Основные ⇊" with three servers, then "⇊ Экзотика ⇊" with two.
        val list = listOf(
            profile("a.example"), profile("b.example"),
            profile("127.0.0.1"), profile("c.example"), profile("d.example"), profile("e.example"),
            profile("127.0.0.1"), profile("f.example"), profile("g.example"),
        )

        val counts = Utils.categoryMemberCounts(list)

        assertArrayEquals(intArrayOf(0, 0, 3, 0, 0, 0, 2, 0, 0), counts)
    }

    @Test
    fun categoryMemberCounts_stopsAtSubscriptionBoundary() {
        // In the "all subscriptions" view the next subscription's servers aren't this header's.
        val list = listOf(
            profile("0.0.0.0", "a"), profile("x.example", "a"),
            profile("y.example", "b"), profile("z.example", "b"),
        )

        assertArrayEquals(intArrayOf(1, 0, 0, 0), Utils.categoryMemberCounts(list))
    }

    @Test
    fun categoryMemberCounts_consecutiveAnnouncementsCountNothing() {
        // Several placeholder lines in a row (a panel's announcement) head no servers.
        val list = listOf(profile("0.0.0.0"), profile("0.0.0.0"), profile("0.0.0.0"))

        assertArrayEquals(intArrayOf(0, 0, 0), Utils.categoryMemberCounts(list))
    }
}
