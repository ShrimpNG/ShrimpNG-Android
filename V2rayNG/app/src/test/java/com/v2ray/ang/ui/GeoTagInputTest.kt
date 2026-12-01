package com.v2ray.ang.ui

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class GeoTagInputTest {
    @Test
    fun matchesMixedCaseInputAndInsertsTheCanonicalPrefix() {
        assertEquals(
            listOf("geosite:GOOGLE", "geosite:GOOGLE-PLAY"),
            GeoTagInput.suggestions("GeoSite:gOo", listOf("YOUTUBE", "GOOGLE-PLAY", "GOOGLE"), listOf("GO")),
        )
        assertEquals(listOf("geoip:PRIVATE"), GeoTagInput.suggestions("GEOIP:pri", emptyList(), listOf("PRIVATE", "RU")))
    }

    @Test
    fun doesNotOfferTagsForOrdinaryEntriesOrUnrelatedPrefixes() {
        val sites = listOf("GOOGLE")
        val ips = listOf("PRIVATE")
        assertEquals(emptyList<String>(), GeoTagInput.suggestions("google.com", sites, ips))
        assertEquals(emptyList<String>(), GeoTagInput.suggestions("2001:db8::/32", sites, ips))
        assertEquals(emptyList<String>(), GeoTagInput.suggestions("GeoSite", sites, ips))
        assertEquals(emptyList<String>(), GeoTagInput.suggestions("geoip:", sites, emptyList()))
        assertEquals(emptyList<String>(), GeoTagInput.suggestions("geosite:", emptyList(), ips))
    }

    @Test
    fun limitsTheSortedListWhenOnlyThePrefixIsTyped() {
        val tags = (1..35).map { "T${it.toString().padStart(2, '0')}" }
        assertEquals(tags.take(30).map { "geosite:$it" }, GeoTagInput.suggestions("geosite:", tags.reversed(), emptyList()))
    }

    @Test
    fun selectsTheWholeTokenAtTheCaretWithoutIncludingSeparatorsOrPadding() {
        val text = "first.example,\r\n  GeoSite:gooZZ \t,\nlast.example"
        val caret = text.indexOf("ZZ")
        val token = requireNotNull(GeoTagInput.tokenAt(text, caret, caret))
        assertEquals("GeoSite:goo", token.query)
        assertEquals("GeoSite:gooZZ", text.substring(token.start, token.end))
        assertEquals("first.example,\r\n  geosite:GOOGLE \t,\nlast.example", text.replaceRange(token.start, token.end, "geosite:GOOGLE"))
    }

    @Test
    fun ignoresEmptyTokensAndRangeSelections() {
        val text = "geosite:GOOGLE,\n ,geoip:R"
        val afterComma = text.indexOf(',') + 1
        assertNull(GeoTagInput.tokenAt(text, afterComma, afterComma))
        assertNull(GeoTagInput.tokenAt(text, 1, afterComma))
        assertNull(GeoTagInput.tokenAt(text, -1, -1))
    }

    @Test
    fun parsesCommaAndLineBreakDelimitedEntriesWithoutChangingTheirContents() {
        assertEquals(
            listOf("FULL:Foo.example", "geosite:GOOGLE", "2001:db8::/32", "geoip:RU", "regexp:^Bar"),
            GeoTagInput.entries(" FULL:Foo.example,geosite:GOOGLE\r\n2001:db8::/32,\n geoip:RU\rregexp:^Bar ,,"),
        )
        assertNull(GeoTagInput.entries(" , \n\r"))
    }
}
