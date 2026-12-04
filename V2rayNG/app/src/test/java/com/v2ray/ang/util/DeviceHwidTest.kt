package com.v2ray.ang.util

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class DeviceHwidTest {

    @Test
    fun `deriveHashedHwid produces deterministic uppercase UUID and never leaks raw android id`() {
        val raw = "1234567890abcdef"
        val hwid = deriveHashedHwid(
            rawId = raw,
            manufacturer = "Google",
            model = "Pixel",
            brand = "google",
            device = "akita",
            product = "akita",
            board = "akita",
            hardware = "akita",
        )
        assertTrue(Regex("^[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}$").matches(hwid))
        assertTrue(!hwid.contains(raw, ignoreCase = true))
        assertEquals(
            hwid,
            deriveHashedHwid(raw, "Google", "Pixel", "google", "akita", "akita", "akita", "akita"),
        )
    }

    @Test
    fun `domain scoping produces distinct HWIDs per host`() {
        val a = deriveHashedHwid(
            "id", "M", "Model", "B", "D", "P", "Bd", "Hw",
            domainScope = extractDomainScope("https://Alpha.Example.com/sub/1"),
        )
        val b = deriveHashedHwid(
            "id", "M", "Model", "B", "D", "P", "Bd", "Hw",
            domainScope = extractDomainScope("https://beta.example.com/sub/2"),
        )
        val aSameHost = deriveHashedHwid(
            "id", "M", "Model", "B", "D", "P", "Bd", "Hw",
            domainScope = extractDomainScope("https://alpha.example.com/other"),
        )
        assertNotEquals(a, b)
        assertEquals(a, aSameHost)
        assertNull(extractDomainScope("not a valid url"))
    }
}
