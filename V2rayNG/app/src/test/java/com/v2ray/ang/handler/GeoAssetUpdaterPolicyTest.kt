package com.v2ray.ang.handler

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class GeoAssetUpdaterPolicyTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    @Test
    fun `parseSha256Hex extracts digest from sha256sum formats`() {
        val digest = "A".repeat(64)
        assertEquals(digest.lowercase(), parseSha256Hex("$digest  geosite.dat\n"))
        assertEquals(digest.lowercase(), parseSha256Hex("SHA256 (geoip.dat) = $digest"))
        assertNull(parseSha256Hex("not-a-digest"))
        assertNull(parseSha256Hex(null))
    }

    @Test
    fun `sha256Of computes expected file digest`() {
        val file = tempFolder.newFile("sample.bin")
        file.writeBytes("hello".toByteArray())
        assertEquals(
            "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824",
            sha256Of(file),
        )
    }

    @Test
    fun `geoRetryBackoffMinutes escalates and caps at 6 hours`() {
        assertEquals(30L, geoRetryBackoffMinutes(1))
        assertEquals(60L, geoRetryBackoffMinutes(2))
        assertEquals(120L, geoRetryBackoffMinutes(3))
        assertEquals(240L, geoRetryBackoffMinutes(4))
        assertEquals(360L, geoRetryBackoffMinutes(5))
        assertEquals(360L, geoRetryBackoffMinutes(9))
    }

    @Test
    fun `commitStagedPair commits both files or rolls back on failure`() {
        val targetA = tempFolder.newFile("geosite.dat").apply { writeText("old-a") }
        val targetB = tempFolder.newFile("geoip.dat").apply { writeText("old-b") }
        val tempA = tempFolder.newFile("geosite.tmp").apply { writeText("new-a") }
        val tempB = tempFolder.newFile("geoip.tmp").apply { writeText("new-b") }

        assertTrue(commitStagedPair(listOf(tempA to targetA, tempB to targetB)))
        assertEquals("new-a", targetA.readText())
        assertEquals("new-b", targetB.readText())

        val nextTempA = tempFolder.newFile("geosite2.tmp").apply { writeText("newer-a") }
        val missingTempB = tempFolder.root.resolve("missing.tmp")
        assertFalse(commitStagedPair(listOf(nextTempA to targetA, missingTempB to targetB)))
        assertEquals("new-a", targetA.readText())
        assertEquals("new-b", targetB.readText())
    }
}
