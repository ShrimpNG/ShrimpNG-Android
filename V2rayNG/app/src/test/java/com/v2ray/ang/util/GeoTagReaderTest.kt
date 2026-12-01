package com.v2ray.ang.util

import com.v2ray.ang.AppConfig
import org.junit.Assert.assertEquals
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import java.io.File

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [33], manifest = Config.NONE)
class GeoTagReaderTest {
    @Test
    fun doesNotOfferTagsFromATruncatedGeoFile() {
        val context = RuntimeEnvironment.getApplication()
        val geoip = File(Utils.userAssetPath(context), AppConfig.GEOIP_DAT)
        try {
            // The field-1 entry header claims more bytes than the file has, but the code fits.
            geoip.writeBytes(byteArrayOf(0x0a, 0x7f, 0x0a, 0x02, 'R'.code.toByte(), 'U'.code.toByte()))
            assertEquals(emptyList<String>(), GeoTagReader.readGeoipTags(context))

            geoip.writeBytes(byteArrayOf(0x0a, 0x04, 0x0a, 0x02, 'R'.code.toByte(), 'U'.code.toByte()))
            geoip.setLastModified(geoip.lastModified() + 5_000)
            assertEquals(listOf("RU"), GeoTagReader.readGeoipTags(context))
        } finally {
            geoip.delete()
        }
    }
}
