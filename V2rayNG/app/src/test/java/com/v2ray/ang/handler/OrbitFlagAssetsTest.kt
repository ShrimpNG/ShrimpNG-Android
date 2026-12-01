package com.v2ray.ang.handler

import android.graphics.Bitmap
import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [33], manifest = Config.NONE)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class OrbitFlagAssetsTest {
    private val assets = File("src/main/assets")

    @Test fun `each bundled Apple flag can render in Orbit from a native 160 pixel bitmap`() {
        val region = "1f1(?:e[6-9a-f]|f[0-9a-f])"
        val pair = Regex("$region-$region")
        val flagKeys = File(assets, "emoji/apple_index.txt").useLines { lines ->
            lines.map { it.substringBefore(' ') }.filter(pair::matches).toList()
        }
        assertTrue("Expected the bundled Apple country flags", flagKeys.size >= 250)
        for (key in flagKeys + "1f310") {
            val normal = bitmap("apple", key)
            val large = bitmap("apple_orbit", key)
            assertEquals(key, 64, normal.width)
            assertEquals(key, 160, large.width)
            assertEquals(key, 160, large.height)
        }
    }

    private fun bitmap(dir: String, key: String): Bitmap {
        val file = File(assets, "emoji/$dir/$key.webp")
        val decoded = android.graphics.BitmapFactory.decodeFile(file.path)
        assertNotNull("Missing $dir bitmap for $key", decoded)
        return decoded!!
    }
}
