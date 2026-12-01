package com.v2ray.ang.widget

import android.graphics.Bitmap
import android.graphics.Color
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode
import com.v2ray.ang.handler.EmojiStyle

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [33], manifest = Config.NONE)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class WidgetEmojiTextTest {
    private val emojiText = WidgetEmojiText { emoji ->
        if (emoji == "🚀" || emoji == "👩🏽‍💻") {
            Bitmap.createBitmap(8, 8, Bitmap.Config.ARGB_8888).apply { eraseColor(Color.RED) }
        } else null
    }

    @Test fun `a curved caption keeps tintable letters and a separate color emoji layer`() {
        val caption = emojiText.orbit("Berlin 🚀")
        assertWhiteMask(caption.ink)
        val emoji = requireNotNull(caption.emoji)
        assertTrue(Color.RED in colors(emoji))
        assertEquals(caption.ink.width, emoji.width)
    }

    @Test fun `curved emoji at either end leave space from the disk edge`() {
        for (name in listOf("Berlin 🚀", "🚀 Berlin")) {
            val layer = requireNotNull(emojiText.orbit(name).emoji)
            val radius = layer.width / 2.0
            val colored = IntArray(layer.width * layer.height).also {
                layer.getPixels(it, 0, layer.width, 0, 0, layer.width, layer.height)
            }
            val visible = colored.indices.filter { Color.alpha(colored[it]) >= 128 }
            assertTrue("The emoji was drawn for $name", visible.isNotEmpty())
            assertTrue("The emoji leaves space from the edge for $name", visible.all {
                kotlin.math.hypot(it % layer.width + .5 - radius, it / layer.width + .5 - radius) <= radius * .94
            })
        }
    }

    @Test fun `a straight title draws a joined emoji as one cluster at its native text size`() {
        val result = requireNotNull(emojiText.title("Home 👩🏽‍💻", 250, 34f))
        assertWhiteMask(result.ink)
        assertTrue(Color.RED in colors(requireNotNull(result.emoji)))
        assertTrue(result.ink.width <= 250)
    }

    @Test fun `titles with no bundled glyph can stay in the launcher native text view`() {
        assertNull(emojiText.title("Berlin", 100, 24f))
        assertNull(WidgetEmojiText().title("Berlin 🚀", 250, 24f))
        assertNull(emojiText.orbit("Berlin").emoji)
        assertNotNull(emojiText.orbit("Berlin").ink)
    }

    @Test fun `the saved Twemoji value restores its own pack while defaults remain unchanged`() {
        assertEquals("TWEMOJI", EmojiStyle.Style.from("twemoji").name)
        assertEquals(EmojiStyle.Style.APPLE, EmojiStyle.Style.from(null))
        assertEquals(EmojiStyle.Style.SYSTEM, EmojiStyle.Style.from("system"))
    }

    private fun assertWhiteMask(bitmap: Bitmap) {
        val opaque = colors(bitmap)
        assertTrue(Color.WHITE in opaque)
        assertTrue(Color.RED !in opaque)
    }

    private fun colors(bitmap: Bitmap): Set<Int> = IntArray(bitmap.width * bitmap.height).also {
        bitmap.getPixels(it, 0, bitmap.width, 0, 0, bitmap.width, bitmap.height)
    }.filterTo(HashSet()) { Color.alpha(it) == 255 }
}
