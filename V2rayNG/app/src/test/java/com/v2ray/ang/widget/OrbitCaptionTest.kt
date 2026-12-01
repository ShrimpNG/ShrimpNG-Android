package com.v2ray.ang.widget

import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.Paint
import android.graphics.Path
import android.graphics.PathMeasure
import android.graphics.Typeface
import kotlin.math.atan2
import kotlin.math.hypot
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [33], manifest = Config.NONE)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class OrbitCaptionTest {
    @Test fun `short and shortened labels are both centered on the lower left arc`() {
        for (name in listOf("WW", "W".repeat(40))) {
            val samples = ink(render(name))
            val middle = (samples.minOf { it.angle } + samples.maxOf { it.angle }) / 2
            assertEquals("Center for $name", 130.0, middle, 3.5)
        }
    }

    @Test fun `the caption follows the lower left rim with room to the edge and flag`() {
        val samples = ink(render("W".repeat(40)))
        assertTrue("Ink still follows the lower-left rim", samples.maxOf { it.radius } >= 0.85)
        assertTrue("Ink leaves room for the central flag", samples.minOf { it.radius } >= 0.70)
        assertTrue("Ink leaves a clear inset from the disk edge", samples.maxOf { it.radius } <= 0.91)
        assertTrue("The label stays below the first shortcut", samples.maxOf { it.angle } < 180.0)
        assertTrue("The label stays to the left of power", samples.minOf { it.angle } > 78.0)
    }

    @Test fun `an overflowing label is rendered with an ellipsis at the end`() {
        val rendered = render("W".repeat(40))
        assertTrue((1..12).any { rendered.sameAs(render("W".repeat(it) + "…")) })
    }

    @Test fun `short Cyrillic names have more room between letters`() {
        val name = "Сербия"
        val rendered = render(name)
        val ordinary = Bitmap.createBitmap(320, 320, Bitmap.Config.ARGB_8888)
        val paint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
            typeface = Typeface.create("sans-serif-medium", Typeface.NORMAL)
            textSize = 10.7f * 3.2f
        }
        val baseline = Path().apply { addArc(19.2f, 19.2f, 300.8f, 300.8f, 180f, -100f) }
        val centerOffset = (PathMeasure(baseline, false).length - paint.measureText(name)) / 2f
        Canvas(ordinary).drawTextOnPath(name, baseline, centerOffset, 0f, paint)
        fun span(samples: List<Ink>) = samples.maxOf { it.angle } - samples.minOf { it.angle }

        val withoutTracking = span(ink(ordinary))
        val withTracking = span(ink(rendered))
        assertTrue("Visible span: $withTracking°, untracked: $withoutTracking°", withTracking > withoutTracking + 3.0)
        val samples = ink(rendered)
        assertEquals(130.0, (samples.minOf { it.angle } + samples.maxOf { it.angle }) / 2, 3.5)
    }

    private fun render(name: String): Bitmap = WidgetEmojiText().orbit(name).ink

    private data class Ink(val angle: Double, val radius: Double)

    private fun ink(bitmap: Bitmap): List<Ink> {
        val pixels = IntArray(bitmap.width * bitmap.height)
        bitmap.getPixels(pixels, 0, bitmap.width, 0, 0, bitmap.width, bitmap.height)
        val diskRadius = bitmap.width / 2.0
        return buildList {
            for (index in pixels.indices) {
                if ((pixels[index] ushr 24) < 128) continue
                val x = index % bitmap.width + 0.5 - diskRadius
                val y = index / bitmap.width + 0.5 - diskRadius
                add(Ink(Math.toDegrees(atan2(y, x)), hypot(x, y) / diskRadius))
            }
        }.also { assertTrue("Caption drew actual ink", it.isNotEmpty()) }
    }
}
