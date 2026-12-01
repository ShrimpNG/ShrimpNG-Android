package com.v2ray.ang.widget

import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Paint
import android.graphics.Path
import android.graphics.PathMeasure
import android.graphics.RectF
import android.graphics.Typeface
import android.icu.lang.UCharacter
import android.icu.lang.UProperty
import android.icu.text.BreakIterator
import android.text.Layout
import android.text.SpannableString
import android.text.Spanned
import android.text.StaticLayout
import android.text.TextPaint
import android.text.TextUtils
import android.text.style.ReplacementSpan
import java.util.Locale
import kotlin.math.ceil
import kotlin.math.floor
import kotlin.math.roundToInt

/** RemoteViews cannot parcel image spans. Send only colored glyphs and a separately tinted ink mask. */
internal class WidgetEmojiText(private val bundled: ((String) -> Bitmap?)? = null) {
    data class Layers(val ink: Bitmap, val emoji: Bitmap?)

    fun glyph(text: String): Bitmap? = bundled?.invoke(text)

    fun title(name: String, width: Int, textSize: Float): Layers? {
        if (bundled == null || width < 1) return null
        val paint = paint(textSize, Typeface.DEFAULT_BOLD)
        val decorated = decorate(name, paint)
        if (!decorated.hasBundled) return null // The native TextView handles ordinary text and system emoji.
        return line(decorated, paint, width).layers
    }

    fun orbit(name: String): Layers {
        val paint = paint(10.7f * SCALE, Typeface.create("sans-serif-medium", Typeface.NORMAL)).apply {
            // The inside of the curve squeezes the tops of letters closer together.
            letterSpacing = 0.065f
        }
        // Keep the lower-left arc, inset so emoji descenders also clear the rim.
        val path = Path().apply { addArc(6f * SCALE, 6f * SCALE, 94f * SCALE, 94f * SCALE, 180f, -100f) }
        val measure = PathMeasure(path, false)
        val width = measure.length - SCALE
        val decorated = decorate(name, paint)
        if (!decorated.hasEmoji) {
            val text = TextUtils.ellipsize(name, paint, width, TextUtils.TruncateAt.END).toString()
            val ink = bitmap(CAPTION_PX, CAPTION_PX)
            Canvas(ink).drawTextOnPath(text, path, (measure.length - paint.measureText(text)) / 2f, 0f, paint)
            return Layers(ink, null)
        }
        val strip = line(decorated, paint, floor(width).toInt())
        val mesh = curveMesh(measure, strip)
        fun warp(source: Bitmap) = bitmap(CAPTION_PX, CAPTION_PX).also {
            Canvas(it).drawBitmapMesh(source, mesh.size / 4 - 1, 1, mesh, 0, null, 0, Paint(Paint.FILTER_BITMAP_FLAG))
        }
        return Layers(warp(strip.layers.ink), strip.layers.emoji?.let(::warp))
    }

    private data class Decorated(val text: CharSequence, val mode: DrawMode, val hasEmoji: Boolean, val hasBundled: Boolean)
    private class DrawMode(var onlyEmoji: Boolean = false)

    private fun decorate(name: String, paint: TextPaint): Decorated {
        val mode = DrawMode()
        var result: SpannableString? = null
        var hasBundled = false
        val breaks = BreakIterator.getCharacterInstance(Locale.ROOT).apply { setText(name) }
        var start = breaks.first()
        var end = breaks.next()
        while (end != BreakIterator.DONE) {
            val first = name.codePointAt(start)
            if (UCharacter.hasBinaryProperty(first, UProperty.EMOJI)) {
                val text = name.substring(start, end)
                if (isEmoji(first, text)) {
                    val image = glyph(text)
                    // Unsupported native sequences stay in the ink layer rather than vanishing.
                    if (image != null || paint.hasGlyph(text)) {
                        if (result == null) result = SpannableString(name)
                        result.setSpan(Glyph(image, mode), start, end, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
                        hasBundled = hasBundled || image != null
                    }
                }
            }
            start = end
            end = breaks.next()
        }
        return Decorated(result ?: name, mode, result != null, hasBundled)
    }

    private fun isEmoji(first: Int, text: String): Boolean = '\uFE0E' !in text && (
        UCharacter.hasBinaryProperty(first, UProperty.EMOJI_PRESENTATION) || '\uFE0F' in text ||
            '\u200D' in text || '\u20E3' in text
        )

    private data class Strip(val layers: Layers, val baseline: Int)

    private fun line(decorated: Decorated, paint: TextPaint, available: Int): Strip {
        val text = TextUtils.ellipsize(decorated.text, paint, available.toFloat(), TextUtils.TruncateAt.END)
        val width = ceil(Layout.getDesiredWidth(text, paint)).toInt().coerceIn(1, available)
        val layout = StaticLayout.Builder.obtain(text, 0, text.length, paint, width)
            .setMaxLines(1).setIncludePad(false).build()
        val height = layout.height.coerceAtLeast(1)
        val ink = bitmap(width, height).also { layout.draw(Canvas(it)) }
        val emoji = if (text is Spanned && text.getSpans(0, text.length, Glyph::class.java).isNotEmpty()) {
            decorated.mode.onlyEmoji = true
            layout.paint.color = Color.TRANSPARENT
            bitmap(width, height).also { layout.draw(Canvas(it)) }
        } else null
        return Strip(Layers(ink, emoji), layout.getLineBaseline(0))
    }

    /** Bend the shaped line as a single strip, preserving bidi, ligatures and whole emoji. */
    private fun curveMesh(path: PathMeasure, strip: Strip): FloatArray {
        val bitmap = strip.layers.ink
        val width = bitmap.width.toFloat()
        val start = (path.length - width) / 2f
        val columns = ((bitmap.width + 3) / 4).coerceAtLeast(1)
        val mesh = FloatArray((columns + 1) * 4)
        val position = FloatArray(2)
        val tangent = FloatArray(2)
        for (i in 0..columns) {
            path.getPosTan(start + width * i / columns, position, tangent)
            for (row in 0..1) {
                val offset = row * bitmap.height - strip.baseline
                val j = (row * (columns + 1) + i) * 2
                mesh[j] = position[0] - tangent[1] * offset
                mesh[j + 1] = position[1] + tangent[0] * offset
            }
        }
        return mesh
    }

    private class Glyph(private val bitmap: Bitmap?, private val mode: DrawMode) : ReplacementSpan() {
        override fun getSize(paint: Paint, text: CharSequence, start: Int, end: Int, fm: Paint.FontMetricsInt?): Int =
            (if (bitmap == null) paint.measureText(text, start, end) else paint.descent() - paint.ascent())
                .roundToInt().coerceAtLeast(1)

        override fun draw(canvas: Canvas, text: CharSequence, start: Int, end: Int, x: Float, top: Int, y: Int, bottom: Int, paint: Paint) {
            if (!mode.onlyEmoji) return
            if (bitmap == null) {
                canvas.drawText(text, start, end, x, y.toFloat(), Paint(paint).apply { color = Color.WHITE })
            } else {
                val size = paint.descent() - paint.ascent()
                val bounds = RectF(x, y + paint.ascent(), x + size, y + paint.descent())
                canvas.drawBitmap(bitmap, null, bounds, Paint(Paint.FILTER_BITMAP_FLAG))
            }
        }
    }

    private fun paint(size: Float, font: Typeface) = TextPaint(Paint.ANTI_ALIAS_FLAG).apply {
        color = Color.WHITE
        typeface = font
        textSize = size
    }

    private fun bitmap(width: Int, height: Int) = Bitmap.createBitmap(width, height, Bitmap.Config.ARGB_8888).apply {
        density = Bitmap.DENSITY_NONE
    }

    private companion object {
        const val CAPTION_PX = 320
        const val SCALE = 3.2f
    }
}
