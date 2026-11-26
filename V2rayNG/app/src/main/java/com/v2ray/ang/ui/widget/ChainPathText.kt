package com.v2ray.ang.ui.widget

import android.content.Context
import android.text.TextUtils
import android.util.AttributeSet
import android.view.ViewGroup
import com.google.android.material.textview.MaterialTextView

/**
 * The chain's text in the Home hub. Either one line, or a path "entry → exit" that stays on one
 * line when it fits and otherwise breaks before the arrow: the entry on the first line, "→ exit"
 * on the second. Each part is shortened on its own, so a long entry name never pushes the exit
 * out of sight. (A Material Chip cannot do this: it is single-line only.)
 */
class ChainPathText @JvmOverloads constructor(
    context: Context,
    attrs: AttributeSet? = null,
) : MaterialTextView(context, attrs) {

    private var parts: List<String> = emptyList()
    private var composing = false

    /** One line, shortened at the end when it doesn't fit. */
    fun showLine(line: String) = show(listOf(line))

    /** [entry] then [exit] (already starting with the arrow), on one line or two. */
    fun showPath(entry: String, exit: String) = show(listOf(entry, exit))

    private fun show(value: List<String>) {
        if (parts == value) return
        parts = value
        // Provisional until the width is known; onMeasure lays it out for real.
        text = value.joinToString(" ")
    }

    override fun onMeasure(widthMeasureSpec: Int, heightMeasureSpec: Int) {
        val room = availableWidth(widthMeasureSpec)
        if (room > 0 && parts.isNotEmpty()) {
            val laidOut = compose(room.toFloat())
            if (laidOut != text.toString()) {
                // Already inside a measure pass: the new text is measured right below, so the
                // relayout TextView asks for would only schedule another pass. A parent that
                // measures twice with different widths would otherwise flip the text back and
                // forth and keep requesting passes forever.
                composing = true
                try {
                    text = laidOut
                } finally {
                    composing = false
                }
            }
        }
        super.onMeasure(widthMeasureSpec, heightMeasureSpec)
    }

    override fun requestLayout() {
        if (!composing) super.requestLayout()
    }

    private fun availableWidth(spec: Int): Int {
        val limit = maxWidth.takeIf { it > 0 } ?: Int.MAX_VALUE
        val size = if (MeasureSpec.getMode(spec) == MeasureSpec.UNSPECIFIED) {
            limit
        } else {
            // A horizontal LinearLayout offers what is left after the views BEFORE this one;
            // the ones after it (the close button) still need their room.
            minOf(MeasureSpec.getSize(spec) - trailingWidth(), limit)
        }
        if (size == Int.MAX_VALUE) return 0
        return size - totalPaddingLeft - totalPaddingRight
    }

    /** Fixed widths (and margins) of the siblings after this view in its row. */
    private fun trailingWidth(): Int {
        val row = parent as? ViewGroup ?: return 0
        var sum = 0
        for (i in row.indexOfChild(this) + 1 until row.childCount) {
            val child = row.getChildAt(i)
            if (child.visibility == GONE) continue
            val lp = child.layoutParams as? ViewGroup.MarginLayoutParams ?: continue
            sum += maxOf(lp.width, 0) + lp.marginStart + lp.marginEnd
        }
        return sum
    }

    private fun compose(room: Float): String {
        fun fit(part: String) = TextUtils.ellipsize(part, paint, room, TextUtils.TruncateAt.END).toString()
        if (parts.size == 1) return fit(parts[0])
        val oneLine = parts.joinToString(" ")
        if (paint.measureText(oneLine) <= room) return oneLine
        return parts.joinToString("\n") { fit(it) }
    }
}
