package com.v2ray.ang.ui.widget

import android.content.Context
import android.util.AttributeSet
import android.view.View
import android.view.ViewGroup
import com.v2ray.ang.R
import kotlin.math.max

/**
 * Children in equal columns, row after row: at least three, more as the width allows (a tile
 * stays near [minTileWidth] wide at most double that). A child tagged
 * [R.id.tile_grid_full_row] (any non-null value) takes a whole row: a section title.
 */
class TileGrid @JvmOverloads constructor(
    context: Context,
    attrs: AttributeSet? = null,
) : ViewGroup(context, attrs) {

    private val gap = resources.getDimensionPixelSize(R.dimen.padding_spacing_dp8)
    private val minTileWidth = (112 * resources.displayMetrics.density).toInt()

    private var columns = 3
    private var tileWidth = 0

    private fun isFullRow(child: View) = child.getTag(R.id.tile_grid_full_row) != null

    override fun onMeasure(widthMeasureSpec: Int, heightMeasureSpec: Int) {
        val width = MeasureSpec.getSize(widthMeasureSpec)
        val inner = width - paddingLeft - paddingRight
        columns = max(3, (inner + gap) / (minTileWidth + gap))
        tileWidth = (inner - gap * (columns - 1)) / columns

        var height = paddingTop + paddingBottom
        var col = 0
        var rowHeight = 0
        fun endRow() {
            if (col > 0) height += rowHeight + gap
            col = 0
            rowHeight = 0
        }
        for (i in 0 until childCount) {
            val child = getChildAt(i)
            if (child.visibility == GONE) continue
            if (isFullRow(child)) {
                endRow()
                child.measure(
                    MeasureSpec.makeMeasureSpec(inner, MeasureSpec.EXACTLY),
                    MeasureSpec.makeMeasureSpec(0, MeasureSpec.UNSPECIFIED),
                )
                height += child.measuredHeight + gap
                continue
            }
            child.measure(
                MeasureSpec.makeMeasureSpec(tileWidth, MeasureSpec.EXACTLY),
                MeasureSpec.makeMeasureSpec(0, MeasureSpec.UNSPECIFIED),
            )
            rowHeight = max(rowHeight, child.measuredHeight)
            col++
            if (col == columns) endRow()
        }
        endRow()
        if (height > paddingTop + paddingBottom) height -= gap
        setMeasuredDimension(width, resolveSize(height, heightMeasureSpec))
    }

    override fun onLayout(changed: Boolean, l: Int, t: Int, r: Int, b: Int) {
        var y = paddingTop
        var col = 0
        var rowHeight = 0
        val row = mutableListOf<View>()
        fun endRow() {
            if (col == 0) return
            row.forEachIndexed { i, child ->
                val x = paddingLeft + i * (tileWidth + gap)
                // Tiles of a row share its height, so a two-line name doesn't make one stick out.
                if (child.measuredHeight != rowHeight) {
                    child.measure(
                        MeasureSpec.makeMeasureSpec(tileWidth, MeasureSpec.EXACTLY),
                        MeasureSpec.makeMeasureSpec(rowHeight, MeasureSpec.EXACTLY),
                    )
                }
                child.layout(x, y, x + tileWidth, y + rowHeight)
            }
            y += rowHeight + gap
            row.clear()
            col = 0
            rowHeight = 0
        }
        for (i in 0 until childCount) {
            val child = getChildAt(i)
            if (child.visibility == GONE) continue
            if (isFullRow(child)) {
                endRow()
                child.layout(paddingLeft, y, paddingLeft + child.measuredWidth, y + child.measuredHeight)
                y += child.measuredHeight + gap
                continue
            }
            row.add(child)
            rowHeight = max(rowHeight, child.measuredHeight)
            col++
            if (col == columns) endRow()
        }
        endRow()
    }
}
