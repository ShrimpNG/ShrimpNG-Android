package com.v2ray.ang.ui.widget

import android.animation.ValueAnimator
import android.view.View
import android.view.ViewTreeObserver
import androidx.recyclerview.widget.RecyclerView
import kotlin.math.min

/**
 * Rows of [list] fade in and rise into place as they scroll in, and fade out as they scroll
 * away — the launch entrance, tied to the scroll instead of the clock, so it follows the finger
 * and turns back with it.
 *
 * A row is only touched while part of it is past an edge: the list's top padding, or the top of
 * the floating dock at the bottom (the bottom padding beyond [basePaddingBottom], which is the
 * padding the layout itself gives). How much of it is still inside sets its alpha, a slight scale
 * and, coming in from below, an offset it rises from. Rows wholly inside stay as they are.
 *
 * Runs before every draw of the list, so a scroll, a relayout and a data change are all covered
 * by one path. The item animator owns alpha and translation while it runs (rows added, removed,
 * moved by a sort or a star): rows are left alone then, and placed again once it is done. Off
 * when the system turns animations off.
 */
class ScrollEdgeFade private constructor(
    private val list: RecyclerView,
    private val basePaddingBottom: Int,
) : View.OnAttachStateChangeListener, ViewTreeObserver.OnPreDrawListener {

    private val density = list.resources.displayMetrics.density
    private val rise = RISE_DP * density
    /** Asked the item animator to say when it is done; asked once per run, not every frame. */
    private var waitingForAnimator = false

    override fun onPreDraw(): Boolean {
        place()
        return true
    }

    private fun place() {
        val animator = list.itemAnimator
        if (animator != null && animator.isRunning) {
            if (!waitingForAnimator) {
                waitingForAnimator = true
                animator.isRunning {
                    waitingForAnimator = false
                    list.invalidate()
                }
            }
            return
        }
        val enabled = ValueAnimator.areAnimatorsEnabled()
        val top = list.paddingTop
        val bottom = list.height - (list.paddingBottom - basePaddingBottom)
        for (i in 0 until list.childCount) {
            val row = list.getChildAt(i)
            val height = row.height
            if (!enabled || height == 0) {
                rest(row)
                continue
            }
            // Layout positions, not the drawn ones: the offset set here must not feed back.
            val outTop = (top - row.top).coerceAtLeast(0)
            val outBottom = (row.bottom - bottom).coerceAtLeast(0)
            if (outTop == 0 && outBottom == 0) {
                rest(row)
                continue
            }
            val inside = 1f - min(outTop + outBottom, height).toFloat() / height
            val shown = EASE.getInterpolation(inside)
            row.alpha = shown
            val scale = MIN_SCALE + (1f - MIN_SCALE) * shown
            row.scaleX = scale
            row.scaleY = scale
            row.translationY = if (outBottom > outTop) rise * (1f - shown) else 0f
        }
    }

    private fun rest(row: View) {
        if (row.alpha != 1f) row.alpha = 1f
        if (row.scaleX != 1f) row.scaleX = 1f
        if (row.scaleY != 1f) row.scaleY = 1f
        if (row.translationY != 0f) row.translationY = 0f
    }

    override fun onViewAttachedToWindow(v: View) {
        v.viewTreeObserver.addOnPreDrawListener(this)
    }

    override fun onViewDetachedFromWindow(v: View) {
        v.viewTreeObserver.removeOnPreDrawListener(this)
    }

    companion object {
        /** How far a row coming in from below rises into its place (the launch rises 32dp). */
        private const val RISE_DP = 20f
        private const val MIN_SCALE = 0.94f

        /** Mostly there soon after it shows, the last of the fade as it settles. */
        private val EASE = android.view.animation.PathInterpolator(0.2f, 0f, 0f, 1f)

        /**
         * Call before anything adds the dock's height to the list's bottom padding: the padding
         * read here is taken as the layout's own.
         */
        fun attach(list: RecyclerView): ScrollEdgeFade {
            val fade = ScrollEdgeFade(list, list.paddingBottom)
            list.addOnAttachStateChangeListener(fade)
            if (list.isAttachedToWindow) fade.onViewAttachedToWindow(list)
            return fade
        }
    }
}
