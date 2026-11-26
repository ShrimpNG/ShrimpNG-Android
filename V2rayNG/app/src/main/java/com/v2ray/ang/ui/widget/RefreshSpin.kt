package com.v2ray.ang.ui.widget

import android.animation.Animator
import android.animation.AnimatorListenerAdapter
import android.animation.ValueAnimator
import android.graphics.Canvas
import android.graphics.drawable.Drawable
import android.graphics.drawable.LayerDrawable
import android.view.View
import android.view.animation.DecelerateInterpolator
import android.view.animation.LinearInterpolator
import com.google.android.material.button.MaterialButton
import com.v2ray.ang.R

/**
 * Turns a refresh button's icon while its request runs.
 *
 * Only the icon turns, not the button: an Expressive icon button's pressed state is a rounded
 * square, and turning the whole view turned that square with it.
 *
 * Stopping lets the icon finish the turn it is on instead of snapping upright, which would read
 * as the work being cut off. Calls are idempotent, so a rebind can simply restate the state: a
 * spin already running keeps its angle, and one already winding down is left to finish.
 */
object RefreshSpin {
    private const val TURN_MS = 900L
    private const val SETTLE_MS = 450L

    fun set(button: MaterialButton, spinning: Boolean) {
        val current = button.getTag(R.id.tag_refresh_spin) as? ValueAnimator
        val looping = current?.repeatCount == ValueAnimator.INFINITE
        if (spinning) {
            if (looping) return
            current?.cancel()
            // With animations turned off an endless animator would end at once anyway.
            if (!ValueAnimator.areAnimatorsEnabled()) return
            val icon = spinningIcon(button) ?: return
            stopOnDetach(button)
            val from = icon.angle % 360f
            ValueAnimator.ofFloat(from, from + 360f).apply {
                duration = TURN_MS
                interpolator = LinearInterpolator()
                repeatCount = ValueAnimator.INFINITE
                addUpdateListener { icon.angle = it.animatedValue as Float }
                button.setTag(R.id.tag_refresh_spin, this)
                start()
            }
        } else {
            when {
                current == null -> (button.icon as? SpinningIcon)?.angle = 0f
                looping -> settle(button, current)
                // Already winding down: leave it be.
            }
        }
    }

    private fun settle(button: MaterialButton, loop: ValueAnimator) {
        loop.cancel()
        val icon = button.icon as? SpinningIcon ?: return
        val from = icon.angle % 360f
        ValueAnimator.ofFloat(from, 360f).apply {
            // A short remaining arc should not crawl for the full time.
            duration = (SETTLE_MS * (360f - from) / 360f).toLong().coerceAtLeast(SETTLE_MS / 3)
            interpolator = DecelerateInterpolator()
            addUpdateListener { icon.angle = it.animatedValue as Float }
            addListener(object : AnimatorListenerAdapter() {
                override fun onAnimationEnd(animation: Animator) {
                    icon.angle = 0f
                    if (button.getTag(R.id.tag_refresh_spin) === animation) button.setTag(R.id.tag_refresh_spin, null)
                }
            })
            button.setTag(R.id.tag_refresh_spin, this)
            start()
        }
    }

    /** The button's icon, wrapped once so it can be drawn turned. */
    private fun spinningIcon(button: MaterialButton): SpinningIcon? {
        (button.icon as? SpinningIcon)?.let { return it }
        val icon = button.icon ?: return null
        return SpinningIcon(icon).also { button.icon = it }
    }

    /**
     * An endless animator on a view that left the screen — a recycled row, a card replaced by a
     * cross-fade — would go on running unseen until the request ends, or forever if it never
     * hears that it did. Detaching stops it; the next bind restates the state.
     */
    private fun stopOnDetach(button: MaterialButton) {
        if (button.getTag(R.id.tag_refresh_spin_listener) != null) return
        val listener = object : View.OnAttachStateChangeListener {
            override fun onViewAttachedToWindow(v: View) = Unit
            override fun onViewDetachedFromWindow(v: View) {
                (v.getTag(R.id.tag_refresh_spin) as? Animator)?.cancel()
                v.setTag(R.id.tag_refresh_spin, null)
                ((v as? MaterialButton)?.icon as? SpinningIcon)?.angle = 0f
            }
        }
        button.addOnAttachStateChangeListener(listener)
        button.setTag(R.id.tag_refresh_spin_listener, listener)
    }

    /** One layer, drawn turned about its centre; tint and size pass through to the icon. */
    private class SpinningIcon(icon: Drawable) : LayerDrawable(arrayOf(icon)) {
        var angle = 0f
            set(value) {
                field = value
                invalidateSelf()
            }

        override fun draw(canvas: Canvas) {
            val saved = canvas.save()
            canvas.rotate(angle, bounds.exactCenterX(), bounds.exactCenterY())
            super.draw(canvas)
            canvas.restoreToCount(saved)
        }
    }
}
