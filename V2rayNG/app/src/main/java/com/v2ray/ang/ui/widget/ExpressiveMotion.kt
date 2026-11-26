package com.v2ray.ang.ui.widget

import android.animation.TimeInterpolator
import android.animation.ValueAnimator
import android.content.Context
import android.view.View
import android.view.animation.PathInterpolator
import androidx.dynamicanimation.animation.SpringAnimation
import androidx.dynamicanimation.animation.SpringForce
import com.google.android.material.motion.MotionUtils
import com.v2ray.ang.R
import com.google.android.material.R as MaterialR

/** Shared Material motion tokens for custom Views alongside the library's own components. */
object ExpressiveMotion {
    fun spatialSpring(context: Context): SpringForce = MotionUtils.resolveThemeSpringForce(
        context, MaterialR.attr.motionSpringFastSpatial,
        R.style.Motion_ShrimpNG_FastSpatial,
    )

    fun effectsSpring(context: Context): SpringForce = MotionUtils.resolveThemeSpringForce(
        context, MaterialR.attr.motionSpringDefaultEffects,
        R.style.Motion_ShrimpNG_DefaultEffects,
    )

    fun duration(context: Context): Long = MotionUtils.resolveThemeDuration(
        context, MaterialR.attr.motionDurationMedium2, 300,
    ).toLong()

    /** For things arriving on screen: fast start, long gentle landing. */
    fun emphasizedDecelerate(context: Context): TimeInterpolator = MotionUtils.resolveThemeInterpolator(
        context, MaterialR.attr.motionEasingEmphasizedDecelerateInterpolator,
        PathInterpolator(0.05f, 0.7f, 0.1f, 1f),
    )

    /** For things leaving the screen for good. */
    fun emphasizedAccelerate(context: Context): TimeInterpolator = MotionUtils.resolveThemeInterpolator(
        context, MaterialR.attr.motionEasingEmphasizedAccelerateInterpolator,
        PathInterpolator(0.3f, 0f, 0.8f, 0.15f),
    )
}

/** Retarget running springs rather than restarting a timed animation on every gesture event. */
class ExpressiveScale(private val view: View) : View.OnAttachStateChangeListener {
    private val x = SpringAnimation(view, SpringAnimation.SCALE_X).apply {
        spring = ExpressiveMotion.spatialSpring(view.context)
    }
    private val y = SpringAnimation(view, SpringAnimation.SCALE_Y).apply {
        spring = ExpressiveMotion.spatialSpring(view.context)
    }

    init { view.addOnAttachStateChangeListener(this) }

    fun animateTo(scale: Float) {
        if (!ValueAnimator.areAnimatorsEnabled() || !view.isAttachedToWindow || !view.isShown) {
            cancel()
            view.scaleX = scale
            view.scaleY = scale
        } else {
            x.animateToFinalPosition(scale)
            y.animateToFinalPosition(scale)
        }
    }

    fun cancel() {
        x.cancel()
        y.cancel()
    }

    override fun onViewAttachedToWindow(v: View) = Unit

    override fun onViewDetachedFromWindow(v: View) {
        cancel()
        view.scaleX = 1f
        view.scaleY = 1f
    }
}
