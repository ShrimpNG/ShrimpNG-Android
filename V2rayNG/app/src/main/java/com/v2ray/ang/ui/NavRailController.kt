package com.v2ray.ang.ui

import android.animation.ValueAnimator
import android.content.res.ColorStateList
import android.graphics.Color
import android.graphics.drawable.GradientDrawable
import android.graphics.drawable.RippleDrawable
import android.view.View
import androidx.annotation.DrawableRes
import androidx.annotation.StringRes
import androidx.core.content.ContextCompat
import androidx.interpolator.view.animation.FastOutSlowInInterpolator
import com.google.android.material.color.MaterialColors
import com.google.android.material.motion.MotionUtils
import com.v2ray.ang.R
import com.v2ray.ang.databinding.ItemNavRailBinding
import com.v2ray.ang.databinding.LayoutNavRailBinding
import com.v2ray.ang.ui.widget.ExpressiveMotion

/**
 * Drives the navigation rail (layout_nav_rail.xml), which takes the floating dock's place on wide
 * windows: the same destinations and ids, looking like Material 3 Expressive's collapsed rail. The
 * selected destination's icon fills in on the indicator pill and its label takes the secondary
 * colour, the colours Material's own rail uses (m3expressive_nav_rail_item_*_tint).
 */
class NavRailController(
    private val rail: LayoutNavRailBinding,
    private val onItemSelected: (Int) -> Unit,
) : TabNavigation {

    /** [iconRes] outlined, [selectedIconRes] filled: the M3 navigation convention. */
    private class Item(
        val view: ItemNavRailBinding,
        @StringRes val labelRes: Int,
        @DrawableRes val iconRes: Int,
        @DrawableRes val selectedIconRes: Int,
    )

    private val items: Map<Int, Item> = mapOf(
        R.id.nav_home to Item(rail.railHome, R.string.tab_home, R.drawable.ic_home_24dp, R.drawable.ic_home_filled_24dp),
        R.id.nav_subscriptions to Item(
            rail.railSubscriptions, R.string.tab_subscriptions,
            R.drawable.ic_subscriptions_24dp, R.drawable.ic_subscriptions_filled_24dp,
        ),
        R.id.nav_rules to Item(rail.railRules, R.string.tab_rules, R.drawable.ic_routing_24dp, R.drawable.ic_routing_filled_24dp),
        R.id.nav_settings to Item(rail.railSettings, R.string.tab_settings, R.drawable.ic_settings_24dp, R.drawable.ic_settings_filled_24dp),
    )

    override var selectedItemId: Int = View.NO_ID
        set(value) {
            if (value == field || value !in items) return
            val animate = field != View.NO_ID
            field = value
            render(animate)
            onItemSelected(value)
        }

    init {
        items.forEach { (id, item) ->
            val label = rail.root.context.getString(item.labelRes)
            item.view.label.text = label
            item.view.root.contentDescription = label
            item.view.root.setOnClickListener { selectedItemId = id }
        }
    }

    private fun render(animate: Boolean) {
        val root = rail.root
        val iconSelected = MaterialColors.getColor(root, com.google.android.material.R.attr.colorOnSecondaryContainer)
        val labelSelected = MaterialColors.getColor(root, com.google.android.material.R.attr.colorSecondary)
        val unselected = MaterialColors.getColor(root, com.google.android.material.R.attr.colorOnSurfaceVariant)
        val ripple = ColorStateList.valueOf(MaterialColors.getColor(root, androidx.appcompat.R.attr.colorControlHighlight))
        val radius = root.resources.getDimension(R.dimen.nav_rail_indicator_height)

        items.forEach { (id, item) ->
            val selected = id == selectedItemId
            item.view.root.isSelected = selected
            item.view.icon.setImageResource(if (selected) item.selectedIconRes else item.iconRes)
            item.view.icon.imageTintList = ColorStateList.valueOf(if (selected) iconSelected else unselected)
            item.view.label.setTextColor(if (selected) labelSelected else unselected)
            // The ripple stays inside the pill: the indicator view takes the item's pressed state.
            val fill = if (selected) ContextCompat.getDrawable(root.context, R.drawable.shape_rail_indicator) else null
            val mask = GradientDrawable().apply {
                cornerRadius = radius
                setColor(Color.WHITE)
            }
            item.view.indicator.background = RippleDrawable(ripple, fill, mask)
            if (selected && animate && ValueAnimator.areAnimatorsEnabled()) grow(item.view.indicator)
        }
    }

    /** The new indicator widens out from the icon's centre, as Material's own rail does. */
    private fun grow(indicator: View) {
        indicator.animate().cancel()
        indicator.scaleX = INDICATOR_START_SCALE
        indicator.animate()
            .scaleX(1f)
            .setDuration(ExpressiveMotion.duration(indicator.context))
            .setInterpolator(
                MotionUtils.resolveThemeInterpolator(
                    indicator.context, com.google.android.material.R.attr.motionEasingEmphasizedInterpolator,
                    FastOutSlowInInterpolator(),
                )
            )
            .start()
    }

    private companion object {
        const val INDICATOR_START_SCALE = 0.4f
    }
}
