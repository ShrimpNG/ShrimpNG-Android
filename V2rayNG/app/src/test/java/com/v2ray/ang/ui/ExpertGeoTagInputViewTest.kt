package com.v2ray.ang.ui

import android.app.Activity
import android.os.Looper
import android.view.ContextThemeWrapper
import android.widget.LinearLayout
import com.v2ray.ang.ui.widget.ExpertGeoTagInputView
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [33], manifest = Config.NONE)
class ExpertGeoTagInputViewTest {
    @Test
    fun selectingADropdownItemOnlyReplacesTheTokenUnderTheCaret() = withInput { input, activity ->
        val list = "first.example, GeoSite:gooOLD \nlast.example"
        input.setText(list, false)
        input.setSelection(list.indexOf("OLD"))
        input.setGeoTagAdapter(GeoTagSuggestionAdapter(activity, listOf("GOOGLE"), emptyList()))
        idle()
        assertTrue(input.isPopupShowing)
        input.setListSelection(0)
        input.performCompletion()
        idle()

        val result = "first.example, geosite:GOOGLE \nlast.example"
        assertEquals(result, input.text.toString())
        assertEquals(result.indexOf(" \n"), input.selectionStart)
        assertFalse(input.isPopupShowing)
    }

    @Test
    fun loadingTagsAfterTheCaretMovesDoesNotShowTheOldQuery() = withInput { input, activity ->
        val list = "geoip:pr, 2001:db8::/32"
        input.setText(list, false)
        input.setSelection(list.indexOf(','))
        input.setGeoTagAdapter(GeoTagSuggestionAdapter(activity, emptyList(), listOf("PRIVATE")))
        input.setSelection(list.length)
        idle()
        assertFalse(input.isPopupShowing)

        input.setSelection(list.indexOf(','))
        idle()
        assertTrue(input.isPopupShowing)
        assertEquals("geoip:PRIVATE", input.adapter.getItem(0))
    }

    @Test
    fun staleDropdownCannotWriteIntoAnotherEntry() = withInput { input, activity ->
        val list = "geosite:goo,other.example"
        input.setGeoTagAdapter(GeoTagSuggestionAdapter(activity, listOf("GOOGLE"), emptyList()))
        input.setText(list, false)
        input.setSelection(list.indexOf(','))
        idle()
        assertTrue(input.isPopupShowing)

        input.setListSelection(0)
        input.setSelection(list.length)
        input.performCompletion()
        idle()
        assertEquals(list, input.text.toString())
        assertFalse(input.isPopupShowing)
    }

    @Test
    fun typingInTheDomainFieldDoesNotSuggestGeoipTags() = withInput { input, activity ->
        input.setGeoTagAdapter(GeoTagSuggestionAdapter(activity, listOf("GOOGLE"), emptyList()))
        input.append("geoip:pr")
        idle()
        assertFalse(input.isPopupShowing)

        input.append(",\ngeosite:goo")
        idle()
        assertTrue(input.isPopupShowing)
        assertEquals("geosite:GOOGLE", input.adapter.getItem(0))

        input.append("zzz")
        idle()
        assertFalse(input.isPopupShowing)
    }

    @Test
    fun detachingTheFieldCancelsAPendingPopup() = withInput { input, activity ->
        input.append("geosite:goo")
        input.setGeoTagAdapter(GeoTagSuggestionAdapter(activity, listOf("GOOGLE"), emptyList()))
        activity.setContentView(LinearLayout(activity))
        idle()
        assertFalse(input.isAttachedToWindow)
        assertFalse(input.isPopupShowing)
    }

    private fun withInput(block: (ExpertGeoTagInputView, Activity) -> Unit) {
        Robolectric.buildActivity(Activity::class.java).use { controller ->
            val activity = controller.setup().get()
            val input = ExpertGeoTagInputView(ContextThemeWrapper(activity, android.R.style.Theme_Material))
            activity.setContentView(LinearLayout(activity).apply { addView(input) })
            input.requestFocus()
            controller.windowFocusChanged(true)
            idle()
            block(input, activity)
        }
    }

    private fun idle() = shadowOf(Looper.getMainLooper()).idle()
}
