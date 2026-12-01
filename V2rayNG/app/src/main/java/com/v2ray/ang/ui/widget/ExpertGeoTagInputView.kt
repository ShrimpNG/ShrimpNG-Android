package com.v2ray.ang.ui.widget

import android.content.Context
import android.graphics.Rect
import android.util.AttributeSet
import androidx.appcompat.widget.AppCompatAutoCompleteTextView
import com.v2ray.ang.ui.GeoTagInput
import com.v2ray.ang.ui.GeoTagSuggestionAdapter

/** Native autocomplete for a comma/newline-delimited Expert field.
 * Unlike Material's modal accessibility popup, the native popup commits through [replaceText].
 */
class ExpertGeoTagInputView @JvmOverloads constructor(
    context: Context,
    attrs: AttributeSet? = null,
) : AppCompatAutoCompleteTextView(context, attrs) {
    private var shownToken: GeoTagInput.Token? = null
    private var applyingTag = false
    private val tagAdapter get() = adapter as? GeoTagSuggestionAdapter
    private val refreshSuggestions = Runnable {
        val adapter = tagAdapter ?: return@Runnable
        shownToken = if (canShowSuggestions()) {
            currentToken()?.takeIf { adapter.updateSuggestions(it.query) }
        } else null
        if (shownToken == null) dismissDropDown() else showDropDown()
    }

    internal fun setGeoTagAdapter(adapter: GeoTagSuggestionAdapter) {
        dismissDropDown()
        setAdapter(adapter)
        scheduleRefresh()
    }

    // Text and selection changes both arrive during an IME edit. Read them together on the next
    // turn. Bypass the framework filter (including its async filter(null) below the threshold).
    override fun performFiltering(text: CharSequence?, keyCode: Int) = Unit
    override fun enoughToFilter() = true

    override fun onTextChanged(text: CharSequence?, start: Int, lengthBefore: Int, lengthAfter: Int) {
        super.onTextChanged(text, start, lengthBefore, lengthAfter)
        scheduleRefresh()
    }

    override fun onSelectionChanged(selStart: Int, selEnd: Int) {
        super.onSelectionChanged(selStart, selEnd)
        scheduleRefresh()
    }

    override fun onFocusChanged(focused: Boolean, direction: Int, previouslyFocusedRect: Rect?) {
        super.onFocusChanged(focused, direction, previouslyFocusedRect)
        if (focused) scheduleRefresh()
    }

    private fun scheduleRefresh() {
        if (applyingTag || tagAdapter == null || !isAttachedToWindow) return
        removeCallbacks(refreshSuggestions)
        post(refreshSuggestions)
    }

    private fun currentToken() = text?.let { GeoTagInput.tokenAt(it, selectionStart, selectionEnd) }

    private fun canShowSuggestions() = isAttachedToWindow && isShown && isEnabled && hasFocus() && hasWindowFocus()

    override fun showDropDown() {
        // Also guards the framework's posted adapter observer, which can run after a caret move.
        if (canShowSuggestions() && shownToken != null && shownToken == currentToken()) super.showDropDown()
    }

    override fun dismissDropDown() {
        if (tagAdapter != null) removeCallbacks(refreshSuggestions)
        shownToken = null
        super.dismissDropDown()
    }

    override fun replaceText(text: CharSequence?) {
        val tag = text?.takeIf { it.isNotEmpty() } ?: return
        val token = currentToken() ?: return
        if (token != shownToken) return
        val editable = this.text ?: return
        removeCallbacks(refreshSuggestions)
        shownToken = null
        applyingTag = true
        try {
            clearComposingText()
            editable.replace(token.start, token.end, tag)
            setSelection(token.start + tag.length)
        } finally {
            applyingTag = false
        }
    }
}
