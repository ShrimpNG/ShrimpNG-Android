package com.v2ray.ang.ui

import android.content.Context
import android.widget.ArrayAdapter
import android.widget.Filter

/** Inline geo-tag suggestions. Simple filters the field; Expert supplies only the caret's token. */
class GeoTagSuggestionAdapter(
    context: Context,
    private val geositeTags: List<String>,
    private val geoipTags: List<String>,
) : ArrayAdapter<String>(context, android.R.layout.simple_dropdown_item_1line) {

    private var currentSuggestions: List<String> = emptyList()

    override fun getCount() = currentSuggestions.size

    override fun getItem(position: Int): String? = currentSuggestions.getOrNull(position)

    // Used by Simple's stock AutoCompleteTextView.
    private val tagFilter = object : Filter() {
        override fun performFiltering(constraint: CharSequence?): FilterResults {
            val suggestions = findSuggestions(constraint?.toString().orEmpty())
            return FilterResults().apply {
                values = suggestions
                count = suggestions.size
            }
        }

        @Suppress("UNCHECKED_CAST")
        override fun publishResults(constraint: CharSequence?, results: FilterResults?) {
            showSuggestions((results?.values as? List<String>).orEmpty())
        }
    }

    override fun getFilter(): Filter = tagFilter

    // Expert resolves the small, in-memory tag list synchronously to avoid out-of-order results
    // when the user moves between tokens. The asset files themselves are loaded off the UI thread.
    internal fun updateSuggestions(query: String): Boolean = showSuggestions(findSuggestions(query))

    private fun findSuggestions(query: String) = GeoTagInput.suggestions(query, geositeTags, geoipTags)

    private fun showSuggestions(suggestions: List<String>): Boolean {
        if (currentSuggestions != suggestions) {
            currentSuggestions = suggestions
            if (suggestions.isNotEmpty()) notifyDataSetChanged() else notifyDataSetInvalidated()
        }
        return suggestions.isNotEmpty()
    }
}
