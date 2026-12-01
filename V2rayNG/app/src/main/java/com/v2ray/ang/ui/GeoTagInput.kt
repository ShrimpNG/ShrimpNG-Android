package com.v2ray.ang.ui

/** The same separators govern Expert autocomplete and saving a rule. */
internal object GeoTagInput {
    private val separators = charArrayOf(',', '\n', '\r')
    private const val MAX_SUGGESTIONS = 30

    data class Token(val start: Int, val end: Int, val query: String)

    fun entries(text: CharSequence?): List<String>? = text?.split(*separators)
        ?.map(String::trim)
        ?.filter(String::isNotEmpty)
        ?.takeIf { it.isNotEmpty() }

    /** Search from the start of the token to the caret, but replace the whole token. */
    fun tokenAt(text: CharSequence, selectionStart: Int, selectionEnd: Int): Token? {
        val caret = selectionStart
        if (caret != selectionEnd || caret !in 0..text.length) return null

        var start = caret
        while (start > 0 && text[start - 1] !in separators) start--
        var end = caret
        while (end < text.length && text[end] !in separators) end++
        while (start < end && text[start].isWhitespace()) start++
        while (end > start && text[end - 1].isWhitespace()) end--
        if (start == end || caret !in start..end) return null

        return Token(start, end, text.subSequence(start, caret).toString())
    }

    fun suggestions(text: String, geositeTags: List<String>, geoipTags: List<String>): List<String> {
        val (prefix, tags) = when {
            text.startsWith("geosite:", ignoreCase = true) -> "geosite:" to geositeTags
            text.startsWith("geoip:", ignoreCase = true) -> "geoip:" to geoipTags
            else -> return emptyList()
        }
        val query = text.substring(prefix.length)
        return tags.asSequence().filter { it.startsWith(query, ignoreCase = true) }
            .sorted().take(MAX_SUGGESTIONS).map { "$prefix$it" }.toList()
    }
}
