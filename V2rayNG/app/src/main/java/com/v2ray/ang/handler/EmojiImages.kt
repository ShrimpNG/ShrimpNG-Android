package com.v2ray.ang.handler

import android.content.Context
import android.content.res.AssetManager
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.util.LruCache
import com.v2ray.ang.AppConfig
import com.v2ray.ang.util.LogUtil

/** Both the app and the launcher widget use the same bundled files and sequence lookup. */
internal class EmojiImages private constructor(private val assets: AssetManager, private val directory: String) {
    private val index: Map<String, String> by lazy {
        runCatching {
            assets.open("emoji/${directory}_index.txt").bufferedReader().useLines { lines ->
                lines.mapNotNull { line ->
                    val space = line.indexOf(' ')
                    if (space > 0) line.substring(0, space) to line.substring(space + 1) else null
                }.toMap(HashMap(6000))
            }
        }.getOrElse {
            LogUtil.e(AppConfig.TAG, "EmojiStyle: $directory index failed", it)
            emptyMap()
        }
    }

    // 72×72 ARGB is 20 KB each; keep the decoded pack small even on long server lists.
    private val bitmaps = LruCache<String, Bitmap>(256)
    // Orbit reuses these across host sizes. Keep the 160 px art out of the list's cache.
    private val largeFlags = LruCache<String, Bitmap>(24)

    fun warm() { index.size }

    fun forText(text: String): Bitmap? = forCodepoints(text.codePoints().toArray())

    fun forOrbitFlag(text: String): Bitmap? {
        val file = fileName(text.codePoints().toArray()) ?: return null
        if (directory == "apple") {
            largeFlags.get(file)?.let { return it }
            decode("apple_orbit", file)?.let { return it.also { image -> largeFlags.put(file, image) } }
        }
        return standardBitmap(file)
    }

    fun forCodepoints(points: IntArray): Bitmap? = fileName(points)?.let(::standardBitmap)

    private fun fileName(points: IntArray): String? {
        // Locale independent: an Arabic or Persian setting cannot change the asset name.
        val key = points.joinToString("-") { Integer.toHexString(it).padStart(4, '0') }
        return index[key] ?: index[key.replace("-fe0f", "")]
    }

    private fun standardBitmap(file: String): Bitmap? =
        bitmaps.get(file) ?: decode(directory, file)?.also { bitmaps.put(file, it) }

    private fun decode(dir: String, file: String): Bitmap? = runCatching {
        assets.open("emoji/$dir/$file.webp").use(BitmapFactory::decodeStream)
    }.getOrNull()

    companion object {
        private val packs = mutableMapOf<EmojiStyle.Style, EmojiImages>()

        @Synchronized
        fun forStyle(context: Context, style: EmojiStyle.Style): EmojiImages? {
            val directory = style.directory ?: return null
            return packs.getOrPut(style) { EmojiImages(context.applicationContext.assets, directory) }
        }
    }
}
