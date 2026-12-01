package com.v2ray.ang.handler

import android.app.Application
import android.graphics.Typeface
import androidx.emoji2.text.AppleEmojiExclusions
import androidx.emoji2.text.AppleEmojiSpan
import androidx.emoji2.text.EmojiCompat
import androidx.emoji2.text.MetadataRepo
import com.v2ray.ang.AppConfig
import com.v2ray.ang.receiver.WidgetProvider
import com.v2ray.ang.util.LogUtil
import java.nio.ByteBuffer
import kotlin.concurrent.thread

/** Widgets pick up the preference immediately. EmojiCompat is configured at the UI process start. */
object EmojiStyle {
    enum class Style(val prefValue: String, internal val directory: String?) {
        APPLE("apple", "apple"),
        TWEMOJI("twemoji", "twemoji"),
        SYSTEM("system", null);

        companion object {
            fun from(value: String?): Style = entries.firstOrNull { it.prefValue == value } ?: APPLE
        }
    }

    private const val META_ASSET = "emoji/emoji_meta.bin"

    fun current(): Style = Style.from(MmkvManager.decodeSettingsString(AppConfig.PREF_EMOJI_STYLE))

    fun set(application: Application, style: Style) {
        if (style != current() && MmkvManager.encodeSettings(AppConfig.PREF_EMOJI_STYLE, style.prefValue)) {
            WidgetProvider.refresh(application)
        }
    }

    /** The style this process was started with — what app screens draw until they restart. */
    var active: Style = Style.SYSTEM
        private set

    fun install(application: Application) {
        active = current()
        val images = EmojiImages.forStyle(application, active) ?: return
        val loader = EmojiCompat.MetadataRepoLoader { callback ->
            loaderRan = true
            try {
                // EmojiCompat only uses Noto's metadata; the span draws the selected pack.
                // Its stream reader can fail on a short read from a compressed asset.
                val bytes = application.assets.open(META_ASSET).use { it.readBytes() }
                val repo = MetadataRepo.create(Typeface.DEFAULT, ByteBuffer.wrap(bytes))
                metadataRepo = repo
                callback.onLoaded(repo)
                clearExclusions()
            } catch (t: Throwable) {
                LogUtil.e(AppConfig.TAG, "EmojiStyle: metadata failed", t)
                loadError = t.message ?: t.javaClass.simpleName
                callback.onFailed(t)
            }
        }
        val config = object : EmojiCompat.Config(loader) {}
            // Otherwise emoji2 uses a no-op processor on Android 15 and newer.
            .setUseAfterUpdatableSystemFonts(true)
            .setReplaceAll(true)
            .setSpanFactory { rasterizer ->
                AppleEmojiSpan(rasterizer) { glyph ->
                    images.forCodepoints(IntArray(glyph.codepointsLength) { glyph.getCodepointAt(it) })
                }
            }
            .registerInitCallback(object : EmojiCompat.InitCallback() {
                override fun onInitialized() = clearExclusions()

                override fun onFailed(throwable: Throwable?) {
                    LogUtil.e(AppConfig.TAG, "EmojiStyle: EmojiCompat failed: ${throwable?.message}")
                    loadError = throwable?.message ?: throwable?.javaClass?.simpleName ?: "unknown"
                }
            })
        EmojiCompat.init(config)
        // Do not wait for the first visible EmojiSpan to read the image index on the UI thread.
        thread(name = "EmojiIndex") { images.warm() }
    }

    @Volatile
    private var metadataRepo: MetadataRepo? = null

    /** Whether EmojiCompat asked for the metadata, rather than going no-op. */
    @Volatile
    var loaderRan = false
        private set

    /** Why the bundled set isn't on screen, if it failed to load; shown on Themes & icons. */
    @Volatile
    var loadError: String? = null
        private set

    private fun clearExclusions() {
        val repo = metadataRepo ?: return
        runCatching { AppleEmojiExclusions.clear(repo) }
            .onFailure { LogUtil.e(AppConfig.TAG, "EmojiStyle: clearing exclusions failed", it) }
    }
}
