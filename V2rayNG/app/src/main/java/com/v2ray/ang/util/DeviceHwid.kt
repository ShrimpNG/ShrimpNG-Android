package com.v2ray.ang.util

import android.content.Context
import android.os.Build
import android.provider.Settings
import com.v2ray.ang.AppConfig
import com.v2ray.ang.handler.MmkvManager
import okhttp3.Request
import java.net.URI
import java.security.MessageDigest
import java.util.UUID

object DeviceHwid {

    private const val KEY_FALLBACK_HWID = "pref_device_hwid_fallback"

    fun isEnabled(): Boolean =
        MmkvManager.decodeSettingsBool(AppConfig.PREF_SEND_HWID_ENABLED, true)

    fun isDomainScoped(): Boolean =
        MmkvManager.decodeSettingsBool(AppConfig.PREF_HWID_DOMAIN_SCOPED, false)

    fun hardwareId(context: Context, subscriptionUrl: String? = null): String {
        val custom = MmkvManager.decodeSettingsString(AppConfig.PREF_CUSTOM_HWID)?.trim()
        if (!custom.isNullOrEmpty()) {
            return custom.take(36)
        }

        val androidId = try {
            Settings.Secure.getString(context.contentResolver, Settings.Secure.ANDROID_ID)
        } catch (_: Exception) {
            null
        }?.trim().orEmpty()

        val rawId = if (androidId.isNotEmpty() && androidId != "9774d56d682e549c") {
            androidId
        } else {
            var stored = MmkvManager.decodeSettingsString(KEY_FALLBACK_HWID)?.trim()
            if (stored.isNullOrEmpty()) {
                stored = UUID.randomUUID().toString()
                MmkvManager.encodeSettings(KEY_FALLBACK_HWID, stored)
            }
            stored
        }

        val domainScope = if (isDomainScoped()) extractDomainScope(subscriptionUrl) else null
        return deriveHashedHwid(
            rawId = rawId,
            manufacturer = Build.MANUFACTURER.orEmpty(),
            model = Build.MODEL.orEmpty(),
            brand = Build.BRAND.orEmpty(),
            device = Build.DEVICE.orEmpty(),
            product = Build.PRODUCT.orEmpty(),
            board = Build.BOARD.orEmpty(),
            hardware = Build.HARDWARE.orEmpty(),
            domainScope = domainScope,
        )
    }

    fun applyToRequest(context: Context, requestBuilder: Request.Builder, subscriptionUrl: String? = null) {
        if (!isEnabled()) return

        val hwid = hardwareId(context, subscriptionUrl)
        if (hwid.isEmpty()) return

        requestBuilder.header("X-HWID", hwid)
        requestBuilder.header("X-Device-OS", "Android")
        requestBuilder.header(
            "X-Ver-OS",
            Build.VERSION.RELEASE.orEmpty().ifEmpty { "unknown" }
        )
        requestBuilder.header("X-Device-Model", deviceModel())
    }

    private fun deviceModel(): String = try {
        Build.MODEL?.trim()?.ifEmpty { "Unknown" } ?: "Unknown"
    } catch (_: Exception) {
        "Unknown"
    }
}

internal fun extractDomainScope(url: String?): String? = runCatching {
    url?.trim()
        ?.takeIf { it.isNotEmpty() }
        ?.let { URI(it).host?.trim()?.lowercase() }
        ?.takeIf { it.isNotEmpty() }
}.getOrNull()

internal fun deriveHashedHwid(
    rawId: String,
    manufacturer: String,
    model: String,
    brand: String,
    device: String,
    product: String,
    board: String,
    hardware: String,
    domainScope: String? = null,
): String {
    val deviceHash = sha256Hex("$rawId|$manufacturer|$model|$brand|$device|$product|$board|$hardware")
    val scope = domainScope?.trim()?.lowercase().orEmpty()
    val hex = sha256Hex("shrimpng_hwid_${scope}_$deviceHash").uppercase()
    return "${hex.substring(0, 8)}-${hex.substring(8, 12)}-${hex.substring(12, 16)}-${hex.substring(16, 20)}-${hex.substring(20, 32)}"
}

private fun sha256Hex(input: String): String {
    val digest = MessageDigest.getInstance("SHA-256").digest(input.toByteArray(Charsets.UTF_8))
    return digest.joinToString("") { "%02x".format(it) }
}
