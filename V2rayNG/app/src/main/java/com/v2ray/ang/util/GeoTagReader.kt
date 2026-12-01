package com.v2ray.ang.util

import android.content.Context
import com.v2ray.ang.AppConfig
import java.io.File

/** Reads installed geo tags through the same header index used to validate routing rules. */
object GeoTagReader {
    fun readGeositeTags(context: Context): List<String> = readTags(context, AppConfig.GEOSITE_DAT)

    fun readGeoipTags(context: Context): List<String> = readTags(context, AppConfig.GEOIP_DAT)

    private fun readTags(context: Context, fileName: String): List<String> {
        val directory = Utils.userAssetPath(context)
        if (directory.isEmpty()) return emptyList()
        return GeoDatIndex.codes(File(directory, fileName))?.toList().orEmpty()
    }
}
