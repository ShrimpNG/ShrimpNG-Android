package com.v2ray.ang.util

import com.v2ray.ang.dto.AppInfo
import java.text.Collator

/** Common filtering for both app-selection screens. Keep selected system apps reachable. */
object AppListPresentation {
    data class Row(val packageName: String, val installedApp: AppInfo?) {
        val appName: String get() = installedApp?.appName ?: packageName
    }

    fun display(
        apps: List<AppInfo>,
        selected: Set<String>,
        showSystem: Boolean,
        selectedFirst: Boolean,
        query: String,
        pinnedPackage: String? = null,
        presetPackages: Set<String>? = null,
        showMissingPreset: Boolean = false,
    ): List<Row> {
        val rows = if (presetPackages != null && showMissingPreset) {
            // Determine presence before applying the system-app or search filters.
            val installed = apps.associateBy(AppInfo::packageName)
            presetPackages.map { Row(it, installed[it]) }
        } else {
            apps.filter { presetPackages == null || it.packageName in presetPackages }
                .map { Row(it.packageName, it) }
        }
        val key = query.trim()
        return rows.filter { showSystem || it.installedApp?.isSystemApp != true || it.packageName in selected }
            .filter { key.isEmpty() || it.appName.contains(key, ignoreCase = true) || it.packageName.contains(key, ignoreCase = true) }
            .sortedWith(compareBy<Row> { if (it.packageName == pinnedPackage) 0 else 1 }
                .thenBy { if (selectedFirst && it.packageName in selected) 0 else 1 }
                .thenBy { it.installedApp == null }
                .thenBy(Collator.getInstance()) { it.appName }
                .thenBy { it.packageName })
    }

    fun indexLetter(name: String): String {
        val trimmed = name.trimStart()
        if (trimmed.isEmpty()) return "#"
        val cp = trimmed.codePointAt(0)
        return if (Character.isLetter(cp)) String(Character.toChars(cp)).uppercase() else "#"
    }
}
