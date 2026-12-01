package com.v2ray.ang.handler

import android.content.Context
import com.v2ray.ang.AppConfig
import com.v2ray.ang.util.Utils

/** Effective routing preferences. Reading a default never writes a setting. */
object RoutingDefaults {
    private const val RUSSIAN_PACKAGES_ASSET = "default_russian_apps.txt"
    private val settings = Settings(
        MmkvManager::decodeSettingsString,
        MmkvManager::decodeSettingsBool,
        MmkvManager::decodeSettingsStringSet,
        MmkvManager::encodeSettings,
        { key, values -> MmkvManager.encodeSettings(key, values.toMutableSet()) },
    )

    @Volatile
    private var cachedRussianPackages: Set<String>? = null

    fun sitesMode(): String = settings.sitesMode()

    fun perAppEnabled(): Boolean = settings.perAppEnabled()

    fun bypassApps(): Boolean = settings.bypassApps()

    fun setAppFilter(enabled: Boolean, bypass: Boolean): Boolean = settings.setAppFilter(enabled, bypass)

    fun russianAppsEnabled(): Boolean = settings.russianAppsEnabled()

    fun setRussianAppsEnabled(context: Context, enabled: Boolean): Boolean =
        settings.setRussianAppsEnabled(enabled) { russianPackages(context) }

    fun selectedPackages(context: Context): Set<String> = settings.selectedPackages { russianPackages(context) }

    fun saveSelectedPackages(context: Context, selection: Set<String>): Boolean =
        settings.saveSelectedPackages(selection) { russianPackages(context) }

    /** The full preset; installation checks belong at the point where it is applied. */
    fun russianPackages(context: Context): Set<String> {
        cachedRussianPackages?.let { return it }
        val text = Utils.readTextFromAssets(context, RUSSIAN_PACKAGES_ASSET)
        return buildSet {
            text.lineSequence().map(String::trim).filter(String::isNotEmpty).forEach(::add)
        }.also { if (it.isNotEmpty()) cachedRussianPackages = it }
    }

    internal class Settings(
        private val string: (String) -> String?,
        private val boolean: (String, Boolean) -> Boolean,
        private val stringSet: (String) -> Set<String>?,
        private val writeBoolean: (String, Boolean) -> Boolean,
        private val writeSet: (String, Set<String>) -> Boolean,
    ) {
        fun sitesMode(): String = string(AppConfig.PREF_ROUTING_SIMPLE_MODE) ?: AppConfig.ROUTING_MODE_BYPASS_SELECTED

        fun perAppEnabled(): Boolean = boolean(AppConfig.PREF_PER_APP_PROXY, !hasLegacyAppList())

        fun bypassApps(): Boolean = boolean(
            AppConfig.PREF_BYPASS_APPS,
            !hasLegacyAppList() && !boolean(AppConfig.PREF_PER_APP_PROXY, false),
        )

        // Store the mode explicitly whenever the new UI edits the filter. An old enabled flag
        // with no mode meant allow-only, even if the user never saved a list.
        fun setAppFilter(enabled: Boolean, bypass: Boolean): Boolean =
            writeBoolean(AppConfig.PREF_BYPASS_APPS, bypass) && writeBoolean(AppConfig.PREF_PER_APP_PROXY, enabled)

        // The shared list was opt-in and its implicit mode was an allow list. A newer bypass
        // snapshot (including an explicitly empty one) already uses the preset defaults.
        private fun hasLegacyAppList(): Boolean = stringSet(AppConfig.PREF_PER_APP_PROXY_SET) != null &&
            stringSet(AppConfig.PREF_PER_APP_BYPASS_SET) == null &&
            stringSet(AppConfig.PREF_PER_APP_BYPASS_OVERRIDES) == null

        fun russianAppsEnabled(): Boolean = boolean(AppConfig.PREF_PER_APP_RUSSIAN_APPS, true)

        fun selectedPackages(preset: () -> Set<String>): Set<String> {
            if (!bypassApps()) return legacySelection()
            val enabled = russianAppsEnabled()
            readOverrides()?.let { return it.selected(if (enabled) preset() else emptySet()) }
            // Keep old snapshots byte-for-byte effective until the user changes this setting.
            val legacy = legacySelection()
            val previous = stringSet(AppConfig.PREF_PER_APP_BYPASS_SET)
            if (enabled) return previous ?: (legacy + preset())
            return if (previous == null) legacy else migrate(preset(), legacy, previous).included
        }

        fun setRussianAppsEnabled(enabled: Boolean, preset: () -> Set<String>): Boolean {
            if (enabled == russianAppsEnabled()) return true
            // Freeze the old bypass selection before changing its interpretation or the allow list.
            if (readOverrides() == null && !writeOverrides(migrate(preset()))) return false
            return writeBoolean(AppConfig.PREF_PER_APP_RUSSIAN_APPS, enabled)
        }

        fun saveSelectedPackages(selection: Set<String>, preset: () -> Set<String>): Boolean {
            if (!bypassApps()) {
                // Saving the first allow list must not make a new configuration look like an
                // inactive legacy list. Persist the effective switches before writing the list.
                return setAppFilter(perAppEnabled(), bypass = false) && writeSet(AppConfig.PREF_PER_APP_PROXY_SET, selection)
            }
            val builtIn = preset()
            val previous = readOverrides() ?: migrate(builtIn)
            val effective = previous.selected(if (russianAppsEnabled()) builtIn else emptySet())
            val checked = selection - effective
            val unchecked = effective - selection
            if (checked.isEmpty() && unchecked.isEmpty()) return true
            return writeOverrides(BypassOverrides(
                included = (previous.included + checked) - unchecked,
                excluded = (previous.excluded + unchecked) - checked,
            ))
        }

        private fun legacySelection() = stringSet(AppConfig.PREF_PER_APP_PROXY_SET).orEmpty()

        private fun migrate(
            preset: Set<String>,
            legacy: Set<String> = legacySelection(),
            previous: Set<String>? = stringSet(AppConfig.PREF_PER_APP_BYPASS_SET),
        ): BypassOverrides = if (previous == null) {
            BypassOverrides(legacy, emptySet())
        } else {
            // A flat snapshot cannot distinguish automatic checks from manual ones; outside the
            // preset, or already in the old shared selection, a check is known to be explicit.
            BypassOverrides(previous.filterTo(mutableSetOf()) { it !in preset || it in legacy }, preset - previous)
        }

        private fun readOverrides(): BypassOverrides? = stringSet(AppConfig.PREF_PER_APP_BYPASS_OVERRIDES)?.let { saved ->
            val included = mutableSetOf<String>()
            val excluded = mutableSetOf<String>()
            saved.forEach { entry ->
                if (entry.length > 1) when (entry[0]) {
                    '+' -> included.add(entry.substring(1))
                    '-' -> excluded.add(entry.substring(1))
                }
            }
            BypassOverrides(included, excluded)
        }

        // One MMKV value keeps both sides of an edit consistent across the UI and VPN processes.
        private fun writeOverrides(overrides: BypassOverrides): Boolean =
            writeSet(AppConfig.PREF_PER_APP_BYPASS_OVERRIDES, buildSet {
                overrides.included.forEach { add("+$it") }
                overrides.excluded.forEach { add("-$it") }
            })

        private data class BypassOverrides(val included: Set<String>, val excluded: Set<String>) {
            fun selected(preset: Set<String>): Set<String> = (preset - excluded) + included
        }
    }
}
