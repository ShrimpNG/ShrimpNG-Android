package com.v2ray.ang.handler

import android.content.Context
import android.content.res.AssetManager
import com.v2ray.ang.AppConfig
import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.mockito.kotlin.doReturn
import org.mockito.kotlin.mock

class RoutingDefaultsTest {
    private val preset = setOf("com.example.preset")

    @Test fun `unset site mode bypasses selected sites`() {
        assertEquals(AppConfig.ROUTING_MODE_BYPASS_SELECTED, settings().sitesMode())
    }

    @Test fun `explicit site modes are preserved verbatim`() {
        for (mode in listOf(AppConfig.ROUTING_MODE_PROXY_ALL, AppConfig.ROUTING_MODE_PROXY_SELECTED, "")) {
            assertEquals(mode, settings(strings = mapOf(AppConfig.PREF_ROUTING_SIMPLE_MODE to mode)).sitesMode())
        }
    }

    @Test fun `unset per app controls enable bypass mode`() {
        assertTrue(settings().perAppEnabled())
        assertTrue(settings().bypassApps())
    }

    @Test fun `explicitly disabled app controls are preserved`() {
        val stored = settings(bools = mapOf(AppConfig.PREF_PER_APP_PROXY to false, AppConfig.PREF_BYPASS_APPS to false))
        assertEquals(false, stored.perAppEnabled())
        assertEquals(false, stored.bypassApps())
    }

    @Test fun `absent app selection falls back to the preset`() {
        assertEquals(preset, settings().selectedPackages { preset })
    }

    @Test fun `old bypass selection is supplemented with the default preset`() {
        val custom = setOf("com.example.Custom")
        val stored = settings(
            bools = mapOf(AppConfig.PREF_BYPASS_APPS to true),
            sets = mapOf(AppConfig.PREF_PER_APP_PROXY_SET to custom),
        )
        assertEquals(custom + preset, stored.selectedPackages { preset })
    }

    @Test fun `upgrading the old implicit allow list does not invert it`() {
        val custom = setOf("com.example.OnlyThroughVpn")
        val stored = settings(
            bools = mapOf(AppConfig.PREF_PER_APP_PROXY to true),
            sets = mapOf(AppConfig.PREF_PER_APP_PROXY_SET to custom),
        )
        assertTrue(stored.perAppEnabled())
        assertEquals(false, stored.bypassApps())
        assertEquals(custom, stored.selectedPackages { error("Do not add bypass packages to the old allow list") })
    }

    @Test fun `an unused old app list does not become an active allow list on upgrade`() {
        val stored = settings(sets = mapOf(AppConfig.PREF_PER_APP_PROXY_SET to setOf("com.example.Saved")))
        assertEquals(false, stored.perAppEnabled())
    }

    @Test fun `an enabled old filter with no saved list stays in allow mode`() {
        val stored = settings(bools = mapOf(AppConfig.PREF_PER_APP_PROXY to true))
        assertTrue(stored.perAppEnabled())
        assertEquals(false, stored.bypassApps())
        assertEquals(emptySet<String>(), stored.selectedPackages { error("Not an opt-in to the new preset") })
    }

    @Test fun `selecting the first allowed app does not disable a new filter`() {
        val enabledWithNewDefaults = TestStore(bools = mutableMapOf(AppConfig.PREF_BYPASS_APPS to false))
        val app = setOf("com.example.OnlyThroughVpn")
        assertTrue(enabledWithNewDefaults.settings().perAppEnabled())
        assertTrue(enabledWithNewDefaults.settings().saveSelectedPackages(app) { preset })
        val reopened = enabledWithNewDefaults.settings()
        assertTrue(reopened.perAppEnabled())
        assertEquals(false, reopened.bypassApps())
        assertEquals(app, reopened.selectedPackages { preset })
    }

    @Test fun `unchanged allow selection does not add the bypass preset`() {
        val custom = setOf("com.example.Custom")
        val stored = settings(
            bools = mapOf(AppConfig.PREF_BYPASS_APPS to false),
            sets = mapOf(AppConfig.PREF_PER_APP_PROXY_SET to custom),
        )
        assertEquals(custom, stored.selectedPackages { error("Preset should not be read in allow mode") })
    }

    @Test fun `disabling the automatic list keeps manually selected packages`() {
        val manual = setOf("com.example.Custom", "com.example.preset")
        val automatic = preset + "com.example.automatic"
        val stored = settings(
            bools = mapOf(AppConfig.PREF_PER_APP_RUSSIAN_APPS to false),
            sets = mapOf(
                AppConfig.PREF_PER_APP_PROXY_SET to manual,
                AppConfig.PREF_PER_APP_BYPASS_SET to (manual + automatic),
            ),
        )
        assertEquals(manual, stored.selectedPackages { automatic })
    }

    @Test fun `a saved bypass choice does not reselect explicitly cleared packages`() {
        val custom = setOf("com.example.Custom")
        for (selected in listOf(emptySet(), custom)) {
            val stored = settings(sets = mapOf(
                AppConfig.PREF_PER_APP_PROXY_SET to custom,
                AppConfig.PREF_PER_APP_BYPASS_SET to selected,
            ))
            assertEquals(selected, stored.selectedPackages { error("Preset should not be read after an explicit bypass selection") })
        }
    }

    @Test fun `manual checks inside and outside the preset survive disabling it`() {
        val manuallyChecked = preset + "com.example.Manual"
        val builtIn = preset + "com.example.Automatic"
        val store = TestStore()
        store.settings().setRussianAppsEnabled(false) { builtIn }
        store.settings().saveSelectedPackages(manuallyChecked) { builtIn }
        store.settings().setRussianAppsEnabled(true) { builtIn }
        assertEquals(manuallyChecked + builtIn, store.settings().selectedPackages { builtIn })
        store.settings().setRussianAppsEnabled(false) { builtIn }
        assertEquals(manuallyChecked, store.settings().selectedPackages { builtIn })
    }

    @Test fun `an explicit uncheck stays clear after turning the preset off and back on`() {
        val store = TestStore()
        store.settings().saveSelectedPackages(emptySet()) { preset }
        store.settings().setRussianAppsEnabled(false) { preset }
        store.settings().setRussianAppsEnabled(true) { preset }
        assertEquals(emptySet<String>(), store.settings().selectedPackages { preset })
    }

    @Test fun `migration keeps prior bypass removals and known manual picks`() {
        val removed = "com.example.Removed"
        val automatic = "com.example.Automatic"
        val custom = "com.example.Custom"
        val builtIn = preset + setOf(removed, automatic)
        val manual = preset + custom
        val snapshot = manual + automatic
        val store = TestStore(sets = mutableMapOf(
            AppConfig.PREF_PER_APP_PROXY_SET to preset,
            AppConfig.PREF_PER_APP_BYPASS_SET to snapshot,
        ))
        assertEquals(snapshot, store.settings().selectedPackages { builtIn })
        store.settings().setRussianAppsEnabled(false) { builtIn }
        assertEquals(manual, store.settings().selectedPackages { builtIn })
        store.bools[AppConfig.PREF_BYPASS_APPS] = false
        val allowed = setOf("com.example.Allowed")
        store.settings().saveSelectedPackages(allowed) { error("Should not load the preset in allow mode") }
        assertEquals(allowed, store.settings().selectedPackages { error("No preset in allow mode") })
        store.bools[AppConfig.PREF_BYPASS_APPS] = true
        assertEquals(manual, store.settings().selectedPackages { builtIn })
        store.settings().setRussianAppsEnabled(true) { builtIn }
        assertEquals(snapshot, store.settings().selectedPackages { builtIn })
    }

    @Test fun `a new preset member is not lost after a manual edit`() {
        val manual = "com.example.HandPicked"
        val store = TestStore()
        store.settings().saveSelectedPackages(preset + manual) { preset }
        assertEquals(preset + setOf(manual, "com.example.AddedLater"),
            store.settings().selectedPackages { preset + "com.example.AddedLater" })
    }

    @Test fun `the bundled package preset is read without changing identifiers`() {
        val filename = "default_russian_apps.txt"
        val file = File("src/main/assets/$filename")
        val assets = mock<AssetManager> { on { open(filename) } doReturn file.readBytes().inputStream() }
        val context = mock<Context> { on { this.assets } doReturn assets }
        val packages = RoutingDefaults.russianPackages(context)
        assertTrue(packages.isNotEmpty())
        assertEquals(file.readLines().toSet(), packages)
    }

    private fun settings(
        strings: Map<String, String> = emptyMap(),
        bools: Map<String, Boolean> = emptyMap(),
        sets: Map<String, Set<String>> = emptyMap(),
    ) = RoutingDefaults.Settings(
        strings::get, { key, default -> bools[key] ?: default }, sets::get,
        { _, _ -> error("Reading preferences must not write") }, { _, _ -> error("Reading preferences must not write") },
    )

    private class TestStore(
        val bools: MutableMap<String, Boolean> = mutableMapOf(),
        val sets: MutableMap<String, Set<String>> = mutableMapOf(),
    ) {
        fun settings() = RoutingDefaults.Settings(
            { null }, { key, default -> bools[key] ?: default }, sets::get,
            { key, value -> bools[key] = value; true }, { key, value -> sets[key] = value; true },
        )
    }
}
