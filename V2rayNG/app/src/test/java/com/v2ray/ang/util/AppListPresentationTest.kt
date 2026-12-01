package com.v2ray.ang.util

import android.graphics.drawable.Drawable
import com.v2ray.ang.dto.AppInfo
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test
import org.mockito.kotlin.mock

class AppListPresentationTest {
    private fun app(name: String, pkg: String, system: Boolean = false) =
        AppInfo(name, pkg, mock<Drawable>(), system, 0)

    @Test fun selectedSystemAppsRemainReachableWithSystemFilterOff() {
        val apps = listOf(app("Browser", "browser"), app("Selected", "selected", true), app("Hidden", "hidden", true))
        assertEquals(listOf("selected", "browser"),
            AppListPresentation.display(apps, setOf("selected"), false, true, "").map { it.packageName })
    }

    @Test fun searchMatchesNameOrPackageAndDoesNotChangeTheSelection() {
        val selected = setOf("hidden")
        val apps = listOf(app("Browser", "org.browser"), app("Other", "hidden", true))
        assertEquals(listOf("org.browser"),
            AppListPresentation.display(apps, selected, false, true, " ORG.BROWSER ").map { it.packageName })
        assertEquals(listOf("org.browser"),
            AppListPresentation.display(apps, selected, false, true, "BROWser").map { it.packageName })
        assertEquals(setOf("hidden"), selected)
    }

    @Test fun routingUnknownEntryStaysFirstAndSelectedFirstCanBeDisabled() {
        val apps = listOf(app("Z unknown", "unknown"), app("A browser", "browser"), app("B selected", "selected"))
        assertEquals(listOf("unknown", "selected", "browser"),
            AppListPresentation.display(apps, setOf("selected"), false, true, "", "unknown").map { it.packageName })
        assertEquals(listOf("unknown", "browser", "selected"),
            AppListPresentation.display(apps, setOf("selected"), false, false, "", "unknown").map { it.packageName })
    }

    @Test fun presetShowsOnlyInstalledAppsUntilExplicitlyExpanded() {
        val installed = app("Bank in Russian", "dev.bank")
        val selected = setOf("dev.bank", "dev.not.installed")
        val rows = AppListPresentation.display(listOf(installed), selected, false, true, "", presetPackages = selected)

        assertEquals(listOf("dev.bank"), rows.map { it.packageName })
        assertEquals("Bank in Russian", rows.single().appName)
        assertEquals(setOf("dev.bank", "dev.not.installed"), selected)
    }

    @Test fun expandedPresetSynthesizesOnlyItsMissingPackages() {
        val installed = app("Bank in Russian", "dev.bank")
        val apps = listOf(installed, app("Unrelated", "dev.abroad"), app("Other bank", "dev.BANK"))
        val selected = setOf("dev.bank", "dev.old.missing")

        val rows = AppListPresentation.display(apps, selected, false, true, "",
            presetPackages = setOf("dev.bank", "dev.new.missing"), showMissingPreset = true)

        assertEquals(listOf("dev.bank", "dev.new.missing"), rows.map { it.packageName })
        assertEquals("Bank in Russian", rows.first().appName)
        assertEquals(installed, rows.first().installedApp)
        assertNull(rows.last().installedApp)
        assertEquals(setOf("dev.bank", "dev.old.missing"), selected)
    }

    @Test fun ordinaryListDoesNotSynthesizeMissingSelectedPackages() {
        val rows = AppListPresentation.display(listOf(app("Browser", "dev.browser")),
            setOf("dev.missing"), false, true, "")
        assertEquals(listOf("dev.browser"), rows.map { it.packageName })
    }

    @Test fun presetRetainsSystemFilteringWithoutMislabelingInstalledAppsAsMissing() {
        val system = app("Bank", "dev.system", system = true)
        val preset = setOf(system.packageName)

        assertEquals(emptyList<String>(), AppListPresentation.display(listOf(system), emptySet(), false, true, "",
            presetPackages = preset).map { it.packageName })
        assertEquals(system, AppListPresentation.display(listOf(system), emptySet(), true, true, "",
            presetPackages = preset).single().installedApp)
        assertEquals(system, AppListPresentation.display(listOf(system), preset, false, true, "",
            presetPackages = preset).single().installedApp)
    }

    @Test fun presetSupportsSearchByInstalledLabelAndMissingPackage() {
        val apps = listOf(app("Payment app", "dev.bank"))
        val preset = setOf("dev.bank", "dev.missing")

        assertEquals("dev.bank", AppListPresentation.display(apps, emptySet(), false, true, " PayMENT ",
            presetPackages = preset).single().packageName)
        assertEquals("dev.missing", AppListPresentation.display(apps, emptySet(), false, true, "MISSING",
            presetPackages = preset, showMissingPreset = true).single().packageName)
    }

    @Test fun presetTickedFirstUsesSavedSelectionAndCanBeTurnedOff() {
        val apps = listOf(app("Zulu", "dev.z"), app("Alpha", "dev.a"))
        val preset = setOf("dev.z", "dev.a", "dev.missing")
        val selected = setOf("dev.z", "dev.missing")

        assertEquals(listOf("dev.z", "dev.missing", "dev.a"),
            AppListPresentation.display(apps, selected, false, true, "", presetPackages = preset, showMissingPreset = true).map { it.packageName })
        assertEquals(listOf("dev.a", "dev.z", "dev.missing"),
            AppListPresentation.display(apps, selected, false, false, "", presetPackages = preset, showMissingPreset = true).map { it.packageName })
    }

    @Test fun emptyPresetShowsNoApps() {
        val rows = AppListPresentation.display(listOf(app("Browser", "dev.browser")),
            emptySet(), false, true, "", presetPackages = emptySet())
        assertEquals(emptyList<String>(), rows.map { it.packageName })
    }
}
