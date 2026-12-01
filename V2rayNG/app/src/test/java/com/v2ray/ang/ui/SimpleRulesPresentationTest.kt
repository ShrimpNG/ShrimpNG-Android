package com.v2ray.ang.ui

import com.v2ray.ang.ui.SimpleRulesPresentation.AppMode
import com.v2ray.ang.ui.SimpleRulesPresentation.AppOutcome
import com.v2ray.ang.ui.SimpleRulesPresentation.ApplyStatus
import com.v2ray.ang.ui.SimpleRulesPresentation.EntryKind
import com.v2ray.ang.ui.SimpleRulesPresentation.SiteMode
import com.v2ray.ang.ui.SimpleRulesPresentation.SiteOutcome
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class SimpleRulesPresentationTest {
    @Test
    fun `proxy all ignores the saved list but keeps the Russian direct exception`() {
        val state = SimpleRulesPresentation.sites(SiteMode.ALL, hasEntries = true, ruDirect = true, foreignProxy = true)

        assertEquals(SiteOutcome.ALL_EXCEPT_RU, state.outcome)
        assertFalse(state.showEntries)
        assertFalse(state.foreignAvailable)
        assertFalse(state.foreignProxy)
        assertTrue(state.ruDirect)
    }

    @Test
    fun `an empty only list sends traffic direct even when Russian direct is enabled`() {
        val state = SimpleRulesPresentation.sites(SiteMode.ONLY, hasEntries = false, ruDirect = true, foreignProxy = false)

        assertEquals(SiteOutcome.ONLY_EMPTY, state.outcome)
        assertTrue(state.showEntries)
        assertTrue(state.foreignAvailable)
    }

    @Test
    fun `foreign services are a proxy exception even without manual entries`() {
        val state = SimpleRulesPresentation.sites(SiteMode.ONLY, hasEntries = false, ruDirect = true, foreignProxy = true)

        assertEquals(SiteOutcome.ONLY_FOREIGN, state.outcome)
        assertTrue(state.foreignProxy)
    }

    @Test
    fun `an empty bypass list still preserves the Russian direct exception`() {
        assertEquals(SiteOutcome.EXCLUDE_EMPTY_RU, SimpleRulesPresentation.sites(SiteMode.EXCLUDE, false, true, true).outcome)
        assertEquals(SiteOutcome.EXCLUDE_EMPTY, SimpleRulesPresentation.sites(SiteMode.EXCLUDE, false, false, false).outcome)
    }

    @Test
    fun `ordinary selected lists keep their respective default routes`() {
        assertEquals(SiteOutcome.ONLY_ENTRIES, SimpleRulesPresentation.sites(SiteMode.ONLY, true, false, false).outcome)
        assertEquals(SiteOutcome.EXCLUDE_ENTRIES, SimpleRulesPresentation.sites(SiteMode.EXCLUDE, true, false, false).outcome)
        assertEquals(SiteOutcome.ALL, SimpleRulesPresentation.sites(SiteMode.ALL, false, false, false).outcome)
    }

    @Test
    fun `saved per-app settings map to modes without treating a disabled filter as exclusion`() {
        assertEquals(AppMode.ALL, SimpleRulesPresentation.appMode(enabled = false, bypass = true))
        assertEquals(AppMode.ONLY, SimpleRulesPresentation.appMode(enabled = true, bypass = false))
        assertEquals(AppMode.EXCLUDE, SimpleRulesPresentation.appMode(enabled = true, bypass = true))
    }

    @Test
    fun `an empty inclusion list places no filter on apps`() {
        assertEquals(AppOutcome.EMPTY_ONLY, SimpleRulesPresentation.apps(AppMode.ONLY, emptySet()).outcome)
        assertEquals(AppOutcome.EMPTY_EXCLUDE, SimpleRulesPresentation.apps(AppMode.EXCLUDE, emptySet()).outcome)
        assertEquals(AppOutcome.ALL, SimpleRulesPresentation.apps(AppMode.ALL, setOf("app")).outcome)
        assertEquals(AppOutcome.ONLY, SimpleRulesPresentation.apps(AppMode.ONLY, setOf("app")).outcome)
        assertEquals(AppOutcome.EXCLUDE, SimpleRulesPresentation.apps(AppMode.EXCLUDE, setOf("app")).outcome)
    }

    @Test
    fun `firewall is surfaced only if it changes the saved allow or deny list`() {
        val chosen = setOf("chosen")
        val extra = setOf("extra")
        assertTrue(SimpleRulesPresentation.apps(AppMode.ONLY, chosen, extra).firewallChangesSelection)
        assertTrue(SimpleRulesPresentation.apps(AppMode.EXCLUDE, chosen, chosen).firewallChangesSelection)
        assertFalse(SimpleRulesPresentation.apps(AppMode.ONLY, chosen, chosen).firewallChangesSelection)
        assertFalse(SimpleRulesPresentation.apps(AppMode.EXCLUDE, chosen, extra).firewallChangesSelection)
        assertFalse(SimpleRulesPresentation.apps(AppMode.ONLY, emptySet(), extra).firewallChangesSelection)
    }

    @Test
    fun `the summary only counts installed apps from the saved selection`() {
        val count = SimpleRulesPresentation.installedAppSelectionCount(
            packages = setOf("dev.installed", "dev.missing", "dev.old.missing"),
            installedPackages = setOf("dev.installed", "dev.unselected"),
        )
        assertEquals(1, count)
    }

    @Test
    fun `unknown inventory does not report the whole saved list as installed`() {
        assertEquals(null, SimpleRulesPresentation.installedAppSelectionCount(setOf("dev.selected"), null))
    }

    @Test
    fun `an empty selection can be reported without fetching the inventory`() {
        assertEquals(0, SimpleRulesPresentation.installedAppSelectionCount(emptySet(), null))
    }

    @Test
    fun `an active session with a queued restart is pending not applied`() {
        assertEquals(ApplyStatus.PENDING, SimpleRulesPresentation.applyStatus(connected = true, restartPending = true))
        assertEquals(ApplyStatus.SAVED, SimpleRulesPresentation.applyStatus(connected = true, restartPending = false))
        assertEquals(ApplyStatus.SAVED_DISCONNECTED, SimpleRulesPresentation.applyStatus(connected = false, restartPending = true))
    }

    @Test
    fun `trusted Wi-Fi notice requires a current match and no pending settings`() {
        assertTrue(SimpleRulesPresentation.showTrustedWifi(connected = true, restartPending = false, trustedMatch = true))
        assertFalse(SimpleRulesPresentation.showTrustedWifi(connected = true, restartPending = true, trustedMatch = true))
        assertFalse(SimpleRulesPresentation.showTrustedWifi(connected = true, restartPending = false, trustedMatch = false))
        assertFalse(SimpleRulesPresentation.showTrustedWifi(connected = false, restartPending = false, trustedMatch = true))
    }

    @Test
    fun `preference parsing retains literal entries and distinguishes lists from individual targets`() {
        val entries = SimpleRulesPresentation.entries("ExAmPlE.org, geosite:YouTube\ngeoip:Ru, 192.0.2.0/24, 2001:db8::1, regexp:^www, , ExAmPlE.org")

        assertEquals(listOf("ExAmPlE.org", "geosite:YouTube", "geoip:Ru", "192.0.2.0/24", "2001:db8::1", "regexp:^www", "ExAmPlE.org"), entries)
        assertEquals(listOf(EntryKind.DOMAIN, EntryKind.DOMAIN_LIST, EntryKind.IP_LIST, EntryKind.IP, EntryKind.IP, EntryKind.PATTERN, EntryKind.DOMAIN),
            entries.map(SimpleRulesPresentation::entryKind))
    }
}
