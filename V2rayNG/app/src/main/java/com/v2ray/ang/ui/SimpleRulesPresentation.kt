package com.v2ray.ang.ui

/** Presentation of saved Simple choices, not a claim about the live core's config. */
internal object SimpleRulesPresentation {
    enum class SiteMode { ALL, ONLY, EXCLUDE }

    enum class SiteOutcome {
        ALL, ALL_EXCEPT_RU, ONLY_EMPTY, ONLY_FOREIGN, ONLY_ENTRIES,
        EXCLUDE_EMPTY, EXCLUDE_EMPTY_RU, EXCLUDE_ENTRIES,
    }

    data class Sites(
        val outcome: SiteOutcome,
        val showEntries: Boolean,
        val ruDirect: Boolean,
        val foreignAvailable: Boolean,
        val foreignProxy: Boolean,
    )

    fun sites(mode: SiteMode, hasEntries: Boolean, ruDirect: Boolean, foreignProxy: Boolean): Sites {
        val outcome = when (mode) {
            SiteMode.ALL -> if (ruDirect) SiteOutcome.ALL_EXCEPT_RU else SiteOutcome.ALL
            SiteMode.ONLY -> when {
                hasEntries -> SiteOutcome.ONLY_ENTRIES
                foreignProxy -> SiteOutcome.ONLY_FOREIGN
                else -> SiteOutcome.ONLY_EMPTY
            }
            SiteMode.EXCLUDE -> when {
                hasEntries -> SiteOutcome.EXCLUDE_ENTRIES
                ruDirect -> SiteOutcome.EXCLUDE_EMPTY_RU
                else -> SiteOutcome.EXCLUDE_EMPTY
            }
        }
        val foreignAvailable = mode == SiteMode.ONLY
        return Sites(outcome, mode != SiteMode.ALL, ruDirect, foreignAvailable, foreignAvailable && foreignProxy)
    }

    enum class AppMode { ALL, ONLY, EXCLUDE }
    enum class AppOutcome { ALL, EMPTY_ONLY, EMPTY_EXCLUDE, ONLY, EXCLUDE }

    data class Apps(val outcome: AppOutcome, val firewallChangesSelection: Boolean)


    fun appMode(enabled: Boolean, bypass: Boolean): AppMode = when {
        !enabled -> AppMode.ALL
        bypass -> AppMode.EXCLUDE
        else -> AppMode.ONLY
    }

    fun apps(mode: AppMode, selected: Set<String>, firewallPackages: Set<String> = emptySet()): Apps = when (mode) {
        AppMode.ALL -> Apps(AppOutcome.ALL, false)
        AppMode.ONLY -> if (selected.isEmpty()) Apps(AppOutcome.EMPTY_ONLY, false)
            else Apps(AppOutcome.ONLY, firewallPackages.any { it !in selected })
        AppMode.EXCLUDE -> if (selected.isEmpty()) Apps(AppOutcome.EMPTY_EXCLUDE, false)
            else Apps(AppOutcome.EXCLUDE, selected.any { it in firewallPackages })
    }

    fun installedAppSelectionCount(packages: Set<String>, installedPackages: Set<String>?): Int? =
        if (packages.isEmpty()) 0 else installedPackages?.let { installed -> packages.count { it in installed } }

    enum class ApplyStatus { PENDING, SAVED, SAVED_DISCONNECTED }

    fun applyStatus(connected: Boolean, restartPending: Boolean): ApplyStatus = when {
        !connected -> ApplyStatus.SAVED_DISCONNECTED
        restartPending -> ApplyStatus.PENDING
        else -> ApplyStatus.SAVED
    }

    fun showTrustedWifi(connected: Boolean, restartPending: Boolean, trustedMatch: Boolean): Boolean =
        connected && !restartPending && trustedMatch

    enum class EntryKind { DOMAIN, DOMAIN_LIST, IP_LIST, IP, PATTERN }

    fun entries(value: String?): List<String> = value.orEmpty().split(',', '\n').map(String::trim).filter(String::isNotEmpty)

    fun entryKind(value: String): EntryKind {
        val address = value.substringBefore('/')
        return when {
            value.startsWith("geosite:", ignoreCase = true) || value.startsWith("ext:", ignoreCase = true) -> EntryKind.DOMAIN_LIST
            value.startsWith("geoip:", ignoreCase = true) -> EntryKind.IP_LIST
            ':' in address && address.all { it in "0123456789abcdefABCDEF:." } -> EntryKind.IP
            address.split('.').let { parts -> parts.size == 4 && parts.all { it.toIntOrNull() in 0..255 } } -> EntryKind.IP
            value.startsWith("regexp:", ignoreCase = true) || value.startsWith("keyword:", ignoreCase = true) -> EntryKind.PATTERN
            else -> EntryKind.DOMAIN
        }
    }
}
