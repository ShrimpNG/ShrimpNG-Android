package com.v2ray.ang.util

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test
import org.mockito.kotlin.doReturn
import org.mockito.kotlin.doThrow
import org.mockito.kotlin.mock
import org.mockito.kotlin.times
import org.mockito.kotlin.verify

class PackageUidResolverTest {
    private fun context(pm: PackageManager): Context = mock { on { packageManager } doReturn pm }

    // The resolver is a process-wide object with caches, so every test uses UIDs of its own.

    @Test fun uidWithoutPackageResolvesToNullAndIsAskedOnce() {
        // AID_DNS: the system resolver sends DNS on behalf of apps and has no package.
        val pm = mock<PackageManager> { on { getPackagesForUid(1051) } doReturn null }
        val ctx = context(pm)
        assertNull(PackageUidResolver.uidToPackageName(ctx, 1051))
        assertNull(PackageUidResolver.uidToPackageName(ctx, 1051))
        verify(pm, times(1)).getPackagesForUid(1051)
    }

    @Test fun failingLookupResolvesToNull() {
        val pm = mock<PackageManager> { on { getPackagesForUid(99_001) } doThrow SecurityException("denied") }
        assertNull(PackageUidResolver.uidToPackageName(context(pm), 99_001))
    }

    @Test fun uidWithPackageResolvesToItsFirstPackage() {
        val pm = mock<PackageManager> { on { getPackagesForUid(99_002) } doReturn arrayOf("org.example", "org.example.shared") }
        assertEquals("org.example", PackageUidResolver.uidToPackageName(context(pm), 99_002))
    }

    @Test fun `installed app selection resolves exact names once and deduplicates shared UIDs`() {
        val installed = listOf(
            app("ru.example.App", 22_000),
            app("ru.example.app", 33_000),
            app("ru.example.App.alias", 22_000),
            app("ru.other", 11_000),
        )
        val pm = mock<PackageManager> { on { getInstalledApplications(0) } doReturn installed }
        val selected = setOf("ru.example.App", "ru.example.App.alias", "ru.other", "ru.missing")
        assertEquals(listOf(11_000, 22_000), PackageUidResolver.uidsForInstalledPackages(context(pm), selected))
        verify(pm, times(1)).getInstalledApplications(0)
    }

    @Test fun `uidToFirstPackage caches hits and misses until invalidated`() {
        val pm = mock<PackageManager> {
            on { getPackagesForUid(99_101) } doReturn arrayOf("org.cached")
            on { getPackagesForUid(99_102) } doReturn null
        }
        val ctx = context(pm)
        assertEquals("org.cached", PackageUidResolver.uidToFirstPackage(ctx, 99_101))
        assertEquals("org.cached", PackageUidResolver.uidToFirstPackage(ctx, 99_101))
        assertNull(PackageUidResolver.uidToFirstPackage(ctx, 99_102))
        assertNull(PackageUidResolver.uidToFirstPackage(ctx, 99_102))
        verify(pm, times(1)).getPackagesForUid(99_101)
        verify(pm, times(1)).getPackagesForUid(99_102)

        PackageUidResolver.invalidatePackage("org.cached")
        assertEquals("org.cached", PackageUidResolver.uidToFirstPackage(ctx, 99_101))
        verify(pm, times(2)).getPackagesForUid(99_101)
    }

    private fun app(name: String, id: Int): ApplicationInfo = mock<ApplicationInfo>().apply {
        packageName = name
        uid = id
    }
}
