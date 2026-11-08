package com.v2ray.ang.util

import android.content.Context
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
}
