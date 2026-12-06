package com.v2ray.ang.core

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class RynetFakeDnsOptionsTest {

    @Test
    fun `fakeDns enabled only when both localDns and fakeDns are enabled`() {
        assertFalse(shouldEnableFakeDns(localDnsEnabled = false, fakeDnsEnabled = false))
        assertFalse(shouldEnableFakeDns(localDnsEnabled = false, fakeDnsEnabled = true))
        assertFalse(shouldEnableFakeDns(localDnsEnabled = true, fakeDnsEnabled = false))
        assertTrue(shouldEnableFakeDns(localDnsEnabled = true, fakeDnsEnabled = true))
    }
}
