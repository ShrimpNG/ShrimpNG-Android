package com.v2ray.ang.viewmodel

import org.junit.Assert.assertEquals
import org.junit.Test

class PerAppProxyViewModelTest {
    @Test
    fun `unticking the last preset package saves an explicit empty selection`() {
        val writes = mutableListOf<Set<String>>()
        val model = PerAppProxyViewModel(setOf("dev.preset")) { writes.add(it.toSet()) }

        model.toggle("dev.preset")

        assertEquals(listOf(emptySet<String>()), writes)
        val reopened = PerAppProxyViewModel(writes.single()) { error("Opening must not change the selection") }
        assertEquals(emptySet<String>(), reopened.getAll())
    }

    @Test
    fun `inverting the visible preset includes missing rows and leaves other selections alone`() {
        val writes = mutableListOf<Set<String>>()
        val model = PerAppProxyViewModel(setOf("dev.installed", "dev.legacy")) { writes.add(it.toSet()) }

        model.invert(setOf("dev.installed", "dev.missing"))

        val expected = setOf("dev.missing", "dev.legacy")
        assertEquals(expected, model.getAll())
        assertEquals(listOf(expected), writes)
    }
}
