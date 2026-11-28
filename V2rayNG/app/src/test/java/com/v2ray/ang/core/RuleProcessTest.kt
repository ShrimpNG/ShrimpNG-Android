package com.v2ray.ang.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class RuleProcessTest {

    @Test
    fun domainRuleIsKeptWhenAppsCannotBeMatched() {
        val out = RuleProcess.outcome(
            packages = listOf("com.anthropic.claude"),
            otherMatchers = true,
            form = RuleProcess.Form.UNAVAILABLE,
            installed = listOf("com.anthropic.claude"),
            uids = listOf("10123"),
        )
        assertTrue(out.emitRule)
        assertNull(out.processValues)
        assertFalse(out.inactive)
        assertTrue(out.appsSkipped)
    }

    @Test
    fun appOnlyRuleIsNotWidenedWhenAppsCannotBeMatched() {
        val out = RuleProcess.outcome(
            packages = listOf("com.anthropic.claude"),
            otherMatchers = false,
            form = RuleProcess.Form.UNAVAILABLE,
            installed = listOf("com.anthropic.claude"),
            uids = listOf("10123"),
        )
        assertFalse(out.emitRule)
        assertTrue(out.inactive)
        assertTrue(out.appsSkipped)
    }

    @Test
    fun rynetGetsPackageNamesNotUids() {
        val out = RuleProcess.outcome(
            packages = listOf("com.anthropic.claude"),
            otherMatchers = true,
            form = RuleProcess.Form.NAMES,
            installed = listOf("com.anthropic.claude"),
            uids = listOf("10123"),
        )
        assertEquals(listOf("com.anthropic.claude"), out.processValues)
        assertFalse(out.appsSkipped)
    }

    @Test
    fun xrayTunGetsUids() {
        val out = RuleProcess.outcome(
            packages = listOf("com.anthropic.claude"),
            otherMatchers = true,
            form = RuleProcess.Form.UIDS,
            installed = listOf("com.anthropic.claude"),
            uids = listOf("10123"),
        )
        assertEquals(listOf("10123"), out.processValues)
    }

    @Test
    fun missingPackageDoesNotDropTheDomains() {
        val out = RuleProcess.outcome(
            packages = listOf("com.missing.app"),
            otherMatchers = true,
            form = RuleProcess.Form.UIDS,
            installed = emptyList(),
            uids = emptyList(),
        )
        assertTrue(out.emitRule)
        assertNull(out.processValues)
        assertEquals(listOf("com.missing.app"), out.missing)
    }
}
