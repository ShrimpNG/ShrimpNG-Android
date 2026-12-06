package com.v2ray.ang.core

import com.v2ray.ang.util.JsonUtil
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class RynetHotReconfigureTest {

    @Test
    fun `hot reconfigure enabled only when rynet stays rynet without interface rebuild`() {
        assertTrue(canHotReconfigureRynet(CoreEngine.Kind.RYNET, CoreEngine.Kind.RYNET, rebuilt = false, rynetRunning = true))
        assertFalse(canHotReconfigureRynet(CoreEngine.Kind.RYNET, CoreEngine.Kind.RYNET, rebuilt = true, rynetRunning = true))
        assertFalse(canHotReconfigureRynet(CoreEngine.Kind.RYNET, CoreEngine.Kind.RYNET, rebuilt = false, rynetRunning = false))
        assertFalse(canHotReconfigureRynet(CoreEngine.Kind.XRAY, CoreEngine.Kind.RYNET, rebuilt = false, rynetRunning = true))
        assertFalse(canHotReconfigureRynet(CoreEngine.Kind.RYNET, CoreEngine.Kind.XRAY, rebuilt = false, rynetRunning = true))
    }

    @Test
    fun `prepareRynetConfig resolves uids preserves package names and drops empty process rules`() {
        val input = """
            {
              "remarks": "Old",
              "routing": {
                "rules": [
                  {"type": "field", "domain": ["example.com"], "outboundTag": "proxy"},
                  {"type": "field", "process": ["1001", "com.existing.app"], "outboundTag": "direct"},
                  {"type": "field", "process": ["9999"], "outboundTag": "block"}
                ]
              }
            }
        """.trimIndent()

        val probe = prepareRynetConfig(input, "ShrimpNG", resolveUid = null)
        assertTrue(probe.hasProcessRules)
        assertEquals(0, probe.droppedRules)

        val resolved = prepareRynetConfig(input, "ShrimpNG") { uid ->
            if (uid == 1001) listOf("com.pkg.one") else null
        }
        assertTrue(resolved.hasProcessRules)
        assertEquals(1, resolved.droppedRules)
        val root = JsonUtil.parseString(resolved.json)!!
        assertEquals("ShrimpNG", root.get("remarks").asString)
        val rules = root.getAsJsonObject("routing").getAsJsonArray("rules")
        assertEquals(2, rules.size())
        val procRule = rules[1].asJsonObject.getAsJsonArray("process").map { it.asString }
        assertEquals(listOf("com.pkg.one", "com.existing.app"), procRule)

        val noProcess = prepareRynetConfig("""{"routing":{"rules":[{"outboundTag":"proxy"}]}}""", "ShrimpNG", null)
        assertFalse(noProcess.hasProcessRules)
    }
}
