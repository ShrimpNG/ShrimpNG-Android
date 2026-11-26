package com.v2ray.ang.core

import java.io.ByteArrayOutputStream
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** The .dat → .list cutting the ryNet core relies on, against hand-encoded Xray geo files. */
class RynetGeoTest {

    // --- a minimal protobuf writer, enough for GeoSiteList / GeoIPList ---

    private fun varint(out: ByteArrayOutputStream, value: Long) {
        var v = value
        while (true) {
            if (v and 0x7FL.inv() == 0L) {
                out.write(v.toInt())
                return
            }
            out.write(((v and 0x7F) or 0x80).toInt())
            v = v ushr 7
        }
    }

    private fun bytesField(out: ByteArrayOutputStream, field: Int, payload: ByteArray) {
        varint(out, (field.toLong() shl 3) or 2)
        varint(out, payload.size.toLong())
        out.write(payload)
    }

    private fun intField(out: ByteArrayOutputStream, field: Int, value: Long) {
        varint(out, (field.toLong() shl 3) or 0)
        varint(out, value)
    }

    private fun msg(build: (ByteArrayOutputStream) -> Unit): ByteArray =
        ByteArrayOutputStream().also(build).toByteArray()

    private fun domain(type: Int, value: String, vararg attrs: String) = msg { d ->
        if (type != 0) intField(d, 1, type.toLong())
        bytesField(d, 2, value.toByteArray())
        attrs.forEach { a -> bytesField(d, 3, msg { bytesField(it, 1, a.toByteArray()) }) }
    }

    private fun site(code: String, vararg domains: ByteArray) = msg { s ->
        bytesField(s, 1, code.toByteArray())
        domains.forEach { bytesField(s, 2, it) }
    }

    private fun cidr(ip: ByteArray, prefix: Int) = msg { c ->
        bytesField(c, 1, ip)
        intField(c, 2, prefix.toLong())
    }

    private fun geoip(code: String, vararg cidrs: ByteArray, reverse: Boolean = false) = msg { g ->
        bytesField(g, 1, code.toByteArray())
        cidrs.forEach { bytesField(g, 2, it) }
        if (reverse) intField(g, 3, 1)
    }

    private fun list(vararg entries: ByteArray) = msg { l -> entries.forEach { bytesField(l, 1, it) } }

    private val geosite = list(
        site(
            "GOOGLE",
            domain(2, "google.com"),
            domain(3, "www.google.com", "ads"),
            domain(0, "googlevideo"),
            domain(1, "^g[0-9]+\\.example$"),
        ),
        site("CATEGORY-RU", domain(2, "ru"), domain(2, "yandex.net")),
        site("OTHER", domain(2, "other.example")),
    )

    @Test
    fun sites_writeXrayNotation_forRequestedCodesOnly() {
        val out = RynetGeo.sites(geosite, setOf("google", "category-ru"))
        assertEquals(setOf("google", "category-ru"), out.keys)
        assertEquals(
            listOf("domain:google.com", "full:www.google.com", "keyword:googlevideo", "regexp:^g[0-9]+\\.example$"),
            out["google"],
        )
        assertEquals(listOf("domain:ru", "domain:yandex.net"), out["category-ru"])
    }

    @Test
    fun sites_attributeFilters() {
        val out = RynetGeo.sites(geosite, setOf("google@ads", "google@!ads"))
        assertEquals(listOf("full:www.google.com"), out["google@ads"])
        assertEquals(
            listOf("domain:google.com", "keyword:googlevideo", "regexp:^g[0-9]+\\.example$"),
            out["google@!ads"],
        )
    }

    @Test
    fun sites_missingCodeIsAbsent() {
        assertTrue(RynetGeo.sites(geosite, setOf("netflix")).isEmpty())
    }

    @Test
    fun ips_v4AndV6_reverseSetsSkipped() {
        val geoipDat = list(
            geoip(
                "RU",
                cidr(byteArrayOf(5, 8, 0, 0), 13),
                cidr(ByteArray(16).also { it[0] = 0x2a; it[1] = 0x00 }, 16),
            ),
            geoip("NOT-RU", cidr(byteArrayOf(5, 8, 0, 0), 13), reverse = true),
            geoip("CN", cidr(byteArrayOf(1, 0, 1, 0), 24)),
        )
        val out = RynetGeo.ips(geoipDat, setOf("ru", "not-ru"))
        assertEquals(setOf("ru"), out.keys)
        assertEquals(listOf("5.8.0.0/13", "2a00:0:0:0:0:0:0:0/16"), out["ru"])
    }

    @Test
    fun referenced_findsCodesInRulesAndDns_exceptBuiltInPrivate() {
        val config = """
            {"routing":{"rules":[
              {"domain":["geosite:GOOGLE","geosite:category-ads-all@ads","domain:x.ru"],"outboundTag":"proxy"},
              {"ip":["geoip:private","!geoip:RU"],"outboundTag":"direct"}
            ]},
             "dns":{"servers":[{"address":"77.88.8.8","domains":["geosite:category-ru"]}]}}
        """.trimIndent()
        val refs = RynetGeo.referenced(config)
        assertEquals(
            setOf(
                "geosite" to "google",
                "geosite" to "category-ads-all@ads",
                "geosite" to "category-ru",
                "geoip" to "ru",
            ),
            refs,
        )
        assertFalse(refs.contains("geoip" to "private"))
    }
}
