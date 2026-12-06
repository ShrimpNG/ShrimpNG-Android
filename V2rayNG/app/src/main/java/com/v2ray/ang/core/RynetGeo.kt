package com.v2ray.ang.core

import android.content.Context
import com.v2ray.ang.AppConfig
import com.v2ray.ang.util.LogUtil
import com.v2ray.ang.util.Utils
import java.io.File
import java.io.RandomAccessFile
import java.net.InetAddress
import java.nio.ByteBuffer
import java.nio.channels.FileChannel

/**
 * The geo lists the ryNet core reads, cut out of the geosite.dat/geoip.dat Xray uses.
 *
 * ryNet does not read .dat files: it loads every `geosite-<code>.list` / `geoip-<code>.list` in
 * the directory it is started with (`rv_core::geo::load_dir`), one rule per line in Xray's own
 * notation (`domain:`, `full:`, `keyword:`, `regexp:`; a CIDR per line for IPs). So only the codes
 * a config names are written, from the same files the Xray core would use — a geo update reaches
 * both cores — and a list is rewritten once its .dat changes.
 */
object RynetGeo {
    private const val DIR = "rynet-geo"

    /** `"geosite:google"`, `"!geoip:ru"`, `"geosite:category-ads-all@ads"` inside a JSON string. */
    private val REF = Regex("\"!?(geosite|geoip):([A-Za-z0-9!@._-]+)\"")

    /** Xray's Domain.Type, by number, in the notation the core reads. */
    private val DOMAIN_TYPES = arrayOf("keyword", "regexp", "domain", "full")

    fun dir(context: Context): File = File(context.filesDir, DIR).apply { mkdirs() }

    /** The codes [config] names: kind ("geosite"/"geoip") to lower-case code. */
    fun referenced(config: String): Set<Pair<String, String>> =
        REF.findAll(config)
            .map { it.groupValues[1] to it.groupValues[2].lowercase() }
            // Built into the core.
            .filterNot { it == ("geoip" to "private") }
            .toSet()

    /** Write the lists [config] needs and drop the ones it does not. */
    @Synchronized
    fun prepare(context: Context, config: String) {
        val out = dir(context)
        val wanted = referenced(config)
        val assets = File(Utils.userAssetPath(context))
        for (kind in listOf("geosite", "geoip")) {
            val codes = wanted.filter { it.first == kind }.map { it.second }.toSet()
            val dat = File(assets, if (kind == "geosite") AppConfig.GEOSITE_DAT else AppConfig.GEOIP_DAT)
            val stampFile = File(out, "$kind.stamp")
            val stamp = if (dat.isFile) "${dat.length()}:${dat.lastModified()}" else ""
            val stale = stampFile.takeIf { it.isFile }?.readText() != stamp
            out.listFiles { f -> f.name.startsWith("$kind-") && f.name.endsWith(".list") }.orEmpty().forEach { f ->
                val code = f.name.removePrefix("$kind-").removeSuffix(".list")
                if (stale || code !in codes) f.delete()
            }
            stampFile.writeText(stamp)
            val missing = codes.filterNot { File(out, "$kind-$it.list").isFile }.toSet()
            if (missing.isEmpty() || !dat.isFile) continue
            val started = System.currentTimeMillis()
            try {
                val lists = RandomAccessFile(dat, "r").channel.use { ch ->
                    val mapped = ch.map(FileChannel.MapMode.READ_ONLY, 0L, ch.size())
                    if (kind == "geosite") sites(mapped, missing) else ips(mapped, missing)
                }
                for ((code, lines) in lists) {
                    val tmp = File(out, "$kind-$code.list.tmp")
                    tmp.writeText(lines.joinToString("\n", postfix = "\n"))
                    tmp.renameTo(File(out, "$kind-$code.list"))
                }
                val absent = missing - lists.keys
                LogUtil.i(
                    AppConfig.TAG,
                    "ryNet geo: ${lists.size} $kind list(s) from ${dat.name} in ${System.currentTimeMillis() - started} ms" +
                        if (absent.isEmpty()) "" else ", not in the file: ${absent.joinToString()}"
                )
            } catch (e: Exception) {
                LogUtil.e(AppConfig.TAG, "ryNet geo: reading ${dat.name} failed", e)
            }
        }
    }

    /**
     * The domain lists of [wanted] from a GeoSiteList: entry(1) GeoSite{country_code(1),
     * domain(2) Domain{type(1), value(2), attribute(3) Attribute{key(1)}}}. A code may carry an
     * attribute filter, `cn@ads` or `cn@!ads`, as in Xray.
     */
    fun sites(dat: ByteArray, wanted: Set<String>): Map<String, List<String>> =
        sites(ByteBuffer.wrap(dat), wanted)

    fun sites(dat: ByteBuffer, wanted: Set<String>): Map<String, List<String>> {
        val byBase = wanted.groupBy { it.substringBefore('@') }
        val out = HashMap<String, List<String>>()
        Proto(dat, 0, dat.limit()).fields { field, wire, start, end ->
            if (field != 1 || wire != WIRE_BYTES) return@fields true
            var code: String? = null
            val domains = ArrayList<Triple<Int, String, Set<String>>>()
            Proto(dat, start, end).fields { f, w, s, e ->
                when {
                    f == 1 && w == WIRE_BYTES -> {
                        val c = readUtf8(dat, s, e).lowercase()
                        // The code comes first: an entry nobody asked for is not read further.
                        if (c !in byBase) return@fields false
                        code = c
                    }
                    f == 2 && w == WIRE_BYTES -> {
                        var type = 0
                        var value = ""
                        val attrs = HashSet<String>()
                        Proto(dat, s, e).fields { g, gw, gs, ge ->
                            when {
                                g == 1 && gw == WIRE_VARINT -> type = varint(dat, gs).toInt()
                                g == 2 && gw == WIRE_BYTES -> value = readUtf8(dat, gs, ge)
                                g == 3 && gw == WIRE_BYTES -> Proto(dat, gs, ge).fields { k, kw, ks, ke ->
                                    if (k == 1 && kw == WIRE_BYTES) attrs.add(readUtf8(dat, ks, ke).lowercase())
                                    true
                                }
                            }
                            true
                        }
                        domains.add(Triple(type, value, attrs))
                    }
                }
                true
            }
            val c = code ?: return@fields true
            for (spec in byBase[c].orEmpty()) {
                val attr = spec.substringAfter('@', "").takeIf { it.isNotEmpty() }
                val negate = attr?.startsWith('!') == true
                val key = attr?.removePrefix("!")
                out[spec] = domains
                    .filter { (_, _, a) -> key == null || (key in a) != negate }
                    .mapNotNull { (t, v, _) -> DOMAIN_TYPES.getOrNull(t)?.let { "$it:$v" } }
            }
            true
        }
        return out
    }

    /** The CIDR lists of [wanted] from a GeoIPList: entry(1) GeoIP{country_code(1), cidr(2) CIDR{ip(1), prefix(2)}, reverse_match(3)}. */
    fun ips(dat: ByteArray, wanted: Set<String>): Map<String, List<String>> =
        ips(ByteBuffer.wrap(dat), wanted)

    fun ips(dat: ByteBuffer, wanted: Set<String>): Map<String, List<String>> {
        val out = HashMap<String, List<String>>()
        Proto(dat, 0, dat.limit()).fields { field, wire, start, end ->
            if (field != 1 || wire != WIRE_BYTES) return@fields true
            var code: String? = null
            var reverse = false
            val cidrs = ArrayList<String>()
            Proto(dat, start, end).fields { f, w, s, e ->
                when {
                    f == 1 && w == WIRE_BYTES -> {
                        val c = readUtf8(dat, s, e).lowercase()
                        if (c !in wanted) return@fields false
                        code = c
                    }
                    f == 2 && w == WIRE_BYTES -> {
                        var ip: ByteArray? = null
                        var prefix = -1
                        Proto(dat, s, e).fields { g, gw, gs, ge ->
                            when {
                                g == 1 && gw == WIRE_BYTES -> ip = readBytes(dat, gs, ge)
                                g == 2 && gw == WIRE_VARINT -> prefix = varint(dat, gs).toInt()
                            }
                            true
                        }
                        val bytes = ip
                        if (bytes != null && (bytes.size == 4 || bytes.size == 16)) {
                            InetAddress.getByAddress(bytes).hostAddress?.let { text ->
                                cidrs.add(if (prefix >= 0) "$text/$prefix" else text)
                            }
                        }
                    }
                    f == 3 && w == WIRE_VARINT -> reverse = varint(dat, s) != 0L
                }
                true
            }
            val c = code ?: return@fields true
            // An inverted set ("everything but") has no list form; the core then skips the value.
            if (!reverse) out[c] = cidrs
            true
        }
        return out
    }

    private const val WIRE_VARINT = 0
    private const val WIRE_BYTES = 2

    private fun readBytes(data: ByteBuffer, start: Int, end: Int): ByteArray {
        val len = end - start
        if (len <= 0) return ByteArray(0)
        val out = ByteArray(len)
        val dup = data.duplicate()
        dup.position(start)
        dup.get(out)
        return out
    }

    private fun readUtf8(data: ByteBuffer, start: Int, end: Int): String {
        val len = end - start
        if (len <= 0) return ""
        return String(readBytes(data, start, end), Charsets.UTF_8)
    }

    private fun varint(data: ByteBuffer, at: Int): Long {
        var pos = at
        var result = 0L
        var shift = 0
        val limit = data.limit()
        while (pos < limit && shift <= 63) {
            val b = data.get(pos++).toInt() and 0xFF
            result = result or ((b and 0x7F).toLong() shl shift)
            if (b and 0x80 == 0) return result
            shift += 7
        }
        throw IllegalStateException("bad varint at $at")
    }

    private fun varintLength(data: ByteBuffer, at: Int): Int {
        var pos = at
        val limit = data.limit()
        while (pos < limit) {
            if (data.get(pos++).toInt() and 0x80 == 0) return pos - at
        }
        throw IllegalStateException("bad varint at $at")
    }

    /** A protobuf message in `data[start, end)`, read in place. */
    private class Proto(private val data: ByteBuffer, private val start: Int, private val end: Int) {
        /**
         * Calls [visit] with (field, wire type, value start, value end) for each field until it
         * returns false. A varint's range is the varint itself; length-delimited data's, the payload.
         */
        fun fields(visit: (Int, Int, Int, Int) -> Boolean) {
            var pos = start
            while (pos < end) {
                val key = varint(data, pos)
                pos += varintLength(data, pos)
                val field = (key ushr 3).toInt()
                val wire = (key and 7).toInt()
                val s: Int
                val e: Int
                when (wire) {
                    WIRE_VARINT -> { s = pos; e = pos + varintLength(data, pos) }
                    1 -> { s = pos; e = pos + 8 }
                    WIRE_BYTES -> {
                        val len = varint(data, pos)
                        s = pos + varintLength(data, pos)
                        if (len < 0 || s + len > end) throw IllegalStateException("bad length at $pos")
                        e = s + len.toInt()
                    }
                    5 -> { s = pos; e = pos + 4 }
                    else -> throw IllegalStateException("bad wire type $wire at $pos")
                }
                pos = e
                if (!visit(field, wire, s, e)) return
            }
        }
    }
}
