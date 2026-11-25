package com.v2ray.ang.fmt

import com.v2ray.ang.dto.entities.ProfileItem
import com.v2ray.ang.enums.EConfigType
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Before
import org.junit.Test
import org.mockito.MockedStatic
import org.mockito.Mockito
import org.mockito.Mockito.mockStatic
import java.util.Base64

/**
 * Server Description: the INCY/compatible caption appended to a share link's fragment as
 * `#name?serverDescription=<base64>`. Covers every scheme that goes through FmtBase's shared
 * fragment parsing and export.
 */
class ServerDescriptionTest {

    private lateinit var mockBase64: MockedStatic<android.util.Base64>
    private lateinit var mockLog: MockedStatic<android.util.Log>

    // ShadowsocksFmt.parseLegacy calls Utils.decode, which goes through android.util.Base64 —
    // unavailable outside an Android runtime, so it needs the same stub as ShadowsocksFmtTest.
    @Before
    fun setUp() {
        mockLog = mockStatic(android.util.Log::class.java, Mockito.RETURNS_DEFAULTS)
        mockBase64 = mockStatic(android.util.Base64::class.java)
        mockBase64.`when`<ByteArray> {
            android.util.Base64.decode(Mockito.anyString(), Mockito.anyInt())
        }.thenAnswer { invocation ->
            val input = invocation.arguments[0] as String
            Base64.getDecoder().decode(input)
        }
    }

    @After
    fun tearDown() {
        mockLog.close()
        mockBase64.close()
    }

    private fun b64(s: String) = Base64.getEncoder().encodeToString(s.toByteArray(Charsets.UTF_8))

    @Test
    fun vless_parsesNameAndDescription() {
        val link = "vless://c971ce25-5579-45ab-bcaf-3aedf5c83171@127.0.0.1:443" +
                "?encryption=none&flow=xtls-rprx-vision&type=tcp&security=reality" +
                "&sni=example.com&fp=chrome&pbk=abc" +
                "#Server1?serverDescription=${b64("Fast EU servers")}"

        val config = VlessFmt.parse(link)

        assertEquals("Server1", config?.remarks)
        assertEquals("Fast EU servers", config?.serverDescription)
        assertEquals("example.com", config?.sni)
    }

    @Test
    fun vless_noDescription_leavesRemarksAlone() {
        val link = "vless://c971ce25-5579-45ab-bcaf-3aedf5c83171@127.0.0.1:443" +
                "?encryption=none&security=reality&sni=example.com&pbk=abc#Plain%20Name"

        val config = VlessFmt.parse(link)

        assertEquals("Plain Name", config?.remarks)
        assertNull(config?.serverDescription)
    }

    @Test
    fun vless_roundTrip_exportsDescriptionBack() {
        val config = ProfileItem.create(EConfigType.VLESS).apply {
            remarks = "Server1"
            serverDescription = "Fast EU servers"
            server = "example.com"
            serverPort = "443"
            password = "c971ce25-5579-45ab-bcaf-3aedf5c83171"
            security = "reality"
            sni = "example.com"
            publicKey = "abc"
        }

        val uri = VlessFmt.toUri(config)
        val reparsed = VlessFmt.parse("vless://$uri")

        assertEquals("Server1", reparsed?.remarks)
        assertEquals("Fast EU servers", reparsed?.serverDescription)
    }

    @Test
    fun literalQuestionMarkSni_doesNotBreakParsing() {
        // The real-world case this was checked against: a profile whose SNI is literally
        // "???.com" (seen on a REALITY server). Nothing about parsing a link like this should
        // fail — it's an ordinary string once decoded, not a special character sequence.
        val link = "vless://c971ce25-5579-45ab-bcaf-3aedf5c83171@127.0.0.1:443" +
                "?encryption=none&flow=xtls-rprx-vision&type=tcp&security=reality" +
                "&sni=%3F%3F%3F.com&fp=chrome&pbk=owZAMMuFlyOd34ATpv4B65eX6eN9rssFNoR3B1V7qnc#test"

        val config = VlessFmt.parse(link)

        assertEquals("???.com", config?.sni)
        assertEquals("test", config?.remarks)
    }

    @Test
    fun trojan_parsesDescription() {
        val link = "trojan://password@example.com:443#NL?serverDescription=${b64("Через РФ")}"

        val config = TrojanFmt.parse(link)

        assertEquals("NL", config?.remarks)
        assertEquals("Через РФ", config?.serverDescription)
    }

    @Test
    fun shadowsocksLegacy_parsesDescription() {
        val legacyContent = "aes-256-gcm:password@example.com:8388"
        val base64Encoded = Base64.getEncoder().encodeToString(legacyContent.toByteArray())
        val link = "ss://$base64Encoded#Legacy?serverDescription=${b64("Caption")}"

        val config = ShadowsocksFmt.parseLegacy(link)

        assertEquals("Legacy", config?.remarks)
        assertEquals("Caption", config?.serverDescription)
    }

    @Test
    fun malformedBase64_isIgnoredNotThrown() {
        val link = "vless://c971ce25-5579-45ab-bcaf-3aedf5c83171@127.0.0.1:443" +
                "?encryption=none&security=reality&sni=example.com&pbk=abc" +
                "#Server1?serverDescription=not-valid-base64!!!"

        val config = VlessFmt.parse(link)

        assertEquals("Server1", config?.remarks)
        assertNull(config?.serverDescription)
    }
}
