package com.v2ray.ang.widget

import java.io.File
import javax.xml.parsers.DocumentBuilderFactory
import org.junit.Assert.assertEquals
import org.junit.Test
import org.w3c.dom.Element

class WidgetCatalogTest {
    @Test fun `the home picker offers three ready to add sizes without replacing existing providers`() {
        val manifest = root("AndroidManifest.xml")
        val receivers = manifest.getElementsByTagName("receiver")
        val byName = (0 until receivers.length).map { receivers.item(it) as Element }
            .associateBy { it.android("name") }

        for ((name, layout, size) in listOf(
            Triple("WidgetProvider", "widget_switch", 1 to 1),
            Triple("OrbitWidgetProvider", "widget_orbit", 2 to 2),
            Triple("PanelWidgetProvider", "widget_panel_tall", 4 to 2),
        )) {
            val receiver = requireNotNull(byName[".receiver.$name"])
            val metadata = receiver.getElementsByTagName("meta-data").item(0) as Element
            assertEquals("android.appwidget.provider", metadata.android("name"))
            val info = root("res/xml/${metadata.android("resource").substringAfter('/')}.xml")
            assertEquals(name, "home_screen", info.android("widgetCategory"))
            assertEquals(name, "horizontal|vertical", info.android("resizeMode"))
            assertEquals(name, setOf("reconfigurable", "configuration_optional"), info.android("widgetFeatures").split('|').toSet())
            assertEquals(name, size.first.toString(), info.android("targetCellWidth"))
            assertEquals(name, size.second.toString(), info.android("targetCellHeight"))
            assertEquals(name, "@layout/$layout", info.android("previewLayout"))
            assertEquals(name, "@layout/$layout", info.android("initialLayout"))
        }
    }

    private fun root(path: String): Element = DocumentBuilderFactory.newInstance().apply {
        isNamespaceAware = true
        setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)
    }.newDocumentBuilder().parse(File("src/main", path)).documentElement

    private fun Element.android(name: String): String = getAttributeNS("http://schemas.android.com/apk/res/android", name)
}
