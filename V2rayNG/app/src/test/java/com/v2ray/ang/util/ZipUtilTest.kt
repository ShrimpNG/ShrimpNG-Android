package com.v2ray.ang.util

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.io.FileOutputStream
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

class ZipUtilTest {

    @get:Rule
    val tempFolder = TemporaryFolder(File("build/tmp/ziputil-test").apply { mkdirs() })

    @Test
    fun `zip and unzip round trip succeeds`() {
        val src = tempFolder.newFolder("src")
        File(src, "setting").writeText("value-1")
        File(src, "main").writeText("value-2")
        val zipFile = File(tempFolder.root, "backup.zip")
        val dst = File(tempFolder.root, "dst")

        assertTrue(ZipUtil.zipFromFolder(src.absolutePath, zipFile.absolutePath))
        assertTrue(ZipUtil.unzipToFolder(zipFile, dst.absolutePath))
        assertEquals("value-1", File(dst, "setting").readText())
        assertEquals("value-2", File(dst, "main").readText())
    }

    @Test
    fun `unzip rejects zip slip traversal`() {
        val parent = tempFolder.newFolder("sandbox")
        val dst = File(parent, "dst")
        val evilFile = File(parent, "evil.txt")
        val zipFile = File(tempFolder.root, "traversal.zip")
        ZipOutputStream(FileOutputStream(zipFile)).use { zos ->
            zos.putNextEntry(ZipEntry("../evil.txt"))
            zos.write("pwn".toByteArray())
            zos.closeEntry()
            zos.putNextEntry(ZipEntry("a/../../evil.txt"))
            zos.write("pwn2".toByteArray())
            zos.closeEntry()
        }

        assertFalse(ZipUtil.unzipToFolder(zipFile, dst.absolutePath))
        assertFalse(evilFile.exists())
    }

    @Test
    fun `unzip rejects entry count and size caps`() {
        val zipFile = File(tempFolder.root, "bomb.zip")
        ZipOutputStream(FileOutputStream(zipFile)).use { zos ->
            zos.putNextEntry(ZipEntry("a.txt"))
            zos.write(ByteArray(32) { 'x'.code.toByte() })
            zos.closeEntry()
            zos.putNextEntry(ZipEntry("b.txt"))
            zos.write(ByteArray(32) { 'y'.code.toByte() })
            zos.closeEntry()
        }

        assertFalse(ZipUtil.unzipToFolder(zipFile, File(tempFolder.root, "out1").absolutePath, maxEntries = 1))
        assertFalse(ZipUtil.unzipToFolder(zipFile, File(tempFolder.root, "out2").absolutePath, maxTotalBytes = 16L))
    }
}
