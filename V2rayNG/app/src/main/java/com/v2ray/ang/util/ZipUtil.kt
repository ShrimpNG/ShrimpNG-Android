package com.v2ray.ang.util

import com.v2ray.ang.AppConfig
import java.io.BufferedOutputStream
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.io.InputStream
import java.util.zip.ZipEntry
import java.util.zip.ZipFile
import java.util.zip.ZipOutputStream

object ZipUtil {
    private const val BUFFER_SIZE = 4096
    internal const val MAX_UNZIP_ENTRIES = 1024
    internal const val MAX_UNZIP_TOTAL_BYTES = 100L * 1024 * 1024

    /**
     * Zip the contents of a folder.
     *
     * @param folderPath The path to the folder to zip.
     * @param outputZipFilePath The path to the output zip file.
     * @return True if the operation is successful, false otherwise.
     * @throws IOException If an I/O error occurs.
     */
    @Throws(IOException::class)
    fun zipFromFolder(folderPath: String, outputZipFilePath: String): Boolean {
        val buffer = ByteArray(BUFFER_SIZE)

        try {
            if (folderPath.isEmpty() || outputZipFilePath.isEmpty()) {
                return false
            }

            val filesToCompress = ArrayList<String>()
            val directory = File(folderPath)
            if (directory.isDirectory) {
                directory.listFiles()?.forEach {
                    if (it.isFile) {
                        filesToCompress.add(it.absolutePath)
                    }
                }
            }
            if (filesToCompress.isEmpty()) {
                return false
            }

            ZipOutputStream(FileOutputStream(outputZipFilePath)).use { zos ->
                filesToCompress.forEach { file ->
                    val ze = ZipEntry(File(file).name)
                    zos.putNextEntry(ze)
                    FileInputStream(file).use { inputStream ->
                        while (true) {
                            val len = inputStream.read(buffer)
                            if (len <= 0) break
                            zos.write(buffer, 0, len)
                        }
                    }
                    zos.closeEntry()
                }
            }
        } catch (e: Exception) {
            LogUtil.e(AppConfig.TAG, "Failed to zip folder", e)
            return false
        }
        return true
    }

    /**
     * Unzip the contents of a zip file to a folder.
     *
     * @param zipFile The zip file to unzip.
     * @param destDirectory The destination directory.
     * @return True if the operation is successful, false otherwise.
     * @throws IOException If an I/O error occurs.
     */
    @Throws(IOException::class)
    fun unzipToFolder(
        zipFile: File,
        destDirectory: String,
        maxEntries: Int = MAX_UNZIP_ENTRIES,
        maxTotalBytes: Long = MAX_UNZIP_TOTAL_BYTES,
    ): Boolean {
        val destDir = File(destDirectory).canonicalFile
        if (!destDir.exists() && !destDir.mkdirs()) {
            return false
        }
        val destPrefix = destDir.path + File.separator
        try {
            var entryCount = 0
            var totalBytes = 0L
            ZipFile(zipFile).use { zip ->
                val entries = zip.entries()
                while (entries.hasMoreElements()) {
                    val entry = entries.nextElement()
                    entryCount++
                    if (entryCount > maxEntries) {
                        throw IOException("Too many zip entries")
                    }
                    val target = File(destDir, entry.name).canonicalFile
                    if (target != destDir && !target.path.startsWith(destPrefix)) {
                        throw SecurityException("Zip entry escapes target directory: ${entry.name}")
                    }
                    if (entry.isDirectory) {
                        target.mkdirs()
                    } else {
                        val parent = target.parentFile
                        if (parent == null || (parent != destDir && !parent.path.startsWith(destPrefix))) {
                            throw SecurityException("Zip parent escapes target directory: ${entry.name}")
                        }
                        parent.mkdirs()
                        zip.getInputStream(entry).use { input ->
                            totalBytes = extractFile(input, target, totalBytes, maxTotalBytes)
                        }
                    }
                }
            }
        } catch (e: Exception) {
            LogUtil.e(AppConfig.TAG, "Failed to unzip file", e)
            runCatching { destDir.deleteRecursively() }
            return false
        }
        return true
    }

    @Throws(IOException::class)
    private fun extractFile(
        inputStream: InputStream,
        destFile: File,
        initialBytes: Long,
        maxTotalBytes: Long,
    ): Long {
        var total = initialBytes
        BufferedOutputStream(FileOutputStream(destFile)).use { bos ->
            val bytesIn = ByteArray(BUFFER_SIZE)
            var read: Int
            while (inputStream.read(bytesIn).also { read = it } != -1) {
                total += read
                if (total > maxTotalBytes) {
                    throw IOException("Zip exceeds max uncompressed size")
                }
                bos.write(bytesIn, 0, read)
            }
        }
        return total
    }
}