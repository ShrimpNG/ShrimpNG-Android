package com.v2ray.ang.handler

import java.io.File
import java.io.RandomAccessFile

private val updateNoticeLock = Any()

/** Makes the identity check and the notification post indivisible across the UI and workers. */
internal fun <T> withUpdateNoticeLock(filesDir: File, action: () -> T): T = synchronized(updateNoticeLock) {
    RandomAccessFile(File(filesDir, "update-notice.lock"), "rw").use { file ->
        file.channel.lock().use { action() }
    }
}