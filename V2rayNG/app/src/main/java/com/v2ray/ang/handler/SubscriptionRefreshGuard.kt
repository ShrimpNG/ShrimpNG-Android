package com.v2ray.ang.handler

import java.io.File
import java.io.RandomAccessFile
import java.nio.channels.OverlappingFileLockException
import java.util.concurrent.ConcurrentHashMap

object SubscriptionRefreshGuard {

    private val inFlight = ConcurrentHashMap.newKeySet<String>()

    fun <T> tryWithLock(subId: String, lockDir: File?, block: () -> T): T? {
        if (!inFlight.add(subId)) return null
        return try {
            if (lockDir == null) {
                block()
            } else {
                lockDir.mkdirs()
                val lockFile = File(lockDir, ".sub-refresh-${subId.hashCode().toUInt().toString(16)}.lock")
                RandomAccessFile(lockFile, "rw").use { raf ->
                    val lock = try {
                        raf.channel.tryLock()
                    } catch (_: OverlappingFileLockException) {
                        null
                    } ?: return null
                    try {
                        block()
                    } finally {
                        runCatching { lock.release() }
                    }
                }
            }
        } finally {
            inFlight.remove(subId)
        }
    }
}
