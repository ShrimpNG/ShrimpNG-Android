package com.v2ray.ang.root

import android.content.Context
import com.v2ray.ang.AppConfig
import com.v2ray.ang.util.LogUtil
import java.io.ByteArrayOutputStream
import java.io.File
import java.util.concurrent.TimeUnit

/**
 * Minimal root command runner backed by the `su` binary.
 *
 * Scripts are written to the app's private root runtime dir and executed with
 * `su -c sh <file>` so shell quoting stays simple. stderr is merged into stdout to
 * avoid pipe-buffer deadlocks.
 */
object RootShell {

    private const val MAX_OUTPUT_BYTES = 1024 * 1024

    data class Result(val code: Int, val output: String) {
        val success: Boolean get() = code == 0
    }

    /** Write [script] to `<filesDir>/root/<name>` and run it as root. */
    fun runScript(context: Context, name: String, script: String): Result {
        val dir = File(context.filesDir, AppConfig.ROOT_RUNTIME_DIR).apply { mkdirs() }
        val file = File(dir, name).apply {
            writeText(script)
            setExecutable(true, true)
        }
        return exec("sh ${file.absolutePath}")
    }

    fun exec(command: String, timeoutSeconds: Long = 30): Result {
        return try {
            val result = runProcess(listOf("su", "-c", command), timeoutSeconds)
            if (result.code == -1) {
                LogUtil.e(AppConfig.TAG, "RootShell: timed out or failed: $command")
            } else if (!result.success) {
                LogUtil.w(AppConfig.TAG, "RootShell: '$command' exited ${result.code}: ${result.output.trim()}")
            }
            result
        } catch (e: Exception) {
            LogUtil.e(AppConfig.TAG, "RootShell: failed to run '$command'", e)
            Result(-1, e.message ?: e.javaClass.simpleName)
        }
    }

    internal fun runProcess(command: List<String>, timeoutSeconds: Long = 30): Result {
        val process = ProcessBuilder(command)
            .redirectErrorStream(true)
            .start()
        val buffer = ByteArrayOutputStream()
        val reader = Thread({
            val chunk = ByteArray(8192)
            try {
                process.inputStream.use { input ->
                    while (true) {
                        val read = input.read(chunk)
                        if (read <= 0) break
                        val remaining = MAX_OUTPUT_BYTES - buffer.size()
                        if (remaining > 0) {
                            buffer.write(chunk, 0, minOf(read, remaining))
                        }
                    }
                }
            } catch (_: Exception) {
            }
        }, "rootshell-reader").apply {
            isDaemon = true
            start()
        }

        val finished = process.waitFor(timeoutSeconds, TimeUnit.SECONDS)
        if (!finished) {
            process.destroyForcibly()
            runCatching { process.inputStream.close() }
            reader.join(1_000)
            return Result(-1, buffer.toString(Charsets.UTF_8.name()))
        }

        reader.join(2_000)
        runCatching { process.inputStream.close() }
        return Result(process.exitValue(), buffer.toString(Charsets.UTF_8.name()))
    }
}
