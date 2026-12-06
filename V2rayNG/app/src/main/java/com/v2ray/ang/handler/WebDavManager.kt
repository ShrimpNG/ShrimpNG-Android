package com.v2ray.ang.handler

import com.v2ray.ang.AppConfig
import com.v2ray.ang.dto.entities.WebDavConfig
import com.v2ray.ang.util.HttpUtil
import com.v2ray.ang.util.LogUtil
import com.v2ray.ang.util.Utils
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.Credentials
import okhttp3.MediaType.Companion.toMediaTypeOrNull
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.asRequestBody
import java.io.File
import java.io.FileOutputStream
import java.net.URL
import java.util.concurrent.TimeUnit

object WebDavManager {
    private val lock = Any()
    @Volatile
    private var cfg: WebDavConfig? = null
    @Volatile
    private var client: OkHttpClient? = null

    internal fun isAllowedWebDavUrl(rawUrl: String?): Boolean = Utils.isValidSubUrl(rawUrl)

    /**
     * Initialize the WebDAV manager with a configuration and build an OkHttp client.
     *
     * @param config WebDavConfig containing baseUrl, credentials, remoteBasePath and timeoutSeconds.
     */
    fun init(config: WebDavConfig) {
        synchronized(lock) {
            if (!isAllowedWebDavUrl(config.baseUrl)) {
                cfg = null
                client = null
                LogUtil.w(AppConfig.TAG, "WebDAV: rejecting insecure non-HTTPS URL: ${Utils.redactUrlForLog(config.baseUrl)}")
                return
            }
            cfg = config
            client = HttpUtil.newClientBuilder()
                .connectTimeout(config.timeoutSeconds, TimeUnit.SECONDS)
                .readTimeout(config.timeoutSeconds, TimeUnit.SECONDS)
                .writeTimeout(config.timeoutSeconds, TimeUnit.SECONDS)
                .callTimeout(config.timeoutSeconds, TimeUnit.SECONDS)
                .build()
        }
    }

    /**
     * Upload a local file to a remote file name under the configured remoteBasePath.
     * The provided `remoteFileName` should be a file name (e.g. "backup_ng.zip").
     * The method will attempt to create parent directories via MKCOL before PUT.
     *
     * @param localFile File to upload.
     * @param remoteFileName Remote file name relative to configured remoteBasePath.
     * @return true if upload succeeded (HTTP 2xx), false otherwise.
     */
    suspend fun uploadFile(localFile: File, remoteFileName: String): Boolean = withContext(Dispatchers.IO) {
        val (currentCfg, cl) = synchronized(lock) { cfg to client }
        if (currentCfg == null || cl == null || !isAllowedWebDavUrl(currentCfg.baseUrl)) return@withContext false
        val remote = buildRemoteUrl(currentCfg, remoteFileName)
        val redactedRemote = Utils.redactUrlForLog(remote)
        try {
            // Ensure parent directories exist
            val dirPath = remote.substringBeforeLast('/')
            if (dirPath != remote) {
                ensureRemoteDirs(cl, currentCfg, dirPath)
            }

            // Determine content type based on file extension
            val mediaType = when (localFile.extension.lowercase()) {
                "zip" -> "application/zip"
                "json" -> "application/json"
                "txt" -> "text/plain"
                else -> "application/octet-stream"
            }.toMediaTypeOrNull()

            val body = localFile.asRequestBody(mediaType)
            val req = applyAuth(currentCfg, Request.Builder().url(remote).put(body)).build()
            cl.newCall(req).execute().use { resp ->
                val success = resp.isSuccessful
                if (success) {
                    LogUtil.i(AppConfig.TAG, "WebDAV upload success: $redactedRemote")
                } else {
                    LogUtil.e(AppConfig.TAG, "WebDAV upload failed: $redactedRemote (HTTP ${resp.code})")
                }
                return@withContext success
            }
        } catch (e: Exception) {
            LogUtil.e(AppConfig.TAG, "WebDAV upload exception: $redactedRemote", e)
            return@withContext false
        }
    }

    /**
     * Download a remote file (relative to configured remoteBasePath) into a local file.
     *
     * @param remoteFileName Remote file name relative to configured remoteBasePath.
     * @param destFile Local destination file to write to.
     * @return true if download and write succeeded, false otherwise.
     */
    suspend fun downloadFile(remoteFileName: String, destFile: File): Boolean = withContext(Dispatchers.IO) {
        val (currentCfg, cl) = synchronized(lock) { cfg to client }
        if (currentCfg == null || cl == null || !isAllowedWebDavUrl(currentCfg.baseUrl)) return@withContext false
        val remote = buildRemoteUrl(currentCfg, remoteFileName)
        val redactedRemote = Utils.redactUrlForLog(remote)
        try {
            val req = applyAuth(currentCfg, Request.Builder().url(remote).get()).build()
            cl.newCall(req).execute().use { resp ->
                if (!resp.isSuccessful) {
                    LogUtil.e(AppConfig.TAG, "WebDAV download failed: $redactedRemote (HTTP ${resp.code})")
                    return@withContext false
                }

                resp.body.byteStream().use { input ->
                    destFile.parentFile?.mkdirs()
                    FileOutputStream(destFile).use { fos ->
                        input.copyTo(fos)
                    }
                }

                LogUtil.i(AppConfig.TAG, "WebDAV download success: $redactedRemote")
                return@withContext true
            }
        } catch (e: Exception) {
            LogUtil.e(AppConfig.TAG, "WebDAV download exception: $redactedRemote", e)
            return@withContext false
        }
    }

    private fun buildRemoteUrl(currentCfg: WebDavConfig, remoteFileName: String): String {
        val base = currentCfg.baseUrl.trimEnd('/')
        // Use configured remoteBasePath when not empty; otherwise fallback to AppConfig.WEBDAV_BACKUP_DIR
        val basePathConfigured = currentCfg.remoteBasePath?.trim('/')?.takeIf { it.isNotEmpty() }
        val basePath = basePathConfigured ?: AppConfig.WEBDAV_BACKUP_DIR
        val rel = remoteFileName.trimStart('/')
        return if (basePath.isEmpty()) "$base/$rel" else "$base/$basePath/$rel"
    }

    private fun applyAuth(currentCfg: WebDavConfig, builder: Request.Builder): Request.Builder {
        val username = currentCfg.username
        val password = currentCfg.password
        if (!username.isNullOrEmpty()) {
            builder.header("Authorization", Credentials.basic(username, password ?: ""))
        }
        return builder
    }

    private fun ensureRemoteDirs(cl: OkHttpClient, currentCfg: WebDavConfig, dirUrl: String) {
        try {
            val url = URL(dirUrl)
            val segments = url.path.split("/").filter { it.isNotEmpty() }
            var accum = ""
            for (seg in segments) {
                accum += "/$seg"
                val mkUrl = URL(url.protocol, url.host, if (url.port == -1) -1 else url.port, accum).toString()
                try {
                    val req = applyAuth(currentCfg, Request.Builder().url(mkUrl).method("MKCOL", null)).build()
                    cl.newCall(req).execute().use { resp ->
                        // 201 Created or 405 Method Not Allowed (already exists) are acceptable
                        if (resp.code != 201 && resp.code != 405 && resp.code != 409) {
                            LogUtil.w(AppConfig.TAG, "WebDAV MKCOL ${Utils.redactUrlForLog(mkUrl)} returned ${resp.code}")
                        }
                    }
                } catch (_: Exception) {
                    // best-effort, continue
                }
            }
        } catch (e: Exception) {
            LogUtil.e(AppConfig.TAG, "WebDAV ensureRemoteDirs error", e)
        }
    }
}