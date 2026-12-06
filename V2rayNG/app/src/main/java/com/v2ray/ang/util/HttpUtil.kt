package com.v2ray.ang.util

import com.v2ray.ang.AngApplication
import com.v2ray.ang.AppConfig
import com.v2ray.ang.AppConfig.LOOPBACK
import com.v2ray.ang.BuildConfig
import com.v2ray.ang.dto.UrlContentRequest
import com.v2ray.ang.dto.UrlFetchResult
import okhttp3.Credentials
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.Response
import java.io.File
import java.io.IOException
import java.net.IDN
import java.net.Inet6Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.MalformedURLException
import java.net.Proxy
import java.net.URI
import java.net.URL
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException

object HttpUtil {

    private val baseClient: OkHttpClient by lazy { OkHttpClient.Builder().build() }

    fun newClientBuilder(): OkHttpClient.Builder = baseClient.newBuilder()

    /** Remnawave `/api/sub/{uuid}/{clientType}` path segments. */
    private val SUBSCRIPTION_CLIENT_TYPES = setOf(
        "stash", "singbox", "mihomo", "json", "v2ray-json", "clash",
    )

    /**
     * Converts the domain part of a URL string to its IDN (Punycode, ASCII Compatible Encoding) format.
     *
     * For example, a URL like "https://例子.中国/path" will be converted to "https://xn--fsqu00a.xn--fiqs8s/path".
     *
     * @param str The URL string to convert (can contain non-ASCII characters in the domain).
     * @return The URL string with the domain part converted to ASCII-compatible (Punycode) format.
     */
    fun toIdnUrl(str: String): String {
        val url = URL(str)
        val host = url.host
        val asciiHost = IDN.toASCII(host, IDN.ALLOW_UNASSIGNED)
        if (host == asciiHost || host.isEmpty()) return str
        val schemeEnd = str.indexOf("://")
        if (schemeEnd < 0) return str
        val authorityStart = schemeEnd + 3
        val authorityEnd = str.indexOfAny(charArrayOf('/', '?', '#'), authorityStart).let { if (it < 0) str.length else it }
        val authority = str.substring(authorityStart, authorityEnd)
        val userInfoEnd = authority.lastIndexOf('@')
        val hostStartInAuthority = if (userInfoEnd >= 0) userInfoEnd + 1 else 0
        val hostIdx = authority.indexOf(host, hostStartInAuthority)
        if (hostIdx < 0) return str
        val absHostStart = authorityStart + hostIdx
        return str.substring(0, absHostStart) + asciiHost + str.substring(absHostStart + host.length)
    }

    /**
     * Converts a Unicode domain name to its IDN (Punycode, ASCII Compatible Encoding) format.
     * If the input is an IP address or already an ASCII domain, returns the original string.
     *
     * @param domain The domain string to convert (can include non-ASCII internationalized characters).
     * @return The domain in ASCII-compatible (Punycode) format, or the original string if input is an IP or already ASCII.
     */
    fun toIdnDomain(domain: String): String {
        // Return as is if it's a pure IP address (IPv4 or IPv6)
        if (Utils.isPureIpAddress(domain)) {
            return domain
        }

        // Return as is if already ASCII (English domain or already punycode)
        if (domain.all { it.code < 128 }) {
            return domain
        }

        // Otherwise, convert to ASCII using IDN
        return IDN.toASCII(domain, IDN.ALLOW_UNASSIGNED)
    }

    /**
     * Where resolutions that outlived their caller's patience are left to finish. The system
     * resolver cannot be interrupted, so a timed-out lookup keeps its thread until it gives up.
     */
    private val resolverPool = Executors.newCachedThreadPool { runnable ->
        Thread(runnable, "dns-resolve").apply { isDaemon = true }
    }

    /**
     * Resolves a hostname to an IP address, returns original input if it's already an IP
     *
     * @param host The hostname or IP address to resolve
     * @param ipv6Preferred Whether to prefer IPv6 addresses, defaults to false
     * @param timeoutMs give up after this long (0: wait as long as the system resolver does). A
     *   start builds its config on the main thread, and on a network that is up but carries
     *   nothing — a train between stations — the system resolver retries for tens of seconds.
     * @return The resolved IP address or the original input (if it's already an IP or resolution fails)
     */
    fun resolveHostToIP(host: String, ipv6Preferred: Boolean = false, timeoutMs: Long = 0): List<String>? {
        try {
            // If it's already an IP address, return it as a list
            if (Utils.isPureIpAddress(host)) {
                return null
            }

            // Get all IP addresses
            val addresses = if (timeoutMs > 0) {
                val lookup = resolverPool.submit<Array<InetAddress>> { InetAddress.getAllByName(host) }
                try {
                    lookup.get(timeoutMs, TimeUnit.MILLISECONDS)
                } catch (e: TimeoutException) {
                    lookup.cancel(true)
                    LogUtil.w(AppConfig.TAG, "Resolving $host took over ${timeoutMs}ms, leaving it to the core")
                    return null
                }
            } else {
                InetAddress.getAllByName(host)
            }
            if (addresses.isEmpty()) {
                return null
            }

            // Sort addresses based on preference
            val sortedAddresses = if (ipv6Preferred) {
                addresses.sortedWith(compareByDescending { it is Inet6Address })
            } else {
                addresses.sortedWith(compareBy { it is Inet6Address })
            }

            val ipList = sortedAddresses.mapNotNull { it.hostAddress }

            LogUtil.i(AppConfig.TAG, "Resolved IPs for $host: ${ipList.joinToString()}")

            return ipList
        } catch (e: Exception) {
            LogUtil.e(AppConfig.TAG, "Failed to resolve host to IP", e)
            return null
        }
    }


    /**
     * Retrieves the content of a URL as a string.
     *
     * @param url The URL to fetch content from.
     * @param timeout The timeout value in milliseconds.
     * @param httpPort The HTTP port to use.
     * @return The content of the URL as a string.
     */
    fun getUrlContent(request: UrlContentRequest): String? {
        val url = request.url ?: return null
        val client = buildOkHttpClient(request.timeout, request.httpPort, request.proxyUsername, request.proxyPassword, followRedirects = true)
        val requestBuilder = Request.Builder()
            .url(url)
            .get()
            .header("Connection", "close")
        if (request.httpPort != 0 && !request.proxyUsername.isNullOrBlank() && !request.proxyPassword.isNullOrBlank()) {
            requestBuilder.header("Proxy-Authorization", Credentials.basic(request.proxyUsername, request.proxyPassword))
        }
        try {
            client.newCall(requestBuilder.build()).execute().use { response ->
                if (!response.isSuccessful) {
                    LogUtil.w(AppConfig.TAG, "Failed to get URL content, code=${response.code}")
                    return null
                }
                return response.body?.string()
            }
        } catch (e: Exception) {
            LogUtil.e(AppConfig.TAG, "Failed to get URL content", e)
        }
        return null
    }

    fun defaultUserAgent(): String = "ShrimpNG/${BuildConfig.VERSION_NAME}"

    /** Same gate used before treating a subscription body as a full Xray JSON template. */
    fun looksLikeXrayJsonSubscription(body: String): Boolean {
        val text = body.trim()
        if (!(text.startsWith("{") || text.startsWith("["))) return false
        return text.contains("inbounds") && text.contains("outbounds") && text.contains("routing")
    }

    /**
     * Remnawave exposes XRAY_JSON at `{subUrl}/json` (and `/v2ray-json`) regardless of UA.
     * That keeps our identity + HWID stable — unlike probing with another client's User-Agent,
     * which can confuse HWID device lists and still depends on panel response-rule order.
     */
    fun subscriptionJsonPathCandidates(url: String?): List<String> {
        if (url.isNullOrBlank()) return emptyList()
        return listOf("json", "v2ray-json").mapNotNull { withSubscriptionClientType(url, it) }.distinct()
    }

    fun withSubscriptionClientType(url: String, clientType: String): String? {
        return try {
            val parsed = URI(url)
            if (parsed.scheme.isNullOrBlank() || parsed.host.isNullOrBlank()) return null
            val known = SUBSCRIPTION_CLIENT_TYPES
            var path = parsed.path.orEmpty().ifEmpty { "/" }.trimEnd('/')
            val lastSegment = path.substringAfterLast('/', missingDelimiterValue = "")
            path = when {
                lastSegment.equals(clientType, ignoreCase = true) -> return null
                lastSegment.lowercase() in known ->
                    path.substringBeforeLast('/') + "/" + clientType
                else -> "$path/$clientType"
            }
            URI(
                parsed.scheme,
                parsed.userInfo,
                parsed.host,
                parsed.port,
                path,
                parsed.query,
                parsed.fragment,
            ).toString()
        } catch (_: Exception) {
            null
        }
    }

    /**
     * Fetch with [defaultUserAgent] (or a custom UA). If the body is not XRAY_JSON, retry the
     * same headers against Remnawave-style `/json` paths so balancers/templates survive without
     * impersonating another client.
     */
    enum class DownloadStatus {
        DOWNLOADED,
        NOT_MODIFIED,
        FAILED,
    }

    data class FileDownloadResult(
        val status: DownloadStatus,
        val etag: String? = null,
        val lastModified: String? = null,
    )

    @Throws(IOException::class)
    fun fetchSubscriptionPreferringJson(request: UrlContentRequest): UrlFetchResult {
        val primary = fetchUrlWithUserAgent(request)
        if (primary.notModified || primary.body.isBlank() || looksLikeXrayJsonSubscription(primary.body)) return primary
        for (jsonUrl in subscriptionJsonPathCandidates(request.url)) {
            try {
                val probed = fetchUrlWithUserAgent(request.copy(url = jsonUrl))
                if (probed.notModified || looksLikeXrayJsonSubscription(probed.body)) return probed
            } catch (_: Exception) {
                // Path disabled / not Remnawave / 404 — keep trying or fall back.
            }
        }
        return primary
    }

    @Throws(IOException::class)
    fun getUrlContentWithUserAgent(request: UrlContentRequest): String {
        return fetchUrlWithUserAgent(request).body
    }

    @Throws(IOException::class)
    fun fetchUrlWithUserAgent(request: UrlContentRequest): UrlFetchResult {
        var currentUrl = request.url
        var redirects = 0
        val maxRedirects = 3
        var lastHeaders = emptyMap<String, String>()
        val client = buildOkHttpClient(request.timeout, request.httpPort, request.proxyUsername, request.proxyPassword, followRedirects = false)

        while (redirects++ < maxRedirects) {
            if (currentUrl == null) continue
            val finalUserAgent = if (request.userAgent.isNullOrBlank()) {
                defaultUserAgent()
            } else {
                request.userAgent
            }
            val requestBuilder = Request.Builder()
                .url(currentUrl)
                .get()
                .header("User-agent", finalUserAgent)
                .header("Connection", "close")
            request.ifNoneMatch?.takeIf { it.isNotBlank() }?.let { requestBuilder.header("If-None-Match", it) }
            request.ifModifiedSince?.takeIf { it.isNotBlank() }?.let { requestBuilder.header("If-Modified-Since", it) }

            if (request.sendHwid) {
                DeviceHwid.applyToRequest(AngApplication.application, requestBuilder, currentUrl)
            }

            applyEmbeddedBasicAuthHeader(currentUrl, requestBuilder)

            if (request.httpPort != 0 && !request.proxyUsername.isNullOrBlank() && !request.proxyPassword.isNullOrBlank()) {
                requestBuilder.header("Proxy-Authorization", Credentials.basic(request.proxyUsername, request.proxyPassword))
            }

            client.newCall(requestBuilder.build()).execute().use { response ->
                lastHeaders = response.headersAsMap()
                when {
                    response.isRedirect -> {
                        val location = response.header("Location")
                        if (location.isNullOrEmpty()) {
                            throw IOException("Redirect location not found")
                        }
                        currentUrl = resolveLocation(currentUrl, location)
                        if (currentUrl.isNullOrEmpty()) {
                            throw IOException("Failed to resolve redirect location")
                        }
                        continue
                    }

                    response.code == 304 -> {
                        return UrlFetchResult(
                            body = "",
                            headers = lastHeaders,
                            notModified = true,
                            finalUrl = currentUrl,
                        )
                    }

                    response.isSuccessful -> {
                        return UrlFetchResult(
                            body = response.body?.string() ?: "",
                            headers = lastHeaders,
                            finalUrl = currentUrl,
                        )
                    }

                    else -> {
                        throw IOException("Request failed with status code ${response.code}")
                    }
                }
            }
        }
        throw IOException("Too many redirects")
    }

    private fun Response.headersAsMap(): Map<String, String> {
        val map = linkedMapOf<String, String>()
        for (index in 0 until headers.size) {
            map[headers.name(index).lowercase()] = headers.value(index)
        }
        return map
    }

    private fun applyEmbeddedBasicAuthHeader(rawUrl: String, requestBuilder: Request.Builder) {
        val parsed = runCatching { URL(rawUrl) }.getOrNull() ?: return
        parsed.userInfo?.let { userInfo ->
            val colon = userInfo.indexOf(':')
            val user = runCatching {
                Utils.decodeURIComponent(if (colon >= 0) userInfo.substring(0, colon) else userInfo)
            }.getOrDefault(if (colon >= 0) userInfo.substring(0, colon) else userInfo)
            val pass = runCatching {
                Utils.decodeURIComponent(if (colon >= 0) userInfo.substring(colon + 1) else "")
            }.getOrDefault(if (colon >= 0) userInfo.substring(colon + 1) else "")
            requestBuilder.header("Authorization", Credentials.basic(user, pass))
        }
    }

    internal fun buildOkHttpClient(
        timeout: Int,
        httpPort: Int,
        proxyUsername: String?,
        proxyPassword: String?,
        followRedirects: Boolean
    ): OkHttpClient {
        val builder = baseClient.newBuilder()
            .connectTimeout(timeout.toLong(), TimeUnit.MILLISECONDS)
            .readTimeout(timeout.toLong(), TimeUnit.MILLISECONDS)
            .followRedirects(followRedirects)
            .followSslRedirects(followRedirects)

        if (httpPort != 0) {
            builder.proxy(Proxy(Proxy.Type.HTTP, InetSocketAddress(LOOPBACK, httpPort)))
            if (!proxyUsername.isNullOrBlank() && !proxyPassword.isNullOrBlank()) {
                builder.proxyAuthenticator { _, response ->
                    if (response.request.header("Proxy-Authorization") != null) {
                        null
                    } else {
                        response.request.newBuilder()
                            .header("Proxy-Authorization", Credentials.basic(proxyUsername, proxyPassword))
                            .build()
                    }
                }
            }
        }

        return builder.build()
    }

    private fun resolveLocation(baseUrl: String, raw: String): String? {
        return try {
            val locUri = URI(raw)
            val baseUri = URI(baseUrl)
            val resolved = if (locUri.isAbsolute) locUri else baseUri.resolve(locUri)
            resolved.toURL().toString()
        } catch (_: Exception) {
            try {
                URL(raw).toString()
            } catch (_: MalformedURLException) {
                try {
                    URL(URL(baseUrl), raw).toString()
                } catch (_: MalformedURLException) {
                    null
                }
            }
        }
    }

    fun downloadToFile(
        request: UrlContentRequest,
        targetFile: File
    ): Boolean = downloadToFileConditional(request, targetFile).status == DownloadStatus.DOWNLOADED

    fun downloadToFileConditional(
        request: UrlContentRequest,
        targetFile: File
    ): FileDownloadResult {
        val url = request.url ?: return FileDownloadResult(DownloadStatus.FAILED)
        val client = buildOkHttpClient(request.timeout, request.httpPort, request.proxyUsername, request.proxyPassword, followRedirects = true)
        val requestBuilder = Request.Builder()
            .url(url)
            .get()
            .header("Connection", "close")
        request.ifNoneMatch?.takeIf { it.isNotBlank() }?.let { requestBuilder.header("If-None-Match", it) }
        request.ifModifiedSince?.takeIf { it.isNotBlank() }?.let { requestBuilder.header("If-Modified-Since", it) }
        if (request.httpPort != 0 && !request.proxyUsername.isNullOrBlank() && !request.proxyPassword.isNullOrBlank()) {
            requestBuilder.header("Proxy-Authorization", Credentials.basic(request.proxyUsername, request.proxyPassword))
        }

        return try {
            client.newCall(requestBuilder.build()).execute().use { response ->
                if (response.code == 304) {
                    return FileDownloadResult(
                        status = DownloadStatus.NOT_MODIFIED,
                        etag = response.header("ETag") ?: request.ifNoneMatch,
                        lastModified = response.header("Last-Modified") ?: request.ifModifiedSince,
                    )
                }
                if (!response.isSuccessful) {
                    LogUtil.w(AppConfig.TAG, "Failed to download file, code=${response.code}, url=$url")
                    return FileDownloadResult(DownloadStatus.FAILED)
                }
                val body = response.body ?: return FileDownloadResult(DownloadStatus.FAILED)
                body.byteStream().use { input ->
                    targetFile.outputStream().use { output ->
                        input.copyTo(output)
                    }
                }
                FileDownloadResult(
                    status = DownloadStatus.DOWNLOADED,
                    etag = response.header("ETag"),
                    lastModified = response.header("Last-Modified"),
                )
            }
        } catch (e: Exception) {
            LogUtil.e(AppConfig.TAG, "Failed to download file: $url", e)
            FileDownloadResult(DownloadStatus.FAILED)
        }
    }

    fun fetchTextOptional(request: UrlContentRequest, maxBytes: Int = 4096): String? {
        val url = request.url ?: return null
        val client = buildOkHttpClient(request.timeout, request.httpPort, request.proxyUsername, request.proxyPassword, followRedirects = true)
        val requestBuilder = Request.Builder()
            .url(url)
            .get()
            .header("Connection", "close")
        if (request.httpPort != 0 && !request.proxyUsername.isNullOrBlank() && !request.proxyPassword.isNullOrBlank()) {
            requestBuilder.header("Proxy-Authorization", Credentials.basic(request.proxyUsername, request.proxyPassword))
        }

        return try {
            client.newCall(requestBuilder.build()).execute().use { response ->
                if (!response.isSuccessful) return null
                val body = response.body ?: return null
                val bytes = body.byteStream().use { input ->
                    val buf = ByteArray(maxBytes)
                    var total = 0
                    while (total < maxBytes) {
                        val read = input.read(buf, total, maxBytes - total)
                        if (read <= 0) break
                        total += read
                    }
                    String(buf, 0, total, Charsets.UTF_8)
                }
                bytes.trim().takeIf { it.isNotEmpty() }
            }
        } catch (_: Exception) {
            null
        }
    }
}
