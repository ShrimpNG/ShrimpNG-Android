package com.v2ray.ang.dto

data class UrlContentRequest(
    val url: String?,
    val timeout: Int = 15000,
    val httpPort: Int = 0,
    val proxyUsername: String? = null,
    val proxyPassword: String? = null,
    val userAgent: String? = null,
    val ifNoneMatch: String? = null,
    val ifModifiedSince: String? = null,
    val sendHwid: Boolean = true,
)