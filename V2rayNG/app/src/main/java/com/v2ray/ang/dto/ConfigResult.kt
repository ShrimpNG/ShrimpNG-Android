package com.v2ray.ang.dto

data class ConfigResult(
    var status: Boolean,
    var guid: String? = null,
    var content: String = "",
    var errorMessage: String = "",
    /** Something the user should hear about a config that still works (ChainManager.attach). */
    var notice: String = "",
)

