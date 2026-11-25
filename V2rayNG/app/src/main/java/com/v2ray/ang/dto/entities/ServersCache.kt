package com.v2ray.ang.dto.entities

data class ServersCache(
    val guid: String,
    val profile: ProfileItem,
    /**
     * For a category-header placeholder (see Utils.isPlaceholderServerAddress): how many real
     * servers follow it in the provider's order, up to the next header. Zero for everything else.
     */
    val categoryCount: Int = 0,
)