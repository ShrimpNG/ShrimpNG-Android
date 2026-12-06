package com.v2ray.ang.util

import com.v2ray.ang.dto.entities.ProfileItem
import com.v2ray.ang.handler.FavoritesManager

object NetworkServerTag {

    enum class Scope {
        ANY,
        WIFI_ONLY,
        MOBILE_ONLY,
    }

    private val WIFI_ONLY_REGEX = Regex("""\bonly\s+wi-?fi\b""", RegexOption.IGNORE_CASE)
    private val MOBILE_ONLY_REGEX = Regex("""\bonly\s+mobile\b""", RegexOption.IGNORE_CASE)
    private val MULTI_SPACE_REGEX = Regex("""\s+""")

    fun scopeOf(remarks: String?): Scope {
        val text = remarks.orEmpty()
        val wifiOnly = WIFI_ONLY_REGEX.containsMatchIn(text)
        val mobileOnly = MOBILE_ONLY_REGEX.containsMatchIn(text)
        return when {
            wifiOnly && !mobileOnly -> Scope.WIFI_ONLY
            mobileOnly && !wifiOnly -> Scope.MOBILE_ONLY
            else -> Scope.ANY
        }
    }

    fun isCompatible(remarks: String?, kind: NetworkMeteredUtil.Kind): Boolean {
        val scope = scopeOf(remarks)
        return when (kind) {
            NetworkMeteredUtil.Kind.UNKNOWN -> true
            NetworkMeteredUtil.Kind.WIFI -> scope != Scope.MOBILE_ONLY
            NetworkMeteredUtil.Kind.MOBILE -> scope != Scope.WIFI_ONLY
        }
    }

    fun normalizedBaseName(remarks: String?): String =
        remarks.orEmpty()
            .replace(WIFI_ONLY_REGEX, " ")
            .replace(MOBILE_ONLY_REGEX, " ")
            .replace(MULTI_SPACE_REGEX, " ")
            .trim()
            .lowercase()

    fun findReplacementForNetwork(
        currentGuid: String,
        currentProfile: ProfileItem,
        candidates: List<Pair<String, ProfileItem>>,
        favoriteKeys: Set<String>,
        kind: NetworkMeteredUtil.Kind,
    ): String? {
        if (kind == NetworkMeteredUtil.Kind.UNKNOWN || isCompatible(currentProfile.remarks, kind)) {
            return null
        }
        val targetScope = if (kind == NetworkMeteredUtil.Kind.WIFI) Scope.WIFI_ONLY else Scope.MOBILE_ONLY
        val currentBase = normalizedBaseName(currentProfile.remarks)
        return candidates
            .asSequence()
            .filter { (guid, profile) ->
                guid != currentGuid &&
                    profile.subscriptionId == currentProfile.subscriptionId &&
                    !Utils.isPlaceholderServerAddress(profile.server) &&
                    isCompatible(profile.remarks, kind)
            }
            .minByOrNull { (_, profile) ->
                val scope = scopeOf(profile.remarks)
                val sameBase = currentBase.isNotEmpty() && normalizedBaseName(profile.remarks) == currentBase
                val isFav = FavoritesManager.keyOf(profile) in favoriteKeys
                when {
                    sameBase && scope == targetScope -> 0
                    sameBase -> 1
                    isFav && scope == targetScope -> 2
                    isFav -> 3
                    scope == targetScope -> 4
                    else -> 5
                }
            }
            ?.first
    }
}
