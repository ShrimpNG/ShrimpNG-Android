package com.v2ray.ang.core

import com.v2ray.ang.dto.entities.ProfileItem
import com.v2ray.ang.handler.FavoritesManager
import com.v2ray.ang.util.Utils

object TunnelWatchdogPolicy {

    fun backoffDelayMs(consecutiveFailures: Int): Long = when {
        consecutiveFailures <= 1 -> 0L
        consecutiveFailures == 2 -> 30_000L
        consecutiveFailures == 3 -> 60_000L
        consecutiveFailures == 4 -> 120_000L
        else -> 300_000L
    }

    fun isAllowedByBackoff(
        consecutiveFailures: Int,
        lastRestartElapsedMs: Long,
        nowElapsedMs: Long,
    ): Boolean = lastRestartElapsedMs <= 0L ||
        nowElapsedMs - lastRestartElapsedMs >= backoffDelayMs(consecutiveFailures)

    fun selectFailoverCandidates(
        currentGuid: String,
        currentSubId: String,
        favoriteKeys: Set<String>,
        profiles: List<Pair<String, ProfileItem>>,
        limit: Int = 5,
    ): List<Pair<String, ProfileItem>> {
        val seenGuids = HashSet<String>()
        val ranked = mutableListOf<Pair<Int, Pair<String, ProfileItem>>>()
        for (entry in profiles) {
            val (guid, profile) = entry
            if (guid == currentGuid || !seenGuids.add(guid)) continue
            val server = profile.server
            if (server.isNullOrBlank() || Utils.isPlaceholderServerAddress(server)) continue
            val port = profile.serverPort?.toIntOrNull() ?: continue
            if (port !in 1..65535) continue

            val isFav = FavoritesManager.keyOf(profile) in favoriteKeys
            val sameSub = profile.subscriptionId == currentSubId
            val rank = when {
                isFav && sameSub -> 0
                isFav -> 1
                sameSub -> 2
                else -> continue
            }
            ranked.add(rank to entry)
        }
        return ranked.sortedBy { it.first }.take(limit).map { it.second }
    }
}
