package com.v2ray.ang.util

import android.content.Context
import android.content.pm.PackageManager
import com.v2ray.ang.AppConfig
import java.util.concurrent.ConcurrentHashMap

object PackageUidResolver {

    // In-process cache to avoid resolving the same package UID repeatedly.
    private val packageUidCache = ConcurrentHashMap<String, String>()

    // Reverse of [packageUidCache]. Filled by direct getPackagesForUid lookups and by
    // [warmReverseCache]; the forward cache alone is almost always empty for journal UIDs.
    private val uidPackageCache = ConcurrentHashMap<Int, String>()

    // UIDs the system knows no package for (the DNS resolver's, isolated processes). Kept apart:
    // a ConcurrentHashMap refuses null values, and storing one threw out of the journal's flush,
    // dropping every connection in the batch, each time this UID came round again.
    private val uidsWithoutPackage = ConcurrentHashMap.newKeySet<Int>()

    val packageUidMap: Map<String, String>
        get() = packageUidCache

    /** Fresh, exact names for the current Android user; no failed lookup per preset entry. */
    @Suppress("DEPRECATION")
    internal fun installedUidByPackage(context: Context): Map<String, Int> =
        context.packageManager.getInstalledApplications(0).associate { it.packageName to it.uid }

    internal fun uidsForInstalledPackages(context: Context, packages: Collection<String>): List<Int> {
        if (packages.isEmpty()) return emptyList()
        val installed = installedUidByPackage(context)
        return packages.mapNotNull(installed::get).distinct().sorted()
    }

    fun packageNamesToUids(context: Context, packageNames: List<String>): List<String> {
        return packageNames.mapNotNull { pkg ->
            packageUidCache[pkg] ?: resolveUid(context, pkg)?.also { uid ->
                packageUidCache[pkg] = uid
                uid.toIntOrNull()?.let { uidPackageCache.putIfAbsent(it, pkg) }
            }
        }
    }

    fun uidsToPackageNames(uids: List<String>): List<String> {
        if (uids.isEmpty()) return emptyList()
        return packageUidCache.filterValues { it in uids }.keys.toList()
    }

    /** Legacy reverse lookup against the forward cache only — prefer the Context overload. */
    fun uidToPackageName(uid: String): String? {
        return packageUidCache.entries.firstOrNull { it.value == uid }?.key
    }

    /**
     * Resolves a kernel UID to a package name for the connection journal.
     * Special-cases root (0), system (1000) and the "not found" sentinel (-1).
     */
    fun uidToPackageName(context: Context, uid: Int): String? {
        when (uid) {
            -1 -> return null
            0 -> return "root"
            1000 -> return "android"
        }
        uidPackageCache[uid]?.let { return it }
        if (uid in uidsWithoutPackage) return null
        packageUidCache.entries.firstOrNull { it.value == uid.toString() }?.key?.let { pkg ->
            uidPackageCache[uid] = pkg
            return pkg
        }
        val name = try {
            context.packageManager.getPackagesForUid(uid)?.firstOrNull()
        } catch (e: Exception) {
            LogUtil.w(AppConfig.TAG, "PackageUidResolver: getPackagesForUid($uid) failed", e)
            null
        }
        if (name != null) uidPackageCache[uid] = name else uidsWithoutPackage.add(uid)
        return name
    }

    fun uidToFirstPackage(context: Context, uid: Int): String? {
        if (uid <= 0) return null
        uidPackageCache[uid]?.let { return it }
        if (uid in uidsWithoutPackage) return null
        val name = try {
            context.packageManager.getPackagesForUid(uid)?.firstOrNull()
        } catch (e: Exception) {
            LogUtil.w(AppConfig.TAG, "PackageUidResolver: getPackagesForUid($uid) failed", e)
            null
        }
        if (name != null) uidPackageCache[uid] = name else uidsWithoutPackage.add(uid)
        return name
    }

    fun invalidatePackage(packageName: String) {
        packageUidCache.remove(packageName)
        uidPackageCache.entries.removeIf { it.value == packageName }
        uidsWithoutPackage.clear()
    }

    /** Prefills both caches from installed apps so the first journal flush is cheaper. */
    fun warmReverseCache(context: Context) {
        try {
            @Suppress("DEPRECATION")
            val apps = context.packageManager.getInstalledApplications(0)
            for (app in apps) {
                packageUidCache.putIfAbsent(app.packageName, app.uid.toString())
                uidPackageCache.putIfAbsent(app.uid, app.packageName)
            }
        } catch (e: Exception) {
            LogUtil.w(AppConfig.TAG, "PackageUidResolver: warmReverseCache failed", e)
        }
    }

    private fun resolveUid(context: Context, packageName: String): String? {
        // Special token for connections whose UID cannot be resolved (mapped to -1)
        if (packageName == AppConfig.UNIDENTIFIED_PACKAGE) {
            val uid = "-1"
            LogUtil.d(AppConfig.TAG, "Special package: $packageName -> UID: $uid")
            return uid
        }

        return try {
            val uid = context.packageManager.getPackageUid(packageName, 0).toString()
            LogUtil.d(AppConfig.TAG, "Package: $packageName -> UID: $uid")
            uid
        } catch (_: PackageManager.NameNotFoundException) {
            LogUtil.w(AppConfig.TAG, "Package not found: $packageName")
            null
        }
    }
}
