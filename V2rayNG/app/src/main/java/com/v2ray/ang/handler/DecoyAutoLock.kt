package com.v2ray.ang.handler

import android.app.Activity
import android.app.ActivityManager
import android.app.Application
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.view.WindowManager
import com.v2ray.ang.ui.DecoyCalculatorActivity
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import java.lang.ref.WeakReference

internal fun shouldGateBehindDecoy(decoyActive: Boolean, unlocked: Boolean, bypassGate: Boolean): Boolean =
    decoyActive && !unlocked && !bypassGate

/**
 * Puts the disguise back up on its own. Once the app has been in the background for
 * [LOCK_DELAY_MS], every client screen is dropped and the app's tasks are removed, so returning
 * to the app — whether from the launcher or from Recents — starts at the calculator again rather
 * than wherever the user left off.
 *
 * Removing the tasks also clears their Recents thumbnails, which would otherwise show the client's
 * UI to anyone flicking through open apps; until then client screens give Recents no picture.
 *
 * Only the UI is affected: the VPN service is a separate component and keeps running throughout.
 */
object DecoyAutoLock {

    private const val LOCK_DELAY_MS = 15_000L

    private val handler = Handler(Looper.getMainLooper())
    private val lockRunnable = Runnable { lockNow() }

    /** Client activities only — the decoy itself is never torn down by this. */
    private val clientActivities = mutableListOf<WeakReference<Activity>>()
    private var startedCount = 0

    @Volatile
    private var unlocked = false

    fun isUnlocked(): Boolean = unlocked

    fun markUnlocked() {
        unlocked = true
    }

    internal fun markLocked() {
        unlocked = false
    }

    fun install(application: Application) {
        application.registerActivityLifecycleCallbacks(object : Application.ActivityLifecycleCallbacks {
            override fun onActivityCreated(activity: Activity, savedInstanceState: Bundle?) {
                if (activity !is DecoyCalculatorActivity) {
                    clientActivities.add(WeakReference(activity))
                    applyRecentsProtection(activity)
                }
            }

            override fun onActivityStarted(activity: Activity) {
                startedCount++
                handler.removeCallbacks(lockRunnable)
            }

            override fun onActivityStopped(activity: Activity) {
                startedCount--
                if (startedCount <= 0) scheduleLock()
            }

            override fun onActivityDestroyed(activity: Activity) {
                clientActivities.removeAll { it.get() == null || it.get() === activity }
            }

            override fun onActivityResumed(activity: Activity) {
                // Recents keeps a picture of the screen an app was left on, under the
                // calculator's name. Client screens give it none while the disguise is up, which
                // also covers the time before the lock below comes round.
                if (activity !is DecoyCalculatorActivity) {
                    applyRecentsProtection(activity)
                }
            }

            private fun applyRecentsProtection(activity: Activity) {
                val active = DecoyManager.isActive()
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    activity.setRecentsScreenshotEnabled(!active)
                } else if (active) {
                    activity.window?.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
                } else {
                    activity.window?.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
                }
            }

            override fun onActivityPaused(activity: Activity) = Unit
            override fun onActivitySaveInstanceState(activity: Activity, outState: Bundle) = Unit
        })
    }

    private fun scheduleLock() {
        // Nothing to hide when the disguise is off, or when only the calculator was ever open.
        if (!DecoyManager.isActive()) return
        if (clientActivities.none { it.get() != null }) return
        handler.postDelayed(lockRunnable, LOCK_DELAY_MS)
    }

    private fun lockNow() {
        if (startedCount > 0) return
        val live = clientActivities.mapNotNull { it.get() }.filterNot { it.isFinishing }
        clientActivities.clear()
        markLocked()
        // The journal is a "who browsed where" database — wipe it with the UI so auto-lock doesn't
        // leave a forensic trail behind a calculator icon. The toggle itself stays as the user set it.
        val appContext = live.firstOrNull()?.applicationContext
        val wipeConnLog = FirewallManager.isLogEnabled()
        if (wipeConnLog || appContext != null) {
            CoroutineScope(Dispatchers.IO).launch {
                if (wipeConnLog) FirewallManager.clearConnectionLog()
                if (appContext != null) SessionLogStore.wipe(appContext)
            }
        }
        // Every task of the app goes, Recents entries and their pictures included. Finishing
        // the client screens is not enough: opened from the calculator they sit on top of it in
        // one task, and that task stayed in Recents with the client's last screen as its picture.
        live.firstOrNull()?.getSystemService(ActivityManager::class.java)?.appTasks?.forEach { it.finishAndRemoveTask() }
        live.filterNot { it.isFinishing }.forEach { it.finish() }
    }
}
