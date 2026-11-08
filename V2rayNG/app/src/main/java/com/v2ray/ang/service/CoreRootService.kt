package com.v2ray.ang.service

import android.app.Service
import android.content.Context
import android.content.Intent
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import com.v2ray.ang.AppConfig
import com.v2ray.ang.contracts.ServiceControl
import com.v2ray.ang.core.CoreServiceManager
import com.v2ray.ang.handler.NotificationManager
import com.v2ray.ang.handler.SettingsManager
import com.v2ray.ang.root.RootProxyManager
import com.v2ray.ang.util.LogUtil
import com.v2ray.ang.util.MyContextWrapper
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import java.lang.ref.SoftReference

/**
 * Foreground service for the root (system-wide) run modes. Unlike [CoreVpnService] it
 * does not use Android VpnService — traffic is routed by iptables instead
 * (see [RootProxyManager]).
 *
 * The in-process core is started first (so its listener is up and the foreground
 * notification is posted promptly), then the root routing rules are installed off the
 * main thread. On teardown the rules are removed before the core stops.
 */
class CoreRootService : Service(), ServiceControl {

    private var setupJob: Job? = null

    /** The core and the rules belong to this instance and have not been torn down yet. */
    @Volatile
    private var active = false

    /** Guards [active] and [setupJob]: the start and stop run on the main thread, a reload on its own. */
    private val lock = Any()
    private val mainHandler = Handler(Looper.getMainLooper())

    override fun onCreate() {
        super.onCreate()
        LogUtil.i(AppConfig.TAG, "StartCore-Root: Service created")
        CoreServiceManager.serviceControl = SoftReference(this)
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        LogUtil.i(AppConfig.TAG, "StartCore-Root: command received")

        synchronized(lock) {
            if (active && CoreServiceManager.isRunning()) {
                // Already connected: a second start used to fail to start a second core and stop
                // the service, rules and all. The notification is posted again only because a
                // start through startForegroundService() has to be answered with one.
                LogUtil.i(AppConfig.TAG, "StartCore-Root: already running, start command ignored")
                NotificationManager.showNotification(CoreServiceManager.currentProfile())
                return START_STICKY
            }

            // Start the in-process core first (this also posts the foreground notification),
            // then install the root routing off the main thread.
            if (!CoreServiceManager.startCoreLoop(null)) {
                LogUtil.e(AppConfig.TAG, "StartCore-Root: core failed to start")
                // Rules left over from a run that died with them installed would cut the device
                // off; nothing else of this start exists yet but what the failed start registered.
                RootProxyManager.stop(this)
                CoreServiceManager.stopCoreLoop()
                stopSelf()
                return START_NOT_STICKY
            }
            active = true
            installRules()
        }

        return START_STICKY
    }

    /** Install the routing off the main thread; it can take seconds (it waits for the tun). */
    private fun installRules() {
        setupJob = CoroutineScope(Dispatchers.IO).launch {
            if (!RootProxyManager.start(this@CoreRootService)) {
                LogUtil.e(AppConfig.TAG, "StartCore-Root: failed to start root mode, stopping")
                // Posted: stopping waits for this very job to finish.
                mainHandler.post { stopService() }
            }
        }
    }

    override fun onDestroy() {
        super.onDestroy()
        teardown()
    }

    /**
     * Remove the routing and stop the core. Done when the stop is asked for, not left to
     * [onDestroy]: that runs only after whatever called [stopService] has returned, so a restart
     * that stopped and then started again found the old core still running, skipped the start,
     * and the teardown arriving afterwards left the device with no connection at all.
     */
    private fun teardown() {
        synchronized(lock) {
            if (!active) return
            active = false
            // Wait for any in-flight async setup to finish before tearing down. The rules are
            // installed off the main thread and can take seconds (the setup script waits for the
            // tun to appear); if a stop arrives during that window, teardown would run first and
            // the setup would then re-install the rules + tun pointing at a now-dead core,
            // blackholing all traffic until the next start/stop cycle clears it.
            runBlocking { setupJob?.cancelAndJoin() }
            setupJob = null
            // Remove routing rules BEFORE stopping the core so traffic is never redirected
            // to a dead listener. Synchronous on purpose — leaving rules behind breaks the net.
            RootProxyManager.stop(this)
            CoreServiceManager.stopCoreLoop()
        }
    }

    override fun getService(): Service = this

    override fun startService() {
        // do nothing
    }

    override fun stopService() {
        teardown()
        stopSelf()
    }

    override fun prepareCoreReload(refresh: Boolean): Int = if (active) 0 else -1

    /**
     * The rules stay as they are across a plain reload: the tunnel helper reconnects to the same
     * local port on its own. A refresh reinstalls them, since the settings they are built from —
     * apps, IPv6, sharing, the port — may have changed.
     */
    override fun onCoreReloaded(refresh: Boolean) {
        if (!refresh) return
        synchronized(lock) {
            if (!active) return
            runBlocking { setupJob?.cancelAndJoin() }
            setupJob = null
            if (!RootProxyManager.start(this)) {
                LogUtil.e(AppConfig.TAG, "StartCore-Root: rules could not be reinstalled, stopping")
                mainHandler.post { stopService() }
            }
        }
    }

    override fun vpnProtect(socket: Int): Boolean = true

    override fun onBind(intent: Intent?): IBinder? = null

    override fun attachBaseContext(newBase: Context?) {
        val context = newBase?.let {
            MyContextWrapper.wrap(newBase, SettingsManager.getLocale())
        }
        super.attachBaseContext(context)
    }
}
