package com.v2ray.ang.service

import android.app.Service
import android.content.Context
import android.content.Intent
import android.os.IBinder
import com.v2ray.ang.AppConfig
import com.v2ray.ang.contracts.ServiceControl
import com.v2ray.ang.core.CoreServiceManager
import com.v2ray.ang.handler.NotificationManager
import com.v2ray.ang.handler.SettingsManager
import com.v2ray.ang.util.LogUtil
import com.v2ray.ang.util.MyContextWrapper
import java.lang.ref.SoftReference

/** Proxy-only mode: the core serves a local SOCKS/HTTP proxy and nothing else. */
class CoreProxyOnlyService : RynetHostService(), ServiceControl {
    /** The running core belongs to this instance and has not been stopped yet. */
    @Volatile
    private var active = false

    /**
     * Initializes the service.
     */
    override fun onCreate() {
        super.onCreate()
        LogUtil.i(AppConfig.TAG, "StartCore-Proxy: Service created")
        CoreServiceManager.serviceControl = SoftReference(this)
    }

    /**
     * Handles the start command for the service.
     * @param intent The intent.
     * @param flags The flags.
     * @param startId The start ID.
     * @return The start mode.
     */
    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        LogUtil.i(AppConfig.TAG, "StartCore-Proxy: Service command received")
        if (active && CoreServiceManager.isRunning()) {
            // A start through startForegroundService() has to be answered with the notification.
            LogUtil.i(AppConfig.TAG, "StartCore-Proxy: already running, start command ignored")
            NotificationManager.showNotification(CoreServiceManager.currentProfile())
            return START_STICKY
        }
        // Set before the start: a failed start still leaves things registered to clean up.
        active = true
        CoreServiceManager.startCoreLoop(null)
        return START_STICKY
    }

    /**
     * Destroys the service.
     */
    override fun onDestroy() {
        super.onDestroy()
        stopCore()
    }

    /** Stop the core now rather than in [onDestroy], which runs only after the caller returns. */
    private fun stopCore() {
        if (!active) return
        active = false
        CoreServiceManager.stopCoreLoop()
    }

    /**
     * Gets the service instance.
     * @return The service instance.
     */
    override fun getService(): Service {
        return this
    }

    /**
     * Starts the service.
     */
    override fun startService() {
        // do nothing
    }

    /**
     * Stops the service.
     */
    override fun stopService() {
        stopCore()
        stopSelf()
    }

    override fun prepareCoreReload(refresh: Boolean): Int = if (active) 0 else -1

    /**
     * Protects the VPN socket.
     * @param socket The socket to protect.
     * @return True if the socket is protected, false otherwise.
     */
    override fun vpnProtect(socket: Int): Boolean {
        return true
    }

    /**
     * Binds the service.
     * @param intent The intent.
     * @return The binder.
     */
    override fun onBind(intent: Intent?): IBinder? {
        return null
    }

    /**
     * Attaches the base context to the service.
     * @param newBase The new base context.
     */
    override fun attachBaseContext(newBase: Context?) {
        val context = newBase?.let {
            MyContextWrapper.wrap(newBase, SettingsManager.getLocale())
        }
        super.attachBaseContext(context)
    }
}
