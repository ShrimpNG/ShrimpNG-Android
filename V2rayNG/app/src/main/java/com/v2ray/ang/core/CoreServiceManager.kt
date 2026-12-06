package com.v2ray.ang.core

import android.app.Service
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.VpnService
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.ParcelFileDescriptor
import android.os.PowerManager
import android.os.SystemClock
import android.system.OsConstants
import androidx.core.content.ContextCompat
import com.v2ray.ang.AppConfig
import com.v2ray.ang.R
import com.v2ray.ang.contracts.ServiceControl
import com.v2ray.ang.dto.OutboundTrafficStat
import com.v2ray.ang.dto.entities.ProfileItem
import com.v2ray.ang.enums.EConfigType
import com.v2ray.ang.extension.isComplexType
import com.v2ray.ang.extension.toast
import com.v2ray.ang.extension.toastError
import com.v2ray.ang.handler.ConnectionLogRecorder
import com.v2ray.ang.handler.SessionLogRecorder
import com.v2ray.ang.handler.ConnectionTimer
import com.v2ray.ang.handler.FavoritesManager
import com.v2ray.ang.handler.FingerprintManager
import com.v2ray.ang.handler.FingerprintProbe
import com.v2ray.ang.handler.MmkvManager
import com.v2ray.ang.handler.NotificationManager
import com.v2ray.ang.handler.SettingsManager
import com.v2ray.ang.handler.SpeedtestManager
import com.v2ray.ang.receiver.WidgetProvider
import com.v2ray.ang.root.RootFirewall
import com.v2ray.ang.root.RootManager
import com.v2ray.ang.service.CoreProxyOnlyService
import com.v2ray.ang.service.CoreRootService
import com.v2ray.ang.service.CoreVpnService
import com.v2ray.ang.service.DialerNativeService
import com.v2ray.ang.service.DialerWebviewService
import com.v2ray.ang.service.IDialerService
import com.v2ray.ang.util.JsonUtil
import com.v2ray.ang.util.LogUtil
import com.v2ray.ang.util.MessageUtil
import com.v2ray.ang.util.Utils
import java.lang.ref.SoftReference
import java.net.InetSocketAddress
import java.util.concurrent.CountDownLatch
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeoutOrNull
import libv2ray.CoreCallbackHandler
import libv2ray.CoreController
import libv2ray.ProcessFinder

internal fun canHotReconfigureRynet(
    currentEngine: CoreEngine.Kind?,
    nextEngine: CoreEngine.Kind,
    rebuilt: Boolean,
    rynetRunning: Boolean,
): Boolean =
    currentEngine == CoreEngine.Kind.RYNET &&
        nextEngine == CoreEngine.Kind.RYNET &&
        !rebuilt &&
        rynetRunning

object CoreServiceManager {

    private val coreController: CoreController = CoreNativeManager.newCoreController(CoreCallback())
    private val mMsgReceive = ReceiveMessageHandler()

    @Volatile
    private var currentConfig: ProfileItem? = null

    @Volatile
    private var currentGuid: String? = null

    internal data class WidgetSession(val guid: String, val remarks: String, val elapsedBase: Long)

    // In the daemon only. A server swap keeps the base of the same connection.
    @Volatile
    internal var widgetSession: WidgetSession? = null
        private set

    /** Settling time before judging whether the tunnel actually carries traffic. */
    private const val FINGERPRINT_PROBE_DELAY_MS = 2000L

    /** Settling time after a wake-up or a network change before the tunnel is judged. */
    private const val WATCHDOG_PROBE_DELAY_MS = 1500L
    private const val WATCHDOG_RETRY_DELAY_MS = 3000L

    /** A core that only just came up is not judged; its start-up is still proving itself. */
    private const val WATCHDOG_GRACE_MS = 30_000L
    private var watchdogJob: Job? = null

    @Volatile
    private var screenOffElapsedMs = 0L

    @Volatile
    private var watchdogConsecutiveFailures = 0

    @Volatile
    private var watchdogLastRestartElapsedMs = 0L

    /** How long a start waits for the previous core's shutdown, which runs off the main thread. */
    private const val PENDING_STOP_WAIT_MS = 5_000L

    /** Restart requests this close together are served by one restart. */
    private const val RESTART_COALESCE_MS = 300L

    /** Pause before the one retry of a core that failed to come back during a restart. */
    private const val RESTART_RETRY_DELAY_MS = 1_000L

    /**
     * Restarts block — on building the config, on the core stopping and starting, on su for the
     * root rules — so they run here, one at a time, rather than on the main thread.
     */
    private val restartExecutor: ExecutorService = Executors.newSingleThreadExecutor { runnable ->
        Thread(runnable, "core-restart").apply { isDaemon = true }
    }
    private val mainHandler by lazy { Handler(Looper.getMainLooper()) }
    private val restartLock = Any()
    private var restartScheduled = false
    private var restartRefresh = false

    /** Held while the core is swapped, so a stop cannot land between its stop and its start. */
    private val coreLock = Any()

    /** Bumped by every stop: a restart that began before one must not bring the core back. */
    @Volatile
    private var stopGeneration = 0

    @Volatile
    private var stopJob: Job? = null

    @Volatile
    private var fingerprintJob: Job? = null

    @Volatile
    private var coreStartedAt = 0L
    private var processFinder: XrayProcessFinder? = null
    private var browserDialer: IDialerService? = null

    var serviceControl: SoftReference<ServiceControl>? = null
        set(value) {
            field = value
            val service = value?.get()?.getService()
            CoreNativeManager.initCoreEnv(service)
            if (service != null && processFinder == null && Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                processFinder = XrayProcessFinder(service)
                coreController.registerProcessFinder(processFinder)
            }
        }

    /**
     * The core the running — or starting — connection is on. The VPN service shapes its interface
     * after it (ryNet reads the tun itself, on its own addresses; Xray through the hev tunnel).
     */
    @Volatile
    private var tunnel: XrayTunnel? = null
    private val engine get() = tunnel?.engine ?: CoreEngine.Kind.XRAY
    fun runsHev(): Boolean = tunnel?.runsHev == true

    fun activeEngine(): CoreEngine.Kind = engine

    /** Pick the core for the selected server, before the VPN service builds its interface. */
    fun planEngine() {
        val selected = resolveSelectedProfile()
        tunnel = XrayTunnel.plan(CoreEngine.plan(selected?.first, selected?.second))
    }

    private fun coreRunning(): Boolean = coreController.isRunning || RynetCore.isRunning

    private fun measureDelay(url: String): Long =
        if (RynetCore.isRunning) RynetCore.measureDelay(url) else coreController.measureDelay(url)

    /** Stop whichever core runs. Blocks until it has. */
    private fun stopCores() {
        if (RynetCore.isRunning) RynetCore.stop()
        if (coreController.isRunning) coreController.stopLoop()
    }

    /**
     * ryNet's core thread ended without being asked to (its tun loop failed). The server goes to
     * Xray for the rest of this process rather than into a restart loop on ryNet.
     */
    fun onRynetExited(why: String) {
        LogUtil.e(AppConfig.TAG, "StartCore-Manager: ryNet exited: $why")
        CoreEngine.reject(currentGuid, "exited: $why")
        requestRestart("ryNet exited", refresh = false)
    }

    /**
     * Starts the V2Ray service from a toggle action.
     * @param context The context from which the service is started.
     * @return True if the service was started successfully, false otherwise.
     */
    fun startVServiceFromToggle(context: Context): Boolean {
        if (MmkvManager.getSelectServer().isNullOrEmpty()) {
            context.toast(R.string.app_tile_first_use)
            return false
        }
        try {
            startContextService(context)
        } catch (e: Exception) {
            LogUtil.e(AppConfig.TAG, "StartCore-Manager: ${e.message}", e)
            context.toast(e.message ?: e.javaClass.simpleName)
            return false
        }
        return true
    }

    /**
     * Starts the V2Ray service.
     * @param context The context from which the service is started.
     * @param guid The GUID of the server configuration to use (optional).
     */
    fun startVService(context: Context, guid: String? = null) {
        LogUtil.i(AppConfig.TAG, "StartCore-Manager: startVService from ${context::class.java.simpleName}")

        if (guid != null) {
            // Validated before it is persisted. This is reachable from Tasker, whose automations
            // hold GUIDs from whenever they were written, and a subscription refresh recreates
            // every profile under a fresh GUID — storing an unknown one would break not just this
            // start but every later one, from every entry point, until a server is picked by hand.
            if (decodeProfileAllowingStaleView(guid) == null) {
                LogUtil.e(AppConfig.TAG, "StartCore-Manager: Requested profile '$guid' does not exist")
                context.toast(R.string.shrimp_toast_selected_server_gone)
                return
            }
            MmkvManager.setSelectServer(guid)
        }

        try {
            startContextService(context)
        } catch (e: Exception) {
            LogUtil.e(AppConfig.TAG, "StartCore-Manager: ${e.message}", e)
            context.toast(e.message ?: e.javaClass.simpleName)
        }
    }

    /**
     * Stops the V2Ray service.
     * @param context The context from which the service is stopped.
     */
    fun stopVService(context: Context) {
        //context.toast(R.string.toast_services_stop)
        MessageUtil.sendMsg2Service(context, AppConfig.MSG_STATE_STOP, "")
    }

    /**
     * Checks if the V2Ray service is running.
     * @return True if the service is running, false otherwise.
     */
    fun isRunning() = coreRunning()

    /**
     * Gets the name of the currently running server.
     * @return The name of the running server.
     */
    fun getRunningServerName() = currentConfig?.remarks.orEmpty()

    /** The profile the running core was built from, for a service re-posting its notification. */
    fun currentProfile(): ProfileItem? = currentConfig

    /**
     * Decode one profile by GUID, re-reading storage once before concluding it is missing.
     *
     * For a GUID supplied from outside — a Tasker automation naming a specific server — where
     * re-reading the selection would answer a different question than the one being asked.
     * [resolveSelectedProfile] is the one to use when the question is "what is selected".
     */
    private fun decodeProfileAllowingStaleView(guid: String): ProfileItem? {
        MmkvManager.decodeServerConfig(guid)?.let { return it }
        MmkvManager.syncFromOtherProcesses()
        return MmkvManager.decodeServerConfig(guid)
    }

    /**
     * Resolve the selected server and its profile, re-reading both once before giving up.
     *
     * A profile that cannot be found is more often a stale cross-process view than a deletion:
     * subscriptions are refreshed in the ":bg" process and recreate every profile under a new
     * GUID, while this code frequently runs in ":RunSoLibV2RayDaemon" behind the tile, the widget
     * or a shortcut — a process that can outlive several such refreshes.
     *
     * @return the GUID and its profile, or null once a re-read confirms nothing is selected or
     *   the selected profile really is gone.
     */
    private fun resolveSelectedProfile(): Pair<String, ProfileItem>? {
        MmkvManager.getSelectServer()?.let { guid ->
            MmkvManager.decodeServerConfig(guid)?.let { return guid to it }
        }

        // Re-read the *selection* as well as the profile, not the profile alone. A subscription
        // refresh deletes every profile it owns and writes the replacements under fresh GUIDs, so
        // a process holding a view from before it is left with a GUID that no longer exists while
        // the selection has already moved to one that does. Looking the obsolete GUID up again
        // against fresh storage can only fail a second time — and that failure was being answered
        // by clearing a selection which was, in fact, perfectly good.
        MmkvManager.syncFromOtherProcesses()
        val guid = MmkvManager.getSelectServer() ?: return null
        return MmkvManager.decodeServerConfig(guid)?.let { guid to it }
    }

    /**
     * Starts the context service for V2Ray.
     * Chooses between VPN service or Proxy-only service based on user settings.
     * @param context The context from which the service is started.
     * @throws IllegalStateException if the core is already running, no server is selected,
     *   server config cannot be decoded, or server configuration is invalid.
     * @throws Exception if the foreground service fails to start.
     */
    @Throws(Exception::class)
    private fun startContextService(context: Context) {
        if (coreRunning()) {
            LogUtil.w(AppConfig.TAG, "StartCore-Manager: Core already running")
            return
        }

        val (guid, config) = resolveSelectedProfile()
            ?: run {
                // resolveSelectedProfile has already re-read storage, so this is the settled
                // answer rather than a stale one.
                val selected = MmkvManager.getSelectServer()
                    ?: run {
                        LogUtil.e(AppConfig.TAG, "StartCore-Manager: No server selected")
                        error(context.getString(R.string.app_tile_first_use))
                    }
                LogUtil.e(AppConfig.TAG, "StartCore-Manager: Selected profile '$selected' no longer exists")
                // Confirmed gone, not merely unseen. Drop the dangling selection: leaving it would
                // hand the same failure to every future start, which is what forced users to
                // restart the whole app to get moving again.
                MmkvManager.clearSelectServer()
                error(context.getString(R.string.shrimp_toast_selected_server_gone))
            }

        if (!config.configType.isComplexType()
            && !Utils.isValidUrl(config.server)
            && !Utils.isPureIpAddress(config.server.orEmpty())
        ) {
            LogUtil.e(
                AppConfig.TAG,
                "StartCore-Manager: Invalid server configuration: '${config.remarks}' (${config.configType}) " +
                    "server '${config.server}' as $guid"
            )
            error(context.getString(R.string.toast_config_file_invalid))
        }

        // refresh socks port when enabled dynamic socks port
        SettingsManager.refreshRuntimeSocksPort()

//        val result = V2rayConfigUtil.getV2rayConfig(context, guid)
//        if (!result.status) error(result.errorMessage.ifBlank { "Failed to get V2Ray config" })

        if (config.insecure == true) {
            context.toastError(R.string.toast_allow_insecure_deprecated)
        }

        // Only the sharing warning is worth raising here. Announcing the *attempt* as well left
        // two toasts per connect — "Start Services" now and "Start Services Success" a moment
        // later — where the second one already says everything the first did, and says it only
        // once the core actually came up.
        if (MmkvManager.decodeSettingsBool(AppConfig.PREF_PROXY_SHARING)) {
            context.toast(R.string.toast_warning_pref_proxysharing_short)
        }

        val isRootMode = SettingsManager.isRootMode()
        if (isRootMode && !RootManager.isRootAvailable()) {
            LogUtil.e(AppConfig.TAG, "StartCore-Manager: root mode requires root but none available")
            error(context.getString(R.string.toast_root_required))
        }

        val serviceClass = serviceClassForCurrentMode()
        LogUtil.i(AppConfig.TAG, "StartCore-Manager: Starting ${serviceClass.simpleName}")
        val intent = Intent(context.applicationContext, serviceClass)

        try {
            ContextCompat.startForegroundService(context, intent)
        } catch (e: SecurityException) {
            LogUtil.e(AppConfig.TAG, "StartCore-Manager: Missing permission to start foreground service", e)
            throw IllegalStateException(e.message ?: e.javaClass.simpleName, e)
        } catch (e: RuntimeException) {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S &&
                e.javaClass.name == "android.app.ForegroundServiceStartNotAllowedException"
            ) {
                LogUtil.e(AppConfig.TAG, "StartCore-Manager: Foreground service start not allowed", e)
                throw IllegalStateException(e.message ?: e.javaClass.simpleName, e)
            }
            throw e
        }
    }

    /**
     * Refer to the official documentation for [registerReceiver](https://developer.android.com/reference/androidx/core/content/ContextCompat#registerReceiver(android.content.Context,android.content.BroadcastReceiver,android.content.IntentFilter,int):
     * `registerReceiver(Context, BroadcastReceiver, IntentFilter, int)`.
     * Starts the V2Ray core service.
     */
    fun startCoreLoop(vpnInterface: ParcelFileDescriptor?): Boolean {
        awaitPendingStop()
        if (coreRunning()) {
            LogUtil.w(AppConfig.TAG, "StartCore-Manager: Core already running")
            return false
        }

        val service = getService()
        if (service == null) {
            LogUtil.e(AppConfig.TAG, "StartCore-Manager: Service is null")
            return false
        }

        try {
            doStartCoreLoop(service, vpnInterface)
            return true
        } catch (e: Exception) {
            val message = e.message?.takeUnless { it.isBlank() } ?: e.javaClass.simpleName
            LogUtil.e(AppConfig.TAG, "StartCore-Manager: $message", e)
            MessageUtil.sendMsg2UI(service, AppConfig.MSG_STATE_START_FAILURE, message)
            NotificationManager.cancelNotification()
            return false
        }
    }

    @Throws(Exception::class)
    private fun doStartCoreLoop(service: Service, vpnInterface: ParcelFileDescriptor?) {
        val attemptStartedAt = System.currentTimeMillis()
        // Re-read here too, and not redundantly: startContextService runs in whichever process
        // asked for the connection — often the UI's — while this is the daemon's own first look at
        // storage, and so exactly where a view from before a subscription refresh surfaces. The
        // messages are resources rather than the bare English they used to be, because they are
        // handed to the user through MSG_STATE_START_FAILURE.
        val (guid, config) = resolveSelectedProfile()
            ?: error(
                if (MmkvManager.getSelectServer() == null) {
                    service.getString(R.string.app_tile_first_use)
                } else {
                    service.getString(R.string.shrimp_toast_selected_server_gone)
                }
            )

        LogUtil.i(AppConfig.TAG, "StartCore-Manager: Starting core loop for ${config.remarks}")
        // VPN has already chosen the tunnel used to establish its interface.
        val planned = if (service is VpnService) checkNotNull(tunnel) else XrayTunnel.plan(CoreEngine.plan(guid, config))
        tunnel = planned
        val result = CoreConfigManager.getV2rayConfigForCore(service, guid, planned)
        LogUtil.d(AppConfig.TAG, "Core config built: engine=${planned.engine}, bytes=${result.content.length}")
        if (!result.status) {
            error(result.errorMessage.ifBlank { "Failed to get V2Ray config" })
        }
        if (result.notice.isNotEmpty()) mainHandler.post { service.toast(result.notice) }

        val mFilter = IntentFilter(AppConfig.BROADCAST_ACTION_SERVICE)
        mFilter.addAction(Intent.ACTION_SCREEN_ON)
        mFilter.addAction(Intent.ACTION_SCREEN_OFF)
        mFilter.addAction(Intent.ACTION_USER_PRESENT)
        ContextCompat.registerReceiver(service, mMsgReceive, mFilter, Utils.receiverFlags())

        try {
            currentConfig = config
            currentGuid = guid
            var tunFd = vpnInterface?.fd ?: 0
            val dialerAddr = browserDialerAddressFor(config)
            if (planned.runsHev) {
                tunFd = 0
            }

            NotificationManager.showNotification(currentConfig)
            CoreNativeManager.reconcileBrowserDialer(dialerAddr)
            if (!startRynetOrFallBack(service, guid, result.content, vpnInterface)) {
                if (planned.engine == CoreEngine.Kind.RYNET) {
                    val fallback = XrayTunnel.plan(CoreEngine.Kind.XRAY)
                    val xray = CoreConfigManager.getV2rayConfigForCore(service, guid, fallback)
                    check(xray.status) { xray.errorMessage }
                    tunnel = fallback
                    val control = serviceControl?.get() ?: error("Core failed to start")
                    if (service is VpnService) tunFd = control.prepareCoreReload(true)
                    if (tunFd < 0) error("Core failed to start")
                    coreController.startLoop(xray.content, tunFd)
                    if (service is VpnService) control.onCoreReloaded(true)
                } else {
                    coreController.startLoop(result.content, tunFd)
                }
            }

            if (!coreRunning()) {
                error("Core failed to start")
            }

            startBrowserDialer(service, config, dialerAddr)

            // Before the UI hears of it: the settings' core line reads it on that message.
            publishRunningCore()
            publishWidgetSession(service, guid, config.remarks)
            MessageUtil.sendMsg2UI(service, AppConfig.MSG_STATE_START_SUCCESS, "")
            // Raised here rather than in MainViewModel's receiver, which only exists while the app is
            // on screen: connecting from the tile, the widget or a shortcut used to confirm nothing at
            // all. Posted to the main looper because this runs on whichever thread brought the core up.
            //
            // Held back mid-search: a fingerprint search reconnects once per candidate, and announcing
            // success at each attempt would flash the toast several times before anything works. The
            // search raises it itself once it settles.
            if (!FingerprintProbe.isSearching(config)) {
                Handler(Looper.getMainLooper()).post { service.toast(R.string.toast_services_success) }
            }
            verifyFingerprintIfNeeded(service, guid, config)
            coreStartedAt = SystemClock.elapsedRealtime()
            screenOffElapsedMs = if (service.getSystemService(PowerManager::class.java)?.isInteractive == false) {
                SystemClock.elapsedRealtime()
            } else {
                0L
            }
            watchdogConsecutiveFailures = 0
            watchdogLastRestartElapsedMs = 0L
            // What an in-app update reads to know a connection is up to bring back (AppUpdateManager).
            MmkvManager.encodeSettings(AppConfig.PREF_CORE_ACTIVE, true)
            ConnectionTimer.resetStarted()
            NotificationManager.startSpeedNotification()
            ConnectionLogRecorder.start(service)
            SessionLogRecorder.start(service, guid, config, attemptStartedAt)
            LogUtil.i(AppConfig.TAG, "StartCore-Manager: Core started successfully")
        } catch (e: Exception) {
            runCatching { service.unregisterReceiver(mMsgReceive) }
            throw e
        }
    }

    /** Tell the UI which core really runs (AppConfig.PREF_CORE_ENGINE_RUNNING). */
    private fun publishRunningCore() {
        val running = if (RynetCore.isRunning) AppConfig.CORE_ENGINE_RYNET else AppConfig.CORE_ENGINE_XRAY
        MmkvManager.encodeSettings(AppConfig.PREF_CORE_ENGINE_RUNNING, "$running:${android.os.Process.myPid()}")
    }

    private fun publishWidgetSession(context: Context, guid: String, remarks: String) {
        widgetSession = WidgetSession(guid, remarks, widgetSession?.elapsedBase ?: SystemClock.elapsedRealtime())
        WidgetProvider.refresh(context)
    }

    /** Where the browser dialer of this profile listens, or "" when it uses none. */
    private fun browserDialerAddressFor(config: ProfileItem): String =
        if (config.browserDialerMode.isNullOrEmpty()) "" else "127.0.0.1:${Utils.findRandomFreePort()}"

    /**
     * Start ryNet, if it was planned for this connection and can run [content].
     *
     * @return true once ryNet runs. False leaves the start to Xray: [engine] is then still RYNET
     *   when the interface was built for ryNet and has to be rebuilt for Xray first.
     */
    private fun startRynetOrFallBack(
        service: Service,
        guid: String,
        content: String,
        vpnInterface: ParcelFileDescriptor?,
    ): Boolean {
        if (engine != CoreEngine.Kind.RYNET) return false
        // Outside VPN mode nothing was built for ryNet yet: a fallback is a plain Xray start.
        CoreEngine.configReason()?.let {
            LogUtil.w(AppConfig.TAG, "Core: Xray for '${currentConfig?.remarks}': $it")
            return false
        }
        val tunFd = rynetTunFor(service, vpnInterface?.fd)
        if (tunFd == null) {
            LogUtil.w(AppConfig.TAG, "Core: no tun for ryNet, using Xray")
            return false
        }
        val reason = RynetCore.unsupportedReason(content) ?: try {
            RynetCore.start(service, content, tunFd)
            return true
        } catch (e: Exception) {
            e.message?.takeUnless { it.isBlank() } ?: e.javaClass.simpleName
        }
        CoreEngine.reject(guid, reason)
        return false
    }

    /**
     * What ryNet runs on under [service]: the VPN's interface ([vpnTunFd]), root mode's own tun,
     * [RynetCore.NO_TUN] for proxy-only mode's local proxy; null when there is none to be had.
     */
    private fun rynetTunFor(service: Service, vpnTunFd: Int?): Int? = when (service) {
        is VpnService -> vpnTunFd?.takeIf { it > 0 }
        is CoreRootService -> service.rynetTunFd().takeIf { it > 0 }
        is CoreProxyOnlyService -> RynetCore.NO_TUN
        else -> null
    }

    /** Replace whatever browser dialer is running with the one [config] asks for. Main thread: WebView. */
    private fun startBrowserDialer(service: Service, config: ProfileItem, dialerAddr: String) {
        browserDialer?.stop()
        browserDialer = null
        if (config.browserDialerMode == "OkHttp") {
            browserDialer = DialerNativeService().also { it.start(service, dialerAddr) }
        } else if (config.browserDialerMode == "WebView") {
            browserDialer = DialerWebviewService().also { it.start(service, dialerAddr) }
        }
    }

    /**
     * Let a stop that is still under way finish before starting again.
     *
     * The core is stopped off the main thread and counts as running until that returns, so a start
     * close behind a stop — a restart from the app, the system bringing a sticky service back —
     * found "Core already running", gave up, and the service took itself down with it.
     */
    private fun awaitPendingStop() {
        val job = stopJob ?: return
        if (!job.isActive) return
        LogUtil.i(AppConfig.TAG, "StartCore-Manager: waiting for the previous core to stop")
        runBlocking { withTimeoutOrNull(PENDING_STOP_WAIT_MS) { job.join() } }
    }

    /**
     * Stops the V2Ray core service.
     * Unregisters broadcast receivers, stops notifications, and shuts down plugins.
     * @return True if the core was stopped successfully, false otherwise.
     */
    fun stopCoreLoop(): Boolean {
        val service = getService() ?: return false

        watchdogJob?.cancel()
        watchdogJob = null
        fingerprintJob?.cancel()
        fingerprintJob = null
        screenOffElapsedMs = 0L
        watchdogConsecutiveFailures = 0
        watchdogLastRestartElapsedMs = 0L

        synchronized(coreLock) {
            stopGeneration++
            if (coreRunning()) {
                stopJob = CoroutineScope(Dispatchers.IO).launch {
                    try {
                        stopCores()
                    } catch (e: Exception) {
                        LogUtil.e(AppConfig.TAG, "StartCore-Manager: Failed to stop V2Ray loop", e)
                    }
                }
            }
        }

        // Close existing browser dialer
        CoreNativeManager.reconcileBrowserDialer("")
        if (browserDialer != null) {
            browserDialer!!.stop()
            browserDialer = null
        }

        MmkvManager.encodeSettings(AppConfig.PREF_CORE_ENGINE_RUNNING, "")
        widgetSession = null
        WidgetProvider.refresh(service)
        MessageUtil.sendMsg2UI(service, AppConfig.MSG_STATE_STOP_SUCCESS, "")
        MmkvManager.encodeSettings(AppConfig.PREF_CORE_ACTIVE, false)
        ConnectionTimer.markStopped()
        NotificationManager.cancelNotification()
        ConnectionLogRecorder.stop()
        SessionLogRecorder.stop()

        try {
            service.unregisterReceiver(mMsgReceive)
        } catch (e: Exception) {
            LogUtil.e(AppConfig.TAG, "StartCore-Manager: Failed to unregister receiver", e)
        }

        return true
    }

    /**
     * Queries and resets all outbound traffic counters in one core call.
     * Go side format: tag,direction,value;tag,direction,value;
     */
    fun queryAllOutboundTrafficStats(): List<OutboundTrafficStat> {
        if (RynetCore.isRunning) return RynetCore.queryTrafficStats()
        val payload = coreController.queryAllOutboundTrafficStats()
        if (payload.isBlank()) return emptyList()

        val result = ArrayList<OutboundTrafficStat>()

        payload.split(';').forEach { entry ->
            if (entry.isBlank()) return@forEach

            val parts = entry.split(',', limit = 3)
            if (parts.size != 3) return@forEach

            val value = parts[2].toLongOrNull() ?: return@forEach

            result.add(
                OutboundTrafficStat(
                    tag = parts[0],
                    direction = parts[1],
                    value = value,
                )
            )
        }
//        LogUtil.d(AppConfig.TAG, "Queried outbound traffic stats: $result")
        return result
    }

    /**
     * Measures the connection delay for the current V2Ray configuration.
     * Tests with primary URL first, then falls back to alternative URL if needed.
     * Also fetches remote IP information if the delay test was successful.
     */
    /**
     * Check that traffic actually leaves through this server, and if it does not, look for a uTLS
     * fingerprint that works.
     *
     * The check is the same delay probe the UI uses — a real request through the running core —
     * because a tunnel comes up and reports itself connected whether or not the handshake to the
     * server succeeded. That distinction is the whole point: a blocked fingerprint fails here and
     * nowhere else.
     *
     * A failure hands off to [FingerprintProbe], which either names the next candidate or has
     * already restored the original and given up. Nothing here loops on its own: each attempt ends
     * by asking the service to restart, which comes back through this same function once, and the
     * candidate list is finite.
     */
    private fun verifyFingerprintIfNeeded(service: Service, guid: String, profile: ProfileItem) {
        // What the config pins on its own, independent of any override already in place — read
        // once and reused below, since it is what a fresh search has to be seeded with. For a raw
        // provider config the value has to be found inside the JSON itself; the profile's own
        // fingerPrint field is never populated for one (nothing parses it out at import), so
        // reading that instead would look like the config pins nothing at all.
        val builtInFingerprint = if (profile.configType == EConfigType.CUSTOM) {
            MmkvManager.decodeServerRaw(guid)
                ?.let { JsonUtil.parseString(it) }
                ?.let { CoreRawFingerprintPatcher.currentFingerprint(it) }
        } else {
            profile.fingerPrint
        }
        if (!FingerprintProbe.appliesTo(profile, builtInFingerprint)) return

        val gen = stopGeneration
        synchronized(this) {
            fingerprintJob?.cancel()
            fingerprintJob = CoroutineScope(Dispatchers.IO).launch {
                // Long enough for the core to have finished coming up; the probe would otherwise race
                // the very startup it is meant to be judging.
                delay(FINGERPRINT_PROBE_DELAY_MS)
                if (!shouldApplyFingerprintProbeResult(coreRunning(), gen, stopGeneration, guid, currentGuid)) return@launch

                val reachable = runCatching {
                    measureDelay(SettingsManager.getDelayTestUrl())
                }.getOrDefault(-1L) >= 0

                if (!shouldApplyFingerprintProbeResult(coreRunning(), gen, stopGeneration, guid, currentGuid)) return@launch

                if (reachable) {
                    val wasSearching = FingerprintProbe.isSearching(profile)
                    FingerprintProbe.succeeded(profile)
                    if (wasSearching) {
                        Handler(Looper.getMainLooper()).post { service.toast(R.string.toast_services_success) }
                    }
                    return@launch
                }

                // A fingerprint can only be blamed when the network itself works. Without that check a
                // start in a dead zone (a train between stations) walked through every candidate, each
                // one a reconnect, and settled on whichever happened to be tried when signal returned.
                if (!hasValidatedNetwork(service)) {
                    LogUtil.i(AppConfig.TAG, "Fingerprint search: no working network, not judging '${profile.remarks}'")
                    return@launch
                }

                val next = FingerprintProbe.nextCandidate(profile, builtInFingerprint) ?: return@launch
                FingerprintManager.setOverride(profile, next)
                requestRestart("fingerprint search", refresh = false)
            }
        }
    }

    /**
     * Make sure the tunnel still carries traffic after an event that tends to have killed it
     * silently — the screen coming back on after a long sleep, or the default network changing
     * underneath the VPN — and bring the core back if it does not.
     *
     * Nothing gets unloaded during sleep: the core is a thread in the same process that owns the
     * tun, and the VPN icon staying up is proof that process is alive. What dies is state on the
     * far side — a carrier NAT drops idle mappings, the server closes its end — while the client
     * keeps connections it believes are fine. Each layer notices eventually (TCP keepalive after
     * some seven minutes, an H2 ping after one), but the user is looking at a connected icon and
     * a dead page long before that, and a transport that pools one connection — gRPC, mux —
     * stalls outright until then.
     *
     * A probe costs one small request through the tunnel. A reload costs the open connections,
     * which by the time it runs were dead anyway.
     */
    fun checkTunnelHealth(reason: String) {
        if (!MmkvManager.decodeSettingsBool(AppConfig.PREF_TUNNEL_WATCHDOG, true)) return
        if (!coreRunning()) return
        val service = getService() ?: return
        val profile = currentConfig ?: return
        // The search reconnects on its own and judges each attempt itself.
        if (FingerprintProbe.isSearching(profile)) return
        if (isWithinWatchdogGrace(coreStartedAt, SystemClock.elapsedRealtime(), WATCHDOG_GRACE_MS)) return

        if (reason == "network changed") {
            watchdogConsecutiveFailures = 0
            watchdogLastRestartElapsedMs = 0L
        }

        synchronized(this) {
            if (watchdogJob?.isActive == true) return
            watchdogJob = CoroutineScope(Dispatchers.IO).launch {
                delay(WATCHDOG_PROBE_DELAY_MS)
                if (!coreRunning()) return@launch
                if (!hasUsableNetwork(service)) {
                    LogUtil.i(AppConfig.TAG, "Watchdog: no network after $reason, nothing to judge")
                    return@launch
                }
                if (probeTunnel()) {
                    watchdogConsecutiveFailures = 0
                    watchdogLastRestartElapsedMs = 0L
                    return@launch
                }

                // Once more, on the other URL, before deciding: the first attempt may have hit
                // the tail of the wake-up rather than a dead tunnel.
                delay(WATCHDOG_RETRY_DELAY_MS)
                if (!coreRunning() || !hasUsableNetwork(service)) return@launch
                if (probeTunnel(second = true)) {
                    watchdogConsecutiveFailures = 0
                    watchdogLastRestartElapsedMs = 0L
                    return@launch
                }

                val failures = ++watchdogConsecutiveFailures
                val now = SystemClock.elapsedRealtime()
                if (!TunnelWatchdogPolicy.isAllowedByBackoff(failures, watchdogLastRestartElapsedMs, now)) {
                    LogUtil.i(AppConfig.TAG, "Watchdog: skipping restart after $reason due to backoff (failures=$failures)")
                    return@launch
                }

                if (MmkvManager.decodeSettingsBool(AppConfig.PREF_TUNNEL_WATCHDOG_FAILOVER, false)) {
                    val allProfiles = MmkvManager.decodeAllServerList().mapNotNull { g ->
                        MmkvManager.decodeServerConfig(g)?.let { g to it }
                    }
                    val candidates = TunnelWatchdogPolicy.selectFailoverCandidates(
                        currentGuid = currentGuid.orEmpty(),
                        currentSubId = profile.subscriptionId,
                        favoriteKeys = FavoritesManager.all(),
                        profiles = allProfiles,
                    )
                    val reachable = candidates.firstOrNull { (_, cand) ->
                        val port = cand.serverPort?.toIntOrNull() ?: -1
                        SpeedtestManager.socketConnectTime(cand.server.orEmpty(), port, 1500) >= 0
                    }
                    if (reachable != null) {
                        val (candGuid, cand) = reachable
                        LogUtil.w(AppConfig.TAG, "Watchdog: failing over to '${cand.remarks}' after $reason")
                        MmkvManager.setSelectServer(candGuid)
                        watchdogLastRestartElapsedMs = now
                        watchdogConsecutiveFailures = 0
                        requestRestart("watchdog failover to ${cand.remarks}", refresh = false)
                        return@launch
                    }
                }

                watchdogLastRestartElapsedMs = now
                LogUtil.w(AppConfig.TAG, "Watchdog: tunnel carries no traffic after $reason, reloading core")
                requestRestart("watchdog after $reason", refresh = false)
            }
        }
    }

    /**
     * Whether there is a network the tunnel could possibly work over. This process is excluded
     * from its own VPN, so its active network is the physical one — absent while the radio is
     * still waking, when a failed probe would say nothing about the tunnel.
     */
    private fun hasUsableNetwork(context: Context): Boolean {
        val cm = context.getSystemService(ConnectivityManager::class.java) ?: return true
        val network = cm.activeNetwork ?: return false
        val caps = cm.getNetworkCapabilities(network) ?: return false
        return caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
    }

    /**
     * Whether the physical network has passed the system's own connectivity check. Stricter than
     * [hasUsableNetwork]: a mobile network in a dead zone stays connected, and only the check
     * notices that nothing goes through it.
     */
    private fun hasValidatedNetwork(context: Context): Boolean {
        val cm = context.getSystemService(ConnectivityManager::class.java) ?: return true
        val network = cm.activeNetwork ?: return false
        val caps = cm.getNetworkCapabilities(network) ?: return false
        return caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
    }

    private fun probeTunnel(second: Boolean = false): Boolean =
        runCatching { measureDelay(SettingsManager.getDelayTestUrl(second)) }
            .getOrDefault(-1L) >= 0

    /** The service the selected run mode needs: root, VPN or local proxy only. */
    private fun serviceClassForCurrentMode(): Class<out Service> = when {
        SettingsManager.isRootMode() -> CoreRootService::class.java
        SettingsManager.isVpnMode() -> CoreVpnService::class.java
        else -> CoreProxyOnlyService::class.java
    }

    /**
     * Rebuild the connection from the current settings without taking it down.
     *
     * Everything that used to restart by stopping the service and starting it again half a second
     * later comes through here instead: the watchdog, network changes the config depends on, the
     * fingerprint search, and the app or the notification asking for a restart. That old way lost
     * the connection outright. In root and proxy mode the stop only asked the system to end the
     * service, so the start half a second later still found the core running, skipped, and the
     * teardown arrived after it; in VPN mode the start lost whenever the core took longer than
     * that to stop. Both happened most where the watchdog fires most: on a train, with the network
     * coming and going.
     *
     * Requests in a burst (a network flapping) are served by one restart.
     *
     * @param refresh the user changed something: rebuild what the service derived from settings
     *   too (the VPN interface, root rules), and move to another service if the run mode changed.
     *   Without it only the core is replaced and everything else stays as it is.
     */
    fun requestRestart(reason: String, refresh: Boolean) {
        synchronized(restartLock) {
            if (refresh) restartRefresh = true
            if (restartScheduled) {
                LogUtil.i(AppConfig.TAG, "Restart: '$reason' joins the restart already scheduled")
                return
            }
            restartScheduled = true
        }
        restartExecutor.execute {
            Thread.sleep(RESTART_COALESCE_MS)
            val doRefresh = synchronized(restartLock) {
                restartScheduled = false
                restartRefresh.also { restartRefresh = false }
            }
            try {
                restartNow(reason, doRefresh)
            } catch (e: Exception) {
                LogUtil.e(AppConfig.TAG, "Restart ($reason) failed", e)
            }
        }
    }

    private fun restartNow(reason: String, refresh: Boolean) {
        val control = serviceControl?.get() ?: return
        val generation = stopGeneration
        if (stopJob?.isActive == true || !coreRunning()) {
            LogUtil.i(AppConfig.TAG, "Restart ($reason): the core is not running, nothing to restart")
            return
        }
        LogUtil.i(AppConfig.TAG, "Restart ($reason), refresh=$refresh")
        if (refresh) {
            // The app process may just have written the selection or a setting.
            MmkvManager.syncFromOtherProcesses()
            if (serviceClassForCurrentMode() != control.getService().javaClass) {
                switchService(control, reason)
                return
            }
        }
        reloadInPlace(control, reason, refresh, generation)
    }

    /**
     * Replace the core under a service that keeps running. The interface, the root rules, the
     * notification and the session stay; only connections through the core are cut, which by the
     * time the watchdog asks for this were dead anyway.
     */
    private fun reloadInPlace(control: ServiceControl, reason: String, refresh: Boolean, generation: Int) {
        val service = control.getService()
        val attemptStartedAt = System.currentTimeMillis()
        val (guid, config) = resolveSelectedProfile() ?: run {
            LogUtil.e(AppConfig.TAG, "Restart ($reason): the selected profile is gone, keeping the running core")
            return
        }
        // Rebuilt rather than reused: settings may have changed, and this is also what re-resolves
        // the server's address, which is pinned into the config at build time and may itself be
        // what went stale.
        var planned = XrayTunnel.plan(CoreEngine.plan(guid, config))
        var result = CoreConfigManager.getV2rayConfigForCore(service, guid, planned)
        if (!result.status) {
            LogUtil.e(AppConfig.TAG, "Restart ($reason): config rebuild failed, keeping the running core: ${result.errorMessage}")
            if (refresh) {
                val message = result.errorMessage.ifBlank { service.getString(R.string.toast_services_failure) }
                mainHandler.post { service.toastError(message) }
            }
            return
        }
        LogUtil.d(AppConfig.TAG, "Core config rebuilt: engine=${planned.engine}, bytes=${result.content.length}")
        if (generation != stopGeneration) return
        if (refresh && result.notice.isNotEmpty()) mainHandler.post { service.toast(result.notice) }

        // The core can change with the server or the settings, and the interface goes with it.
        var next = planned.engine
        if (next == CoreEngine.Kind.RYNET) {
            RynetCore.unsupportedReason(result.content)?.let {
                CoreEngine.reject(guid, it)
                next = CoreEngine.Kind.XRAY
            }
        }
        if (next == CoreEngine.Kind.RYNET) {
            CoreEngine.configReason()?.let {
                LogUtil.w(AppConfig.TAG, "Core: Xray for '${config.remarks}': $it")
                next = CoreEngine.Kind.XRAY
            }
        }
        if (next != engine) LogUtil.i(AppConfig.TAG, "Restart ($reason): core $engine -> $next")
        if (next != planned.engine) {
            planned = XrayTunnel.plan(next)
            result = CoreConfigManager.getV2rayConfigForCore(service, guid, planned)
            if (!result.status) {
                LogUtil.e(AppConfig.TAG, "Restart ($reason): Xray config rebuild failed: ${result.errorMessage}")
                return
            }
        }
        val dialerAddr = browserDialerAddressFor(config)
        var rebuilt = refresh || next != engine || planned.runsHev != runsHev()
        val previousTunnel = tunnel
        tunnel = planned
        var tunFd = control.prepareCoreReload(rebuilt)
        if (tunFd == ServiceControl.RELOAD_INTERFACE_FAILED) {
            synchronized(coreLock) {
                if (generation == stopGeneration && tunnel === planned) tunnel = previousTunnel
            }
            LogUtil.w(AppConfig.TAG, "Restart ($reason): VPN interface rebuild failed, keeping the running core")
            return
        }
        if (tunFd == ServiceControl.RELOAD_INTERFACE_BROKEN) {
            failCoreReload(control, service, reason, service.getString(R.string.toast_services_failure), generation)
            return
        }
        if (tunFd < 0) {
            LogUtil.i(AppConfig.TAG, "Restart ($reason): the service is stopping, nothing to reload")
            return
        }
        var error = if (canHotReconfigureRynet(previousTunnel?.engine, next, rebuilt, RynetCore.isRunning)) {
            val hotError = reconfigureRynet(result.content, dialerAddr, generation)
            if (hotError != null && hotError != SWAP_ABORTED) {
                LogUtil.w(AppConfig.TAG, "Restart ($reason): ryNet hot reconfigure failed ($hotError), falling back to full restart")
                swapCore(result.content, tunFd, dialerAddr, generation, stopFirst = true)
            } else {
                hotError
            }
        } else {
            swapCore(result.content, tunFd, dialerAddr, generation, stopFirst = true)
        }
        if (error != null && error != SWAP_ABORTED && engine == CoreEngine.Kind.RYNET) {
            // ryNet would not take it: the same server on Xray, on an interface built for Xray.
            try {
                CoreEngine.reject(guid, error)
                planned = XrayTunnel.plan(CoreEngine.Kind.XRAY)
                result = CoreConfigManager.getV2rayConfigForCore(service, guid, planned)
                tunnel = planned
                rebuilt = true
                tunFd = control.prepareCoreReload(true)
            } catch (e: Exception) {
                LogUtil.e(AppConfig.TAG, "Restart ($reason): Xray fallback setup failed", e)
                failCoreReload(control, service, reason, service.getString(R.string.toast_services_failure), generation)
                return
            }
            if (tunFd == ServiceControl.RELOAD_INTERFACE_FAILED || tunFd == ServiceControl.RELOAD_INTERFACE_BROKEN) {
                error = service.getString(R.string.toast_services_failure)
            } else if (tunFd < 0) {
                LogUtil.i(AppConfig.TAG, "Restart ($reason): the service is stopping, nothing to reload")
                return
            } else {
                error = if (result.status) swapCore(result.content, tunFd, dialerAddr, generation, stopFirst = false)
                    else result.errorMessage.ifBlank { "Xray config rebuild failed" }
            }
        }
        if (tunFd >= 0 && result.status && error != null && error != SWAP_ABORTED) {
            LogUtil.w(AppConfig.TAG, "Restart ($reason): core did not come back ($error), trying once more")
            Thread.sleep(RESTART_RETRY_DELAY_MS)
            error = swapCore(result.content, tunFd, dialerAddr, generation, stopFirst = false)
        }
        if (error == SWAP_ABORTED || generation != stopGeneration) {
            LogUtil.i(AppConfig.TAG, "Restart ($reason): the service was stopped meanwhile")
            return
        }
        if (error != null) {
            failCoreReload(control, service, reason, error, generation)
            return
        }

        control.onCoreReloaded(rebuilt)
        publishRunningCore()
        // The connection log's switch reaches the core by a reload like any other setting; the
        // recorder has to follow it, as it does on a start.
        ConnectionLogRecorder.start(service)
        val serverChanged = guid != currentGuid
        currentGuid = guid
        currentConfig = config
        coreStartedAt = SystemClock.elapsedRealtime()
        // On the main thread, like the start and the stop these pieces otherwise only meet there.
        mainHandler.post {
            if (generation != stopGeneration) return@post
            publishWidgetSession(service, guid, config.remarks)
            startBrowserDialer(service, config, dialerAddr)
            NotificationManager.showNotification(config)
            if (serverChanged) {
                SessionLogRecorder.stop()
                SessionLogRecorder.start(service, guid, config, attemptStartedAt)
                ConnectionTimer.resetStarted()
            }
            if (refresh && !FingerprintProbe.isSearching(config)) {
                service.toast(R.string.toast_services_success)
            }
        }
        if (refresh) {
            MessageUtil.sendMsg2UI(service, AppConfig.MSG_STATE_START_SUCCESS, "")
        }
        verifyFingerprintIfNeeded(service, guid, config)
        LogUtil.i(AppConfig.TAG, "Restart ($reason): core reloaded in place for ${config.remarks}")
    }

    private fun failCoreReload(control: ServiceControl, service: Service, reason: String, error: String, generation: Int) {
        if (generation != stopGeneration) return
        // A tunnel without a working core must not keep reporting a connection.
        LogUtil.e(AppConfig.TAG, "Restart ($reason): core did not come back: $error")
        MessageUtil.sendMsg2UI(service, AppConfig.MSG_STATE_START_FAILURE, error)
        mainHandler.post { if (generation == stopGeneration) control.stopService() }
    }

    private const val SWAP_ABORTED = "aborted"

    private fun reconfigureRynet(content: String, dialerAddr: String, generation: Int): String? {
        synchronized(coreLock) {
            if (generation != stopGeneration) return SWAP_ABORTED
            if (!RynetCore.isRunning) return "ryNet is not running"
            return try {
                CoreNativeManager.reconcileBrowserDialer(dialerAddr)
                val service = serviceControl?.get()?.getService() ?: return "no service"
                RynetCore.reconfigure(service, content)
                null
            } catch (e: Exception) {
                e.message?.takeUnless { it.isBlank() } ?: e.javaClass.simpleName
            }
        }
    }

    /**
     * Stop the running core and start one on [content], under [coreLock] so that a stop arriving
     * meanwhile either comes first — and this does nothing — or comes after and stops the new one.
     *
     * @return null once the new core runs, [SWAP_ABORTED] if the service was stopped before the
     *   swap began, or why the start failed.
     */
    private fun swapCore(content: String, tunFd: Int, dialerAddr: String, generation: Int, stopFirst: Boolean): String? {
        if (generation != stopGeneration) return SWAP_ABORTED
        var preResolvedService: Service? = null
        var preResolvedRynetFd: Int? = null
        if (engine == CoreEngine.Kind.RYNET) {
            val service = serviceControl?.get()?.getService() ?: return "no service"
            preResolvedService = service
            preResolvedRynetFd = rynetTunFor(service, tunFd) ?: return "no tun for ryNet"
        }
        synchronized(coreLock) {
            if (generation != stopGeneration) return SWAP_ABORTED
            if (stopFirst) {
                try {
                    stopCores()
                } catch (e: Exception) {
                    LogUtil.e(AppConfig.TAG, "Restart: stopping the old core failed", e)
                }
            }
            return try {
                CoreNativeManager.reconcileBrowserDialer(dialerAddr)
                if (engine == CoreEngine.Kind.RYNET) {
                    val service = preResolvedService ?: return "no service"
                    val fd = preResolvedRynetFd ?: return "no tun for ryNet"
                    RynetCore.start(service, content, fd)
                    null
                } else {
                    coreController.startLoop(content, tunFd)
                    if (coreController.isRunning) null else "Core failed to start"
                }
            } catch (e: Exception) {
                e.message?.takeUnless { it.isBlank() } ?: e.javaClass.simpleName
            }
        }
    }

    /**
     * The run mode changed under a running connection (VPN, root, proxy only): each is its own
     * service, so the current one is stopped for real, its core waited out, and the new one
     * started. The app is on screen when the mode is changed, which is what lets a background
     * process start a foreground service on Android 12 and later.
     */
    private fun switchService(control: ServiceControl, reason: String) {
        val context = control.getService().applicationContext
        LogUtil.i(AppConfig.TAG, "Restart ($reason): run mode changed, switching services")
        val stopped = CountDownLatch(1)
        mainHandler.post {
            try {
                control.stopService()
            } finally {
                stopped.countDown()
            }
        }
        stopped.await(PENDING_STOP_WAIT_MS * 2, TimeUnit.MILLISECONDS)
        val deadline = SystemClock.elapsedRealtime() + PENDING_STOP_WAIT_MS
        while ((coreRunning() || stopJob?.isActive == true) && SystemClock.elapsedRealtime() < deadline) {
            Thread.sleep(50)
        }
        // Probed here rather than on the main thread inside the start: the first su of this
        // process can wait on the root manager's prompt.
        if (SettingsManager.isRootMode()) RootManager.isRootAvailable()
        mainHandler.post { startVService(context) }
    }

    private fun measureV2rayDelay() {
        if (coreRunning() == false) {
            return
        }

        CoroutineScope(Dispatchers.IO).launch {
            val service = getService() ?: return@launch
            var time = -1L
            var errorStr = ""

            try {
                time = measureDelay(SettingsManager.getDelayTestUrl())
            } catch (e: Exception) {
                LogUtil.e(AppConfig.TAG, "StartCore-Manager: Failed to measure delay", e)
                errorStr = e.message?.substringAfter("\":") ?: "empty message"
            }
            if (time == -1L) {
                try {
                    time = measureDelay(SettingsManager.getDelayTestUrl(true))
                } catch (e: Exception) {
                    LogUtil.e(AppConfig.TAG, "StartCore-Manager: Failed to measure delay", e)
                    errorStr = e.message?.substringAfter("\":") ?: "empty message"
                }
            }

            val result = if (time >= 0) {
                service.getString(R.string.connection_test_available, time)
            } else {
                service.getString(R.string.connection_test_error, errorStr)
            }
            MessageUtil.sendMsg2UI(service, AppConfig.MSG_MEASURE_DELAY_SUCCESS, result)

            // Only fetch IP info if the delay test was successful
            if (time >= 0) {
                SpeedtestManager.getRemoteIPInfo()?.let { ip ->
                    MessageUtil.sendMsg2UI(service, AppConfig.MSG_MEASURE_DELAY_SUCCESS, "$result\n$ip")
                }
            }
        }
    }

    /**
     * Gets the current service instance.
     * @return The current service instance, or null if not available.
     */
    private fun getService(): Service? {
        return serviceControl?.get()?.getService()
    }

    /**
     * Core callback handler implementation for handling V2Ray core events.
     * Handles startup, shutdown, socket protection, and status emission.
     */
    private class CoreCallback : CoreCallbackHandler {
        /**
         * Called when V2Ray core starts up.
         * @return 0 for success, any other value for failure.
         */
        override fun startup(): Long {
            return 0
        }

        /**
         * Called when V2Ray core shuts down.
         * @return 0 for success, any other value for failure.
         */
        override fun shutdown(): Long {
            val serviceControl = serviceControl?.get() ?: return -1
            return try {
                serviceControl.stopService()
                0
            } catch (e: Exception) {
                LogUtil.e(AppConfig.TAG, "StartCore-Manager: Failed to stop service", e)
                -1
            }
        }

        /**
         * Called when V2Ray core emits status information.
         * @param l Status code.
         * @param s Status message.
         * @return Always returns 0.
         */
        override fun onEmitStatus(l: Long, s: String?): Long {
            return 0
        }
    }

    /**
     * Process finder implementation for Xray core.
     * Uses ConnectivityManager to find the owning UID of a connection based on network parameters.
     */
    private class XrayProcessFinder(context: Context) : ProcessFinder {
        private val cm: ConnectivityManager? = context.getSystemService(ConnectivityManager::class.java)

        override fun findProcessByConnection(
            network: String,
            srcIP: String,
            srcPort: Long,
            destIP: String,
            destPort: Long,
            domain: String,
            localPort: Long,
        ): Long {
            // Root mode: Android names a connection's owner only to the active VPN app, so the
            // firewall redirects the TCP it must attribute to a port per app instead.
            if (RootFirewall.active) {
                val uid = RootFirewall.uidForLocalPort(localPort.toInt()) ?: return -1L
                ConnectionLogRecorder.offer(
                    network = network,
                    srcPort = srcPort.toInt(),
                    destIp = destIP,
                    destPort = destPort.toInt(),
                    uid = uid,
                    domain = domain,
                )
                return uid.toLong()
            }
            if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) return -1L
            if (cm == null) return -1L
            val proto = when (network) {
                "tcp" -> OsConstants.IPPROTO_TCP
                "udp" -> OsConstants.IPPROTO_UDP
                else -> return -1L
            }

            if (destIP.isBlank() || destPort == 0L) {
                LogUtil.d(AppConfig.TAG, "ProcessFinder: Find $network connection from $srcIP:$srcPort to :$destPort, (no dest)")
                return -1L
            }

            return try {
                val uid = cm.getConnectionOwnerUid(
                    proto,
                    InetSocketAddress(srcIP, srcPort.toInt()),
                    InetSocketAddress(destIP, destPort.toInt())
                )
                // Hot path: one trySend max. UDP is not journalled by the TCP-only sentinel, but
                // blocked-app process rules still invoke this for udp — keep offer cheap.
                ConnectionLogRecorder.offer(
                    network = network,
                    srcPort = srcPort.toInt(),
                    destIp = destIP,
                    destPort = destPort.toInt(),
                    uid = uid,
                    domain = domain,
                )
                LogUtil.d(
                    AppConfig.TAG,
                    "ProcessFinder: Find $network connection from $srcIP:$srcPort to $destIP:$destPort" +
                        (if (domain.isNotBlank()) " domain=$domain" else "") +
                        ", uid=$uid",
                )
                uid.toLong()
            } catch (_: Exception) {
                -1L
            }
        }
    }

    private fun refreshRunningProfileAfterSubUpdate(service: Service, updatedSubId: String) {
        if (!coreRunning()) return
        MmkvManager.syncFromOtherProcesses()
        if (updatedSubId.isNotEmpty() && currentConfig?.subscriptionId != updatedSubId) return
        val newGuid = MmkvManager.getSelectServer() ?: return
        val newProfile = MmkvManager.decodeServerConfig(newGuid) ?: return
        if (updatedSubId.isNotEmpty() && newProfile.subscriptionId != updatedSubId) return
        currentGuid = newGuid
        currentConfig = newProfile
        NotificationManager.updateServerTitle(newProfile)
        publishWidgetSession(service, newGuid, newProfile.remarks)
    }

    /**
     * Broadcast receiver for handling messages sent to the service.
     * Handles registration, service control, and screen events.
     */
    private class ReceiveMessageHandler : BroadcastReceiver() {
        /**
         * Handles received broadcast messages.
         * Processes service control messages and screen state changes.
         * @param ctx The context in which the receiver is running.
         * @param intent The intent being received.
         */
        override fun onReceive(ctx: Context?, intent: Intent?) {
            val serviceControl = serviceControl?.get() ?: return
            when (intent?.getIntExtra("key", 0)) {
                AppConfig.MSG_REGISTER_CLIENT -> {
                    if (coreRunning()) {
                        MessageUtil.sendMsg2UI(serviceControl.getService(), AppConfig.MSG_STATE_RUNNING, "")
                    } else {
                        MessageUtil.sendMsg2UI(serviceControl.getService(), AppConfig.MSG_STATE_NOT_RUNNING, "")
                    }
                }

                AppConfig.MSG_UNREGISTER_CLIENT -> {
                    // nothing to do
                }

                AppConfig.MSG_STATE_START -> {
                    // nothing to do
                }

                AppConfig.MSG_STATE_STOP -> {
                    LogUtil.i(AppConfig.TAG, "StartCore-Manager: Stop service")
                    serviceControl.stopService()
                }

                AppConfig.MSG_STATE_RESTART -> {
                    // The app after a settings change, or the notification's restart action.
                    LogUtil.i(AppConfig.TAG, "StartCore-Manager: Restart service")
                    requestRestart("requested", refresh = true)
                }

                AppConfig.MSG_MEASURE_DELAY -> {
                    measureV2rayDelay()
                }

                AppConfig.MSG_SUBSCRIPTION_UPDATED -> {
                    refreshRunningProfileAfterSubUpdate(
                        serviceControl.getService(),
                        intent.getStringExtra("content").orEmpty(),
                    )
                }
            }

            when (intent?.action) {
                Intent.ACTION_SCREEN_OFF -> {
                    LogUtil.i(AppConfig.TAG, "StartCore-Manager: Screen off")
                    screenOffElapsedMs = SystemClock.elapsedRealtime()
                    NotificationManager.stopSpeedNotification()
                    RynetCore.setQuiet(true)
                    SessionLogRecorder.onScreenOff()
                    ConnectionLogRecorder.setQuiet(true)
                }

                Intent.ACTION_SCREEN_ON -> {
                    LogUtil.i(AppConfig.TAG, "StartCore-Manager: Screen on")
                    ConnectionLogRecorder.setQuiet(false)
                    NotificationManager.startSpeedNotification()
                    RynetCore.setQuiet(false)
                    val offAt = screenOffElapsedMs
                    screenOffElapsedMs = 0L
                    if (shouldProbeOnScreenOn(offAt, SystemClock.elapsedRealtime())) {
                        checkTunnelHealth("screen on")
                    }
                }
            }
        }
    }
}

internal const val WATCHDOG_MIN_SCREEN_OFF_MS = 3 * 60_000L

internal fun shouldProbeOnScreenOn(
    screenOffAtMs: Long,
    nowElapsedMs: Long,
    minOffMs: Long = WATCHDOG_MIN_SCREEN_OFF_MS,
): Boolean = screenOffAtMs > 0L && nowElapsedMs - screenOffAtMs >= minOffMs

internal fun shouldApplyFingerprintProbeResult(
    running: Boolean,
    expectedGen: Int,
    actualGen: Int,
    expectedGuid: String,
    actualGuid: String?,
): Boolean = running && expectedGen == actualGen && expectedGuid == actualGuid

internal fun isWithinWatchdogGrace(
    startedElapsedMs: Long,
    nowElapsedMs: Long,
    graceMs: Long,
): Boolean = startedElapsedMs > 0L && (nowElapsedMs - startedElapsedMs) in 0 until graceMs
