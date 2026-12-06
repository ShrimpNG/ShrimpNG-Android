package dev.yzewe.rynet.core

import android.app.Service

/**
 * JNI entry points of the ryNet core (librynet.so, built from third_party/rynet).
 *
 * The package and object name are fixed by the library: its exported symbols are
 * `Java_dev_yzewe_rynet_core_Native_*`, so this has to live exactly here. Only what ShrimpNG
 * calls is declared; the signatures follow ryNet's own Native.kt (GPL-3.0-or-later,
 * github.com/yzewe/ryNet).
 *
 * The service handed to [start] is called back by name: `protect(I)Z` (VpnService itself, or
 * com.v2ray.ang.service.RynetHostService), and, if present, `onServerFailing()V`,
 * `onKeepAlive(Z)V`, `onCoreExit(ILjava/lang/String;)V` and
 * `ownerPackage(ZLjava/lang/String;ILjava/lang/String;ILjava/lang/String;)Ljava/lang/String;`
 * (the last argument, the connection's host, comes from ShrimpNG's patch of the core).
 */
object Native {
    init {
        System.loadLibrary("rynet")
    }

    /** The core's own messages (errors it throws) in English rather than Russian. */
    external fun setEnglish(en: Boolean)

    /**
     * Starts the core on [tunFd], which it takes over and closes on [stop]. A negative fd runs it
     * as a local SOCKS5/HTTP proxy instead (options `proxyListen`, `proxyPort`, `proxyUser`,
     * `proxyPass`, `proxyUdp`; ShrimpNG's patch). [config] is an Xray JSON (or a whole
     * subscription) and [profile] the `remarks` of the entry to run.
     *
     * @return a handle for [stop]; throws IllegalStateException with the reason on failure.
     */
    external fun start(
        service: Service,
        tunFd: Int,
        config: String,
        profile: String,
        hosts: String,
        mtu: Int,
        geoDir: String,
        options: String,
    ): Long

    external fun stop(handle: Long)

    external fun reconfigure(
        service: Service,
        handle: Long,
        config: String,
        profile: String,
        hosts: String,
        geoDir: String,
        options: String,
    )

    /**
     * What the core makes of [text] (an Xray JSON, a subscription or links), without starting
     * anything: a JSON array with one object per profile — `remarks`, `supported`, `reason`.
     */
    external fun describe(text: String): String

    /** Tell the running core the underlying network changed, so it drops pooled connections. */
    external fun networkChanged(handle: Long, dns: String)

    /** The system's trusted CA certificates, DER; rustls has no store of its own on Android. */
    external fun setRoots(certs: Array<ByteArray>): Int

    /**
     * Measures the profiles named in [remarks] (a JSON array) of [config]; the result is a JSON
     * object of remarks to milliseconds, or to an error string.
     */
    external fun ping(
        service: Service?,
        config: String,
        remarks: String,
        mode: Int,
        parallel: Int,
        timeoutMs: Int,
        sink: PingSink?,
        pingUrl: String,
        tune: String,
    ): String

    external fun flushLog()

    external fun setQuiet(quiet: Boolean)
}

/** Progress callback of [Native.ping]; called by name from the core. */
fun interface PingSink {
    fun result(name: String, ms: Int, error: String?)
}
