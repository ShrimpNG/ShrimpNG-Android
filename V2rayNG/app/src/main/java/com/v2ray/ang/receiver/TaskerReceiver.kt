package com.v2ray.ang.receiver

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.text.TextUtils
import com.v2ray.ang.AppConfig
import com.v2ray.ang.core.CoreServiceManager
import com.v2ray.ang.handler.MmkvManager
import com.v2ray.ang.util.LogUtil

internal const val ACTION_TASKER_FIRE_SETTING = "com.twofortyfouram.locale.intent.action.FIRE_SETTING"

internal fun shouldHandleTaskerBroadcast(action: String?, enabled: Boolean): Boolean =
    enabled && action == ACTION_TASKER_FIRE_SETTING

class TaskerReceiver : BroadcastReceiver() {

    /**
     * This method is called when the BroadcastReceiver is receiving an Intent broadcast.
     * It retrieves the bundle from the intent and checks the switch and guid values.
     * Depending on the switch value, it starts or stops the V2Ray service.
     *
     * @param context The Context in which the receiver is running.
     * @param intent The Intent being received.
     */
    override fun onReceive(context: Context, intent: Intent?) {
        if (!shouldHandleTaskerBroadcast(intent?.action, MmkvManager.decodeSettingsBool(AppConfig.PREF_TASKER_ENABLED, false))) {
            return
        }
        try {
            val bundle = intent?.getBundleExtra(AppConfig.TASKER_EXTRA_BUNDLE)
            val switch = bundle?.getBoolean(AppConfig.TASKER_EXTRA_BUNDLE_SWITCH, false)
            val guid = bundle?.getString(AppConfig.TASKER_EXTRA_BUNDLE_GUID).orEmpty()

            if (switch == null || TextUtils.isEmpty(guid)) {
                return
            } else if (switch) {
                if (guid == AppConfig.TASKER_DEFAULT_GUID) {
                    CoreServiceManager.startVServiceFromToggle(context)
                } else {
                    CoreServiceManager.startVService(context, guid)
                }
            } else {
                CoreServiceManager.stopVService(context)
            }
        } catch (e: Exception) {
            LogUtil.e(AppConfig.TAG, "Error processing Tasker broadcast", e)
        }
    }
}
