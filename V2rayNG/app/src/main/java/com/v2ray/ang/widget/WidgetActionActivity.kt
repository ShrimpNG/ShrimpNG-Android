package com.v2ray.ang.widget

import android.appwidget.AppWidgetManager
import android.content.Intent
import android.net.VpnService
import android.os.Bundle
import androidx.activity.result.contract.ActivityResultContracts
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import com.v2ray.ang.R
import com.v2ray.ang.core.CoreServiceManager
import com.v2ray.ang.handler.AppIconManager
import com.v2ray.ang.handler.MmkvManager
import com.v2ray.ang.handler.SettingsManager
import com.v2ray.ang.receiver.WidgetProvider
import com.v2ray.ang.ui.BaseActivity
import com.v2ray.ang.ui.DecoyCalculatorActivity

/** An explicit activity PendingIntent keeps the user's tap and Android's consent in the same flow. */
class WidgetActionActivity : BaseActivity() {
    private val widgetId get() = intent.getIntExtra(AppWidgetManager.EXTRA_APPWIDGET_ID, AppWidgetManager.INVALID_APPWIDGET_ID)
    private var handled = false
    private val consent = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
        if (result.resultCode == RESULT_OK && !AppIconManager.current().isDisguise && validWidget() &&
            SettingsManager.isVpnMode() && VpnService.prepare(this) == null && WidgetProfiles.selected() != null
        ) {
            CoreServiceManager.startVServiceFromToggle(this)
        }
        finishWithRefresh()
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        handled = intent.action != CHOOSE && savedInstanceState?.getBoolean("handled") == true
    }

    override fun onSaveInstanceState(outState: Bundle) {
        outState.putBoolean("handled", handled)
        super.onSaveInstanceState(outState)
    }

    override fun onPostResume() {
        super.onPostResume()
        if (handled) return
        handled = true
        if (!validWidget()) return finish()
        WidgetProvider.cancelNameTap()
        if (AppIconManager.current().isDisguise || intent.action == OPEN) return openApp()
        when (intent.action) {
            START -> startFromWidget()
            STOP -> {
                // Use the presented action, not a fresh toggle, so two quick taps cannot reverse it.
                if (CoreServiceManager.isRunning() || CoreServiceManager.widgetSession != null) {
                    CoreServiceManager.stopVService(this)
                }
                finishWithRefresh()
            }
            PICK -> {
                val ref = intent.getStringExtra(EXTRA_PROFILE)
                WidgetProfiles.configured(widgetId).firstOrNull { it.saved.guid == ref }?.entry?.let(::select)
                finishWithRefresh()
            }
            CHOOSE -> showPicker()
            EDIT -> {
                openSettings()
                finish()
            }
            else -> finish()
        }
    }

    private fun validWidget(): Boolean =
        LauncherWidgets.supportsProvider(this, AppWidgetManager.getInstance(this)?.getAppWidgetInfo(widgetId)?.provider) ||
            (intent.action in listOf(OPEN, START, STOP) && ServerListWidgets.owns(this, widgetId))

    private fun startFromWidget() {
        val running = CoreServiceManager.isRunning() || CoreServiceManager.widgetSession != null
        val hasProfile = WidgetProfiles.selected() != null
        val permission = if (!running && hasProfile && SettingsManager.isVpnMode()) VpnService.prepare(this) else null
        when (widgetToggle(running, hasProfile, permission != null)) {
            WidgetToggle.STOP -> finishWithRefresh() // A cached Start action is a no-op if already running.
            WidgetToggle.OPEN_APP -> openApp()
            WidgetToggle.REQUEST_CONSENT -> consent.launch(checkNotNull(permission))
            WidgetToggle.START -> {
                CoreServiceManager.startVServiceFromToggle(this)
                finishWithRefresh()
            }
        }
    }

    private fun showPicker() {
        val entries = WidgetProfiles.configured(widgetId)
        val current = CoreServiceManager.widgetSession?.guid ?: MmkvManager.getSelectServer()
        val dialog = MaterialAlertDialogBuilder(this)
            .setTitle(R.string.widget_servers)
            .setNegativeButton(android.R.string.cancel, null)
            .setNeutralButton(R.string.widget_configure_list) { _, _ -> openSettings() }
            .setOnDismissListener { finishWithRefresh() }
        if (entries.isEmpty()) {
            dialog.setMessage(R.string.widget_empty)
        } else {
            dialog.setSingleChoiceItems(entries.map { it.entry.remarks }.toTypedArray(), entries.indexOfFirst { it.entry.ref.guid == current }) { window, index ->
                select(entries[index].entry)
                window.dismiss()
            }
        }
        dialog.show()
    }

    private fun select(entry: WidgetProfiles.Entry) {
        WidgetProfiles.select(this, entry.ref.guid)
    }

    private fun openSettings() {
        startActivity(Intent(this, WidgetSettingsActivity::class.java).putExtra(AppWidgetManager.EXTRA_APPWIDGET_ID, widgetId))
    }

    private fun openApp() {
        // A launcher intent can bring the already unlocked client task to the front. Keep the
        // calculator in the widget's own task so its gate runs even when the client is warm.
        if (AppIconManager.current().isDisguise) {
            startActivity(Intent(this, DecoyCalculatorActivity::class.java))
        } else {
            packageManager.getLaunchIntentForPackage(packageName)?.let(::startActivity)
        }
        finishWithRefresh()
    }

    private fun finishWithRefresh() {
        WidgetProvider.refresh(this)
        finish()
    }

    companion object {
        internal const val START = "com.v2ray.ang.widget.START"
        internal const val STOP = "com.v2ray.ang.widget.STOP"
        internal const val OPEN = "com.v2ray.ang.widget.OPEN"
        internal const val PICK = "com.v2ray.ang.widget.PICK"
        internal const val CHOOSE = "com.v2ray.ang.widget.CHOOSE"
        internal const val EDIT = "com.v2ray.ang.widget.EDIT"
        internal const val EXTRA_PROFILE = "widget_profile"
    }
}
