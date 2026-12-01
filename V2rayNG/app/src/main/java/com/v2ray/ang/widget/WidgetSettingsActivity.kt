package com.v2ray.ang.widget

import android.appwidget.AppWidgetManager
import android.content.Intent
import android.os.Bundle
import android.text.InputType
import android.view.ViewGroup
import android.widget.ArrayAdapter
import android.widget.LinearLayout
import android.widget.ListView
import androidx.core.widget.doAfterTextChanged
import androidx.lifecycle.lifecycleScope
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import com.google.android.material.textfield.TextInputEditText
import com.google.android.material.textfield.TextInputLayout
import com.v2ray.ang.R
import com.v2ray.ang.extension.toast
import com.v2ray.ang.handler.AppIconManager
import com.v2ray.ang.receiver.WidgetProvider
import com.v2ray.ang.ui.BaseActivity
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlin.math.roundToInt

/** Each widget ID has its own shortlist. The launcher only receives RESULT_OK on an explicit save. */
class WidgetSettingsActivity : BaseActivity() {
    private val chosen = linkedSetOf<String>()
    private var query = ""

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val manager = AppWidgetManager.getInstance(this) ?: return finish()
        val id = intent.getIntExtra(AppWidgetManager.EXTRA_APPWIDGET_ID, AppWidgetManager.INVALID_APPWIDGET_ID)
        val result = Intent().putExtra(AppWidgetManager.EXTRA_APPWIDGET_ID, id)
        setResult(RESULT_CANCELED, result)
        if (!LauncherWidgets.supportsProvider(this, manager.getAppWidgetInfo(id)?.provider) || AppIconManager.current().isDisguise) return finish()

        query = savedInstanceState?.getString("query").orEmpty()
        val restored = savedInstanceState?.getStringArrayList("chosen")
        lifecycleScope.launch {
            val (entries, prior) = withContext(Dispatchers.IO) {
                val all = WidgetProfiles.all()
                all to WidgetProfiles.configured(id, all).map { it.entry.ref.guid }
            }
            chosen.addAll(restored ?: prior)
            showSettings(entries, LauncherWidgets.MAX_PROFILES) {
                val available = entries.associateBy { it.ref.guid }
                if (!WidgetProfiles.save(id, chosen.mapNotNull { available[it]?.ref })) {
                    toast(R.string.toast_failure)
                    return@showSettings false
                }
                WidgetProvider.refresh(this@WidgetSettingsActivity)
                setResult(RESULT_OK, result)
                true
            }
        }
    }

    override fun onSaveInstanceState(outState: Bundle) {
        outState.putString("query", query)
        outState.putStringArrayList("chosen", ArrayList(chosen))
        super.onSaveInstanceState(outState)
    }

    private fun showSettings(entries: List<WidgetProfiles.Entry>, limit: Int, save: () -> Boolean) {
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(16), dp(8), dp(16), 0)
            isFocusableInTouchMode = true
        }
        val field = TextInputLayout(this).apply {
            hint = getString(R.string.widget_search_profiles)
            addView(TextInputEditText(context).apply {
                inputType = InputType.TYPE_CLASS_TEXT
                setSingleLine(true)
                setText(query)
            })
        }
        val rowHeight = dp(48)
        val list = ListView(this).apply { choiceMode = ListView.CHOICE_MODE_MULTIPLE }
        root.addView(field, ViewGroup.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT))
        root.addView(list, ViewGroup.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, (entries.size.coerceIn(2, 6) * rowHeight)))
        var visible = emptyList<WidgetProfiles.Entry>()
        fun refresh() {
            visible = entries.filter { it.remarks.contains(query.trim(), ignoreCase = true) || it.group.contains(query.trim(), ignoreCase = true) }
            list.adapter = ArrayAdapter(this, android.R.layout.simple_list_item_multiple_choice, visible.map { entry ->
                if (entry.group.isBlank()) entry.remarks else "${entry.remarks} · ${entry.group}"
            })
            for ((index, entry) in visible.withIndex()) list.setItemChecked(index, entry.ref.guid in chosen)
        }
        list.setOnItemClickListener { _, _, position, _ ->
            val guid = visible[position].ref.guid
            if (!chosen.remove(guid)) {
                if (chosen.size < limit) chosen.add(guid) else toast(getString(R.string.widget_pick_limit, limit))
            }
            list.setItemChecked(position, guid in chosen)
        }
        field.editText?.doAfterTextChanged { query = it.toString(); refresh() }
        refresh()
        val dialog = MaterialAlertDialogBuilder(this)
            .setTitle(R.string.widget_server_settings)
            .setView(root)
            .setNegativeButton(android.R.string.cancel, null)
            .setPositiveButton(R.string.widget_save, null)
            .setOnDismissListener { finish() }
            .create()
        dialog.show()
        root.requestFocus()
        dialog.getButton(android.content.DialogInterface.BUTTON_POSITIVE).setOnClickListener { if (save()) dialog.dismiss() }
    }

    private fun dp(value: Int) = (resources.displayMetrics.density * value).roundToInt()
}
