package com.v2ray.ang.ui

import android.Manifest
import android.annotation.SuppressLint
import android.content.BroadcastReceiver
import android.content.Intent
import android.content.pm.PackageManager
import android.content.res.ColorStateList
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.view.KeyEvent
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.view.animation.DecelerateInterpolator
import android.view.animation.OvershootInterpolator
import android.view.inputmethod.EditorInfo
import android.widget.TextView
import androidx.activity.result.contract.ActivityResultContracts
import androidx.annotation.DrawableRes
import androidx.appcompat.widget.PopupMenu
import androidx.core.content.ContextCompat
import androidx.core.view.ViewCompat
import androidx.core.view.isVisible
import androidx.core.widget.doAfterTextChanged
import androidx.fragment.app.viewModels
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import androidx.recyclerview.widget.ItemTouchHelper
import androidx.recyclerview.widget.LinearLayoutManager
import com.google.android.material.button.MaterialButton
import com.google.android.material.card.MaterialCardView
import com.google.android.material.chip.Chip
import com.google.android.material.color.MaterialColors
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import com.v2ray.ang.AppConfig
import com.v2ray.ang.R
import com.v2ray.ang.contracts.BaseAdapterListener
import com.v2ray.ang.core.CoreEngine
import com.v2ray.ang.databinding.FragmentRulesBinding
import com.v2ray.ang.databinding.ItemQuickFilterTileBinding
import com.v2ray.ang.enums.EConfigType
import com.v2ray.ang.extension.listenForPackageChanges
import com.v2ray.ang.extension.toast
import com.v2ray.ang.extension.toastError
import com.v2ray.ang.extension.toastSuccess
import com.v2ray.ang.handler.FirewallManager
import com.v2ray.ang.handler.MmkvManager
import com.v2ray.ang.handler.RoutingDefaults
import com.v2ray.ang.handler.SettingsChangeManager
import com.v2ray.ang.handler.SettingsManager
import com.v2ray.ang.helper.SimpleItemTouchHelperCallback
import com.v2ray.ang.ui.SimpleRulesPresentation.AppMode
import com.v2ray.ang.ui.SimpleRulesPresentation.AppOutcome
import com.v2ray.ang.ui.SimpleRulesPresentation.ApplyStatus
import com.v2ray.ang.ui.SimpleRulesPresentation.EntryKind
import com.v2ray.ang.ui.SimpleRulesPresentation.SiteMode
import com.v2ray.ang.ui.SimpleRulesPresentation.SiteOutcome
import com.v2ray.ang.util.GeoTagReader
import com.v2ray.ang.util.JsonUtil
import com.v2ray.ang.util.LogUtil
import com.v2ray.ang.util.PackageUidResolver
import com.v2ray.ang.util.Utils
import com.v2ray.ang.util.WifiSsidUtil
import com.v2ray.ang.viewmodel.RoutingSettingsViewModel
import java.util.Locale
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/** Правила: routing rulesets, ported from the former RoutingSettingActivity. */
class RulesFragment : BaseFragment<FragmentRulesBinding>() {

    private val ownerActivity: MainActivity
        get() = requireActivity() as MainActivity
    private val viewModel: RoutingSettingsViewModel by viewModels()
    private lateinit var adapter: RoutingSettingRecyclerAdapter
    private var itemTouchHelper: ItemTouchHelper? = null

    private val routingDomainStrategy: Array<out String> by lazy {
        resources.getStringArray(R.array.routing_domain_strategy)
    }
    private val presetRulesets: Array<out String> by lazy {
        resources.getStringArray(R.array.preset_rulesets)
    }

    private val simpleDomains = mutableListOf<String>()
    private var readyListsExpanded = false
    private var otherExpanded = false
    private var appSelectionCountJob: Job? = null
    private var packageReceiver: BroadcastReceiver? = null
    private var networkMonitor: ConnectivityManager? = null
    private val networkCallback = object : ConnectivityManager.NetworkCallback() {
        override fun onCapabilitiesChanged(network: Network, capabilities: NetworkCapabilities) = renderConnectionNotices()
        override fun onLost(network: Network) = renderConnectionNotices()
    }
    private val requestWifiSsidPermission = registerForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
        if (granted) {
            maybeRequestBackgroundLocation()
        } else {
            if (view != null) binding.switchTrustedWifi.isChecked = false
            ownerActivity.toast(R.string.toast_permission_denied)
        }
        renderConnectionNotices()
    }

    // Android only shows "Allow all the time" as an option once ACCESS_BACKGROUND_LOCATION is
    // requested as its own separate step, after ACCESS_FINE_LOCATION is already granted — it
    // can't be requested together with the foreground permission in one call.
    private val requestBackgroundLocationPermission = registerForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
        if (!granted) {
            ownerActivity.toast(R.string.routing_trusted_wifi_background_location_hint)
        }
        renderConnectionNotices()
    }

    override fun inflateBinding(inflater: LayoutInflater, container: ViewGroup?) =
        FragmentRulesBinding.inflate(inflater, container, false)

    override fun onViewCreated(view: View, savedInstanceState: Bundle?) {
        keepClearOfDock(listOf(binding.scrollRules), listOf(binding.fabAddRule))
        adapter = RoutingSettingRecyclerAdapter(viewModel, ActivityAdapterListener())
        binding.recyclerView.setHasFixedSize(true)
        binding.recyclerView.layoutManager = LinearLayoutManager(requireContext())
        addCustomDividerToRecyclerView(binding.recyclerView, R.drawable.custom_divider)
        binding.recyclerView.adapter = adapter

        itemTouchHelper = ItemTouchHelper(SimpleItemTouchHelperCallback(adapter))
        itemTouchHelper?.attachToRecyclerView(binding.recyclerView)

        binding.tvDomainStrategySummary.text = getDomainStrategy()
        binding.layoutDomainStrategy.setOnClickListener { setDomainStrategy() }

        setupTrustedWifi()
        setupFirewall()
        setupUiModeToggle()
        setupSimpleMode()
        setupSimpleModeApps()
        ownerActivity.mainViewModel.isRunning.observe(viewLifecycleOwner) { renderConnectionNotices() }
        viewLifecycleOwner.lifecycleScope.launch {
            viewLifecycleOwner.repeatOnLifecycle(Lifecycle.State.STARTED) {
                SettingsChangeManager.restartServicePending.collect { renderConnectionNotices() }
            }
        }

        binding.fabAddRule.setOnClickListener {
            openRuleEditor(Intent(ownerActivity, RoutingEditActivity::class.java))
        }
        binding.btnRulesMenu.setOnClickListener { showRulesPopupMenu(it) }
    }

    private fun showRulesPopupMenu(anchor: View) {
        val popup = PopupMenu(ownerActivity, anchor)
        popup.menuInflater.inflate(R.menu.menu_routing_setting, popup.menu)
        popup.setOnMenuItemClickListener { item ->
            when (item.itemId) {
                R.id.import_predefined_rulesets -> { importPredefined(); true }
                R.id.import_rulesets_from_clipboard -> { importFromClipboard(); true }
                R.id.import_rulesets_from_qrcode -> importQRcode()
                R.id.export_rulesets_to_clipboard -> { export2Clipboard(); true }
                else -> false
            }
        }
        popup.show()
    }

    /**
     * Trusted Wi-Fi overrides whichever routing mode is chosen below — while connected to one of
     * the listed SSIDs, [com.v2ray.ang.core.CoreConfigManager] routes everything (including DNS)
     * direct. Reading the SSID needs location permission; if the user denies ACCESS_FINE_LOCATION
     * outright, the switch reverts itself (see [requestWifiSsidPermission]). If they grant only
     * "while in use" (not "Allow all the time"), the feature only works while the app itself is in
     * the foreground — the SSID isn't readable from CoreVpnService's background restart path
     * otherwise, so [maybeRequestBackgroundLocation] follows up asking for that too.
     */
    private fun setupTrustedWifi() {
        binding.switchTrustedWifi.isChecked = MmkvManager.decodeSettingsBool(AppConfig.PREF_ROUTING_TRUSTED_WIFI_ENABLED, false)
        binding.etTrustedWifiSsids.setText(MmkvManager.decodeSettingsString(AppConfig.PREF_ROUTING_TRUSTED_WIFI_SSIDS).orEmpty())
        applyTrustedWifiInputVisibility(binding.switchTrustedWifi.isChecked)
        // Re-prompt users who enabled this before background location was needed/requested.
        if (binding.switchTrustedWifi.isChecked && hasWifiSsidPermission()) {
            maybeRequestBackgroundLocation()
        }

        binding.switchTrustedWifi.setOnCheckedChangeListener { _, isChecked ->
            if (isChecked) {
                if (!hasWifiSsidPermission()) {
                    requestWifiSsidPermission.launch(Manifest.permission.ACCESS_FINE_LOCATION)
                } else {
                    maybeRequestBackgroundLocation()
                }
            }
            MmkvManager.encodeSettings(AppConfig.PREF_ROUTING_TRUSTED_WIFI_ENABLED, isChecked)
            SettingsChangeManager.makeRestartService()
            applyTrustedWifiInputVisibility(isChecked)
        }
        binding.etTrustedWifiSsids.doAfterTextChanged {
            val ssids = it?.toString().orEmpty()
            if (ssids == MmkvManager.decodeSettingsString(AppConfig.PREF_ROUTING_TRUSTED_WIFI_SSIDS).orEmpty()) {
                return@doAfterTextChanged
            }
            MmkvManager.encodeSettings(AppConfig.PREF_ROUTING_TRUSTED_WIFI_SSIDS, ssids)
            SettingsChangeManager.makeRestartService()
        }
    }

    private fun hasWifiSsidPermission(): Boolean =
        ContextCompat.checkSelfPermission(ownerActivity, Manifest.permission.ACCESS_FINE_LOCATION) == PackageManager.PERMISSION_GRANTED

    private fun maybeRequestBackgroundLocation() {
        // Before Android 10 there is no separate background grant: fine location covers it.
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) return
        val hasBackground = ContextCompat.checkSelfPermission(
            ownerActivity, Manifest.permission.ACCESS_BACKGROUND_LOCATION
        ) == PackageManager.PERMISSION_GRANTED
        if (!hasBackground) {
            requestBackgroundLocationPermission.launch(Manifest.permission.ACCESS_BACKGROUND_LOCATION)
        }
    }

    private fun applyTrustedWifiInputVisibility(enabled: Boolean) {
        binding.tilTrustedWifiSsids.visibility = if (enabled) View.VISIBLE else View.GONE
    }

    /**
     * Simple mode (a friendly proxy-all/proxy-selected/bypass-selected choice) and Expert mode
     * (the free-form rule list below) use the same underlying router. This toggle keeps the
     * existing saved mode and the current default (Simple when no mode has been saved).
     */
    private fun setupUiModeToggle() {
        val isSimple = MmkvManager.decodeSettingsString(AppConfig.PREF_ROUTING_UI_MODE) != AppConfig.ROUTING_UI_MODE_EXPERT
        binding.toggleUiMode.check(if (isSimple) R.id.btn_mode_simple else R.id.btn_mode_expert)
        applyUiModeVisibility(isSimple)

        binding.toggleUiMode.addOnButtonCheckedListener { _, checkedId, isChecked ->
            if (!isChecked) return@addOnButtonCheckedListener
            val simple = checkedId == R.id.btn_mode_simple
            MmkvManager.encodeSettings(
                AppConfig.PREF_ROUTING_UI_MODE,
                if (simple) AppConfig.ROUTING_UI_MODE_SIMPLE else AppConfig.ROUTING_UI_MODE_EXPERT
            )
            SettingsChangeManager.makeRestartService()
            applyUiModeVisibility(simple)
        }
    }

    private fun applyUiModeVisibility(simple: Boolean) {
        binding.layoutSimpleMode.visibility = if (simple) View.VISIBLE else View.GONE
        binding.layoutExpertMode.visibility = if (simple) View.GONE else View.VISIBLE
        // Add/import/export rule actions only apply to Expert mode's free-form rule list.
        binding.fabAddRule.visibility = if (simple) View.GONE else View.VISIBLE
        if (simple) renderConnectionNotices()
    }

    private fun setupSimpleMode() {
        simpleDomains.clear()
        simpleDomains.addAll(
            SimpleRulesPresentation.entries(MmkvManager.decodeSettingsString(AppConfig.PREF_ROUTING_SIMPLE_DOMAINS))
        )
        renderDomainChips()
        setupDomainAutocomplete()
        setupReadyScenarios()
        setupQuickChips()
        setupDisclosures()
        setupGeoFiles()
        binding.layoutSimpleModeSummary.setOnClickListener { showModePickerDialog() }
        renderSitesSummary()

        binding.btnAddDomain.setOnClickListener { addDomainFromInput() }
        binding.etSimpleDomainInput.setOnEditorActionListener { _, actionId, event ->
            val isDone = actionId == EditorInfo.IME_ACTION_DONE ||
                (event?.keyCode == KeyEvent.KEYCODE_ENTER && event.action == KeyEvent.ACTION_DOWN)
            if (isDone) addDomainFromInput()
            isDone
        }
    }

    /** Suggests geosite:/geoip: tags read from the bundled geo asset files as the user types. */
    private fun setupDomainAutocomplete() {
        viewLifecycleOwner.lifecycleScope.launch {
            val (geositeTags, geoipTags) = withContext(Dispatchers.IO) {
                GeoTagReader.readGeositeTags(ownerActivity) to GeoTagReader.readGeoipTags(ownerActivity)
            }
            binding.etSimpleDomainInput.setAdapter(GeoTagSuggestionAdapter(ownerActivity, geositeTags, geoipTags))
        }
    }

    private fun addDomainFromInput() {
        val entries = SimpleRulesPresentation.entries(binding.etSimpleDomainInput.text?.toString())
        if (entries.isEmpty()) return
        val added = entries.distinct().filterNot(simpleDomains::contains)
        if (added.isNotEmpty()) {
            simpleDomains.addAll(added)
            onDomainsChanged()
        }
        binding.etSimpleDomainInput.text = null
    }

    private fun renderDomainChips() {
        binding.chipGroupSimpleDomains.removeAllViews()
        simpleDomains.forEach { domain ->
            val chip = LayoutInflater.from(ownerActivity)
                .inflate(R.layout.item_chip_domain_rule, binding.chipGroupSimpleDomains, false) as Chip
            val kind = when (SimpleRulesPresentation.entryKind(domain)) {
                EntryKind.DOMAIN -> R.string.routing_simple_v2_entry_domain
                EntryKind.DOMAIN_LIST -> R.string.routing_simple_v2_entry_domain_list
                EntryKind.IP_LIST -> R.string.routing_simple_v2_entry_ip_list
                EntryKind.IP -> R.string.routing_simple_v2_entry_ip
                EntryKind.PATTERN -> R.string.routing_simple_v2_entry_pattern
            }
            chip.text = getString(R.string.routing_simple_v2_entry_format, quickEntryLabel(domain) ?: domain, getString(kind))
            chip.setOnCloseIconClickListener {
                simpleDomains.remove(domain)
                onDomainsChanged()
            }
            binding.chipGroupSimpleDomains.addView(chip)
        }
    }

    /** Persists the shared domain/tag list and keeps every UI that reflects it in sync. */
    private fun onDomainsChanged() {
        MmkvManager.encodeSettings(AppConfig.PREF_ROUTING_SIMPLE_DOMAINS, simpleDomains.joinToString(","))
        SettingsChangeManager.makeRestartService()
        renderDomainChips()
        syncQuickChipsChecked()
        renderSitesSummary()
    }

    private fun currentSimpleMode(): SiteMode = when (RoutingDefaults.sitesMode()) {
        AppConfig.ROUTING_MODE_PROXY_ALL -> SiteMode.ALL
        AppConfig.ROUTING_MODE_PROXY_SELECTED -> SiteMode.ONLY
        else -> SiteMode.EXCLUDE
    }

    private fun showModePickerDialog() {
        val modes = SiteMode.entries
        val labels = modes.map { modeTitle(it) }.toTypedArray()
        MaterialAlertDialogBuilder(ownerActivity)
            .setTitle(R.string.routing_simple_mode_title)
            .setSingleChoiceItems(labels, currentSimpleMode().ordinal) { dialog, which ->
                val picked = modes[which]
                if (picked != currentSimpleMode()) {
                    val value = when (picked) {
                        SiteMode.ALL -> AppConfig.ROUTING_MODE_PROXY_ALL
                        SiteMode.ONLY -> AppConfig.ROUTING_MODE_PROXY_SELECTED
                        SiteMode.EXCLUDE -> AppConfig.ROUTING_MODE_BYPASS_SELECTED
                    }
                    MmkvManager.encodeSettings(AppConfig.PREF_ROUTING_SIMPLE_MODE, value)
                    SettingsChangeManager.makeRestartService()
                    renderSitesSummary()
                }
                dialog.dismiss()
            }
            .show()
    }

    private fun modeTitle(mode: SiteMode): String = when (mode) {
        SiteMode.ALL -> getString(R.string.routing_simple_mode_proxy_all)
        SiteMode.ONLY -> getString(R.string.routing_simple_mode_proxy_selected)
        SiteMode.EXCLUDE -> getString(R.string.routing_simple_mode_bypass_selected)
    }

    private fun renderSitesSummary() {
        val mode = currentSimpleMode()
        val model = SimpleRulesPresentation.sites(
            mode, simpleDomains.isNotEmpty(), binding.switchScenarioRuDirect.isChecked, binding.switchScenarioVpnServices.isChecked,
        )
        val summary = when (model.outcome) {
            SiteOutcome.ALL -> R.string.routing_simple_v2_sites_all
            SiteOutcome.ALL_EXCEPT_RU -> R.string.routing_simple_v2_sites_all_except_ru
            SiteOutcome.ONLY_EMPTY -> R.string.routing_simple_v2_sites_only_empty
            SiteOutcome.ONLY_FOREIGN -> R.string.routing_simple_v2_sites_only_foreign
            SiteOutcome.ONLY_ENTRIES -> R.string.routing_simple_v2_sites_only
            SiteOutcome.EXCLUDE_EMPTY -> R.string.routing_simple_v2_sites_exclude_empty
            SiteOutcome.EXCLUDE_EMPTY_RU -> R.string.routing_simple_v2_sites_exclude_empty_ru
            SiteOutcome.EXCLUDE_ENTRIES -> R.string.routing_simple_v2_sites_exclude
        }
        val providerRouting = MmkvManager.getSelectServer()?.let(MmkvManager::decodeServerConfig)?.configType == EConfigType.CUSTOM
        val emptyWarning = model.outcome == SiteOutcome.ONLY_EMPTY
        binding.tvSimpleModeTitle.text = modeTitle(mode)
        binding.tvSimpleModeSubtitle.setText(summary)
        binding.tvSimpleModeSubtitle.isVisible = !providerRouting && !emptyWarning
        binding.tvSimpleModeInfo.setText(if (providerRouting) R.string.routing_simple_v2_sites_custom_profile else summary)
        binding.tvSimpleModeInfo.isVisible = providerRouting || emptyWarning
        binding.layoutSimpleDomainEditor.isVisible = model.showEntries
        binding.chipGroupSimpleDomains.isVisible = model.showEntries && simpleDomains.isNotEmpty()
        if (binding.groupQuickFilters.isVisible != model.showEntries) {
            binding.groupQuickFilters.isVisible = model.showEntries
            applyQuickFilterExpandedState(animate = false)
        }

        // The switch and its label form a single row in the Ready lists panel.
        val foreignSwitch = binding.switchScenarioVpnServices
        (foreignSwitch.parent as View).isVisible = model.foreignAvailable
        foreignSwitch.isEnabled = model.foreignAvailable

        val presets = buildList {
            if (model.ruDirect) add(getString(R.string.routing_scenario_ru_direct_title))
            if (model.foreignProxy) add(getString(R.string.routing_simple_v2_preset_foreign_proxy))
        }
        binding.tvSimpleActivePresets.isVisible = presets.isNotEmpty() && !providerRouting
        if (presets.isNotEmpty()) {
            binding.tvSimpleActivePresets.text = getString(R.string.routing_simple_v2_presets_priority, presets.joinToString("\n"))
        }
    }

    private fun setupDisclosures() {
        binding.btnSimpleReadyLists.setOnClickListener {
            readyListsExpanded = !readyListsExpanded
            renderDisclosures()
        }
        binding.btnSimpleOther.setOnClickListener {
            otherExpanded = !otherExpanded
            renderDisclosures()
        }
        renderDisclosures()
    }

    private fun renderDisclosures() {
        setDisclosure(binding.btnSimpleReadyLists, binding.layoutSimpleReadyLists, readyListsExpanded)
        setDisclosure(binding.btnSimpleOther, binding.layoutSimpleOther, otherExpanded)
    }

    private fun setDisclosure(button: View, panel: View, expanded: Boolean) {
        panel.isVisible = expanded
        if (button is MaterialButton) {
            button.setIconResource(if (expanded) R.drawable.ic_expand_less_24dp else R.drawable.ic_expand_more_24dp)
        }
        ViewCompat.setStateDescription(button, getString(if (expanded) R.string.routing_simple_v2_expanded else R.string.routing_simple_v2_collapsed))
    }

    private fun setupReadyScenarios() {
        binding.switchScenarioRuDirect.isChecked = MmkvManager.decodeSettingsBool(AppConfig.PREF_ROUTING_SCENARIO_RU_DIRECT, true)
        binding.switchScenarioVpnServices.isChecked = MmkvManager.decodeSettingsBool(AppConfig.PREF_ROUTING_SCENARIO_VPN_SERVICES, false)

        binding.switchScenarioRuDirect.setOnCheckedChangeListener { _, isChecked ->
            MmkvManager.encodeSettings(AppConfig.PREF_ROUTING_SCENARIO_RU_DIRECT, isChecked)
            SettingsChangeManager.makeRestartService()
            renderSitesSummary()
        }
        binding.switchScenarioVpnServices.setOnCheckedChangeListener { _, isChecked ->
            MmkvManager.encodeSettings(AppConfig.PREF_ROUTING_SCENARIO_VPN_SERVICES, isChecked)
            SettingsChangeManager.makeRestartService()
            renderSitesSummary()
        }
    }

    /** tag ("geoip:RU"/"geosite:YOUTUBE") -> its tile, for O(1) sync. */
    private val quickFilterPills = mutableMapOf<String, MaterialCardView>()
    private var isSyncingQuickChips = false
    private var countriesExpanded = false
    private var servicesExpanded = false

    private fun quickEntryLabel(entry: String): String? {
        if (entry.startsWith("geosite:", ignoreCase = true)) {
            val code = entry.substringAfter(':')
            return RoutingQuickServices.all.firstOrNull { it.code.equals(code, ignoreCase = true) }?.name
        }
        if (entry.startsWith("geoip:", ignoreCase = true)) {
            val code = entry.substringAfter(':')
            val country = AppConfig.ROUTING_QUICK_COUNTRIES.firstOrNull { it.third.equals(code, ignoreCase = true) }
                ?: return null
            return Locale("", country.third).getDisplayCountry(resources.configuration.locales[0]).ifBlank { country.first }
        }
        return null
    }

    private fun setupQuickChips() {
        binding.listCountries.removeAllViews()
        binding.listServices.removeAllViews()
        quickFilterPills.clear()
        // Country names in the app's language (Locale knows them), not the list's English ones.
        val language = resources.configuration.locales[0]
        AppConfig.ROUTING_QUICK_COUNTRIES.forEach { (name, flag, code) ->
            val local = Locale("", code).getDisplayCountry(language).ifBlank { name }
            addQuickFilterTile(binding.listCountries, "geoip:$code", local, flag = flag)
        }
        RoutingQuickServices.sections.forEach { section ->
            addSectionTitle(binding.listServices, getString(section.title))
            section.services.forEach { service ->
                addQuickFilterTile(binding.listServices, "geosite:${service.code}", service.name, icon = service.icon)
            }
        }
        binding.chipCountries.closeIconContentDescription = getString(R.string.routing_simple_expand_countries)
        binding.chipServices.closeIconContentDescription = getString(R.string.routing_simple_expand_services)
        binding.chipCountries.setOnClickListener { toggleQuickFilterList(countries = true) }
        binding.chipCountries.setOnCloseIconClickListener { toggleQuickFilterList(countries = true) }
        binding.chipServices.setOnClickListener { toggleQuickFilterList(countries = false) }
        binding.chipServices.setOnCloseIconClickListener { toggleQuickFilterList(countries = false) }
        syncQuickChipsChecked()
        renderQuickFilterSummaries()
        applyQuickFilterExpandedState(animate = false)
    }

    private fun addSectionTitle(list: ViewGroup, title: String) {
        val view = TextView(ownerActivity).apply {
            text = title
            setTextAppearance(com.google.android.material.R.style.TextAppearance_Material3_TitleSmall)
            setTextColor(MaterialColors.getColor(this, com.google.android.material.R.attr.colorOnSurfaceVariant))
            val pad = resources.getDimensionPixelSize(R.dimen.padding_spacing_dp4)
            setPadding(pad, if (list.childCount == 0) 0 else pad * 2, pad, 0)
            setTag(R.id.tile_grid_full_row, true)
            isFocusable = false
        }
        ViewCompat.setAccessibilityHeading(view, true)
        list.addView(view)
    }

    private fun addQuickFilterTile(
        list: ViewGroup,
        tag: String,
        label: String,
        flag: String? = null,
        @DrawableRes icon: Int = 0,
    ) {
        val tileBinding = ItemQuickFilterTileBinding.inflate(LayoutInflater.from(ownerActivity), list, false)
        val pill = tileBinding.root
        tileBinding.tvTileName.text = label
        if (flag != null) {
            tileBinding.tvTileFlag.text = flag
            tileBinding.tvTileFlag.visibility = View.VISIBLE
        } else if (icon != 0) {
            tileBinding.ivTileIcon.setImageResource(icon)
            tileBinding.ivTileIcon.visibility = View.VISIBLE
        }
        pill.contentDescription = label
        pill.isChecked = simpleDomains.contains(tag)
        pill.setOnClickListener { pill.toggle() }
        pill.setOnCheckedChangeListener { _, isChecked ->
            if (isSyncingQuickChips) return@setOnCheckedChangeListener
            if (isChecked) {
                if (!simpleDomains.contains(tag)) simpleDomains.add(tag)
            } else {
                simpleDomains.removeAll { it == tag }
            }
            onDomainsChanged()
        }
        quickFilterPills[tag] = pill
        list.addView(pill)
    }

    private fun toggleQuickFilterList(countries: Boolean) {
        if (countries) {
            countriesExpanded = !countriesExpanded
            if (countriesExpanded) servicesExpanded = false
        } else {
            servicesExpanded = !servicesExpanded
            if (servicesExpanded) countriesExpanded = false
        }
        applyQuickFilterExpandedState(animate = true)
    }

    private fun applyQuickFilterExpandedState(animate: Boolean) {
        setQuickFilterExpanded(
            list = binding.listCountries,
            chip = binding.chipCountries,
            expanded = binding.groupQuickFilters.isVisible && countriesExpanded,
            animate = animate,
        )
        setQuickFilterExpanded(
            list = binding.listServices,
            chip = binding.chipServices,
            expanded = binding.groupQuickFilters.isVisible && servicesExpanded,
            animate = animate,
        )
    }

    private fun setQuickFilterExpanded(
        list: ViewGroup,
        chip: Chip,
        expanded: Boolean,
        animate: Boolean,
    ) {
        // A click has already flipped the chip's own checked state; set it from the list's.
        chip.isChecked = expanded
        chip.setCloseIconResource(if (expanded) R.drawable.ic_expand_less_24dp else R.drawable.ic_expand_more_24dp)

        if (!animate) {
            list.animate().cancel()
            list.alpha = 1f
            list.visibility = if (expanded) View.VISIBLE else View.GONE
            for (i in 0 until list.childCount) {
                list.getChildAt(i).apply {
                    animate().cancel()
                    alpha = 1f
                    translationY = 0f
                    scaleX = 1f
                    scaleY = 1f
                }
            }
            return
        }

        if (expanded) {
            list.visibility = View.VISIBLE
            list.alpha = 0f
            list.animate().cancel()
            list.animate().alpha(1f).setDuration(160L).setInterpolator(DecelerateInterpolator()).start()
            val rise = -20f * resources.displayMetrics.density
            for (i in 0 until list.childCount) {
                val child = list.getChildAt(i)
                child.animate().cancel()
                child.alpha = 0f
                child.translationY = rise
                child.scaleX = 0.88f
                child.scaleY = 0.88f
                child.animate()
                    .alpha(1f)
                    .translationY(0f)
                    .scaleX(1f)
                    .scaleY(1f)
                    // A long list must not take seconds to arrive: the stagger stops after a row or four.
                    .setStartDelay(minOf(i, 12) * 25L)
                    .setDuration(240L)
                    .setInterpolator(OvershootInterpolator(1.1f))
                    .start()
            }
        } else if (list.visibility == View.VISIBLE) {
            list.animate().cancel()
            list.animate()
                .alpha(0f)
                .setDuration(140L)
                .withEndAction {
                    list.visibility = View.GONE
                    list.alpha = 1f
                }
                .start()
            for (i in 0 until list.childCount) {
                val child = list.getChildAt(i)
                child.animate().cancel()
                child.animate()
                    .alpha(0f)
                    .translationY(-12f * resources.displayMetrics.density)
                    .scaleX(0.92f)
                    .scaleY(0.92f)
                    .setDuration(120L)
                    .start()
            }
        }
    }

    private fun syncQuickChipsChecked() {
        isSyncingQuickChips = true
        quickFilterPills.forEach { (tag, pill) -> pill.isChecked = simpleDomains.contains(tag) }
        isSyncingQuickChips = false
        renderQuickFilterSummaries()
    }

    private fun renderQuickFilterSummaries() {
        val countryCount = AppConfig.ROUTING_QUICK_COUNTRIES.count { (_, _, code) ->
            simpleDomains.contains("geoip:$code")
        }
        binding.chipCountries.text = if (countryCount == 0) {
            getString(R.string.routing_simple_countries_summary_none)
        } else {
            resources.getQuantityString(R.plurals.routing_simple_countries_summary, countryCount, countryCount)
        }
        val serviceCount = RoutingQuickServices.all.count { simpleDomains.contains("geosite:${it.code}") }
        binding.chipServices.text = if (serviceCount == 0) {
            getString(R.string.routing_simple_services_summary_none)
        } else {
            resources.getQuantityString(R.plurals.routing_simple_services_summary, serviceCount, serviceCount)
        }
    }

    /** Shows bundled geoip.dat/geosite.dat status; full management stays in UserAssetActivity. */
    private fun setupGeoFiles() {
        renderGeoFileStatus()
        binding.btnManageGeofiles.setOnClickListener {
            startActivity(Intent(ownerActivity, UserAssetActivity::class.java))
        }
    }

    private fun renderGeoFileStatus() {
        binding.tvGeofileGeoipStatus.text = geoFileStatusText(AppConfig.GEOIP_DAT)
        binding.tvGeofileGeositeStatus.text = geoFileStatusText(AppConfig.GEOSITE_DAT)
    }

    private fun geoFileStatusText(fileName: String): String {
        val file = java.io.File(Utils.userAssetPath(ownerActivity), fileName)
        return if (file.exists()) {
            getString(R.string.routing_geofile_status_updated, fileName, Utils.formatTimestamp(file.lastModified(), pattern = "dd.MM.yyyy"))
        } else {
            getString(R.string.routing_geofile_status_missing, fileName)
        }
    }

    /** Simple mode edits the same app filter as Settings, through the same picker. */
    private fun setupSimpleModeApps() {
        binding.btnSimpleAppsMode.setOnClickListener { showAppsModePicker() }
        binding.switchSimpleRussianApps.setOnClickListener {
            if (RoutingDefaults.setRussianAppsEnabled(ownerActivity, binding.switchSimpleRussianApps.isChecked)) {
                SettingsChangeManager.makeRestartService()
            } else {
                ownerActivity.toastError(R.string.toast_failure)
            }
            renderAppsSummary()
        }
        binding.btnSimpleAppsChoose.setOnClickListener {
            if (currentAppsMode() == AppMode.ALL) {
                showAppsModePicker()
            } else {
                ownerActivity.requestActivityLauncher.launch(Intent(ownerActivity, PerAppProxyActivity::class.java))
            }
        }
    }

    private fun currentAppsMode() = SimpleRulesPresentation.appMode(
        enabled = RoutingDefaults.perAppEnabled(),
        bypass = RoutingDefaults.bypassApps(),
    )

    private fun appsModeLabel(mode: AppMode) = when (mode) {
        AppMode.ALL -> R.string.routing_simple_v2_apps_mode_all
        AppMode.ONLY -> R.string.routing_simple_v2_apps_mode_only
        AppMode.EXCLUDE -> R.string.routing_simple_v2_apps_mode_exclude
    }

    private fun showAppsModePicker() {
        val modes = AppMode.entries
        val labels = modes.map { getString(appsModeLabel(it)) }.toTypedArray()
        MaterialAlertDialogBuilder(ownerActivity)
            .setTitle(R.string.routing_simple_apps_section)
            .setSingleChoiceItems(labels, currentAppsMode().ordinal) { dialog, index ->
                val mode = modes[index]
                if (mode != currentAppsMode()) {
                    // All disables the filter without discarding the list or the last bypass mode.
                    if (mode != AppMode.ALL) {
                        MmkvManager.encodeSettings(AppConfig.PREF_BYPASS_APPS, mode == AppMode.EXCLUDE)
                    }
                    MmkvManager.encodeSettings(AppConfig.PREF_PER_APP_PROXY, mode != AppMode.ALL)
                    SettingsChangeManager.makeRestartService()
                    renderAppsSummary()
                }
                dialog.dismiss()
            }
            .show()
    }

    private fun renderAppsSummary() {
        appSelectionCountJob?.cancel()
        binding.layoutSimpleRussianApps.isVisible = false
        binding.tvSimpleAppsSelected.isVisible = false

        val rootMode = SettingsManager.isRootMode()
        val vpnMode = !rootMode && SettingsManager.isVpnMode()
        val appFilterAvailable = rootMode || vpnMode
        binding.btnSimpleAppsMode.isVisible = appFilterAvailable
        binding.layoutSimpleAppsOptions.isVisible = appFilterAvailable
        if (!appFilterAvailable) {
            binding.tvSimpleAppsSummary.setText(R.string.routing_simple_v2_apps_proxy_only)
            return
        }

        val mode = currentAppsMode()
        val packages = if (mode == AppMode.ALL) emptySet() else RoutingDefaults.selectedPackages(ownerActivity)
        val firewallPackages = if (vpnMode && mode != AppMode.ALL && packages.isNotEmpty()) {
            FirewallManager.packagesRequiringTunnel() - ownerActivity.packageName
        } else {
            emptySet()
        }
        val model = SimpleRulesPresentation.apps(mode, packages, firewallPackages)
        binding.btnSimpleAppsMode.setText(appsModeLabel(mode))
        val summary = when (model.outcome) {
            AppOutcome.ALL -> R.string.routing_simple_v2_apps_all
            AppOutcome.EMPTY_ONLY -> R.string.routing_simple_v2_apps_only_empty
            AppOutcome.EMPTY_EXCLUDE -> R.string.routing_simple_v2_apps_exclude_empty
            AppOutcome.ONLY -> R.string.routing_simple_v2_apps_only
            AppOutcome.EXCLUDE -> R.string.routing_simple_v2_apps_exclude
        }
        binding.tvSimpleAppsSummary.text = buildString {
            if (rootMode) appendLine(getString(R.string.routing_simple_v2_apps_root))
            append(getString(summary))
            if (model.firewallChangesSelection) append('\n').append(getString(R.string.routing_simple_v2_apps_firewall_override))
        }
        binding.btnSimpleAppsChoose.setText(when {
            mode == AppMode.ALL -> R.string.routing_simple_v2_apps_configure
            packages.isEmpty() -> R.string.routing_simple_mode_apps_choose
            else -> R.string.routing_simple_v2_apps_edit_list
        })
        binding.layoutSimpleRussianApps.isVisible = mode == AppMode.EXCLUDE
        binding.switchSimpleRussianApps.isChecked = RoutingDefaults.russianAppsEnabled()
        if (mode == AppMode.ALL) return

        val context = ownerActivity.applicationContext
        val selected = packages - context.packageName
        if (selected.isEmpty()) {
            showInstalledAppCount(0)
            return
        }
        // Keep the row's space while loading, without flashing the size of the saved list.
        binding.tvSimpleAppsSelected.visibility = View.INVISIBLE
        appSelectionCountJob = viewLifecycleOwner.lifecycleScope.launch {
            val count = withContext(Dispatchers.IO) {
                val installedPackages = try {
                    PackageUidResolver.installedUidByPackage(context).keys
                } catch (e: RuntimeException) {
                    LogUtil.w(AppConfig.TAG, "Unable to count installed apps", e)
                    null
                }
                SimpleRulesPresentation.installedAppSelectionCount(selected, installedPackages)
            }
            showInstalledAppCount(count)
        }
    }

    private fun showInstalledAppCount(count: Int?) {
        binding.tvSimpleAppsSelected.isVisible = count != null
        if (count != null) {
            binding.tvSimpleAppsSelected.text = getString(R.string.routing_simple_apps_installed_selected_count, count)
        }
    }

    private fun renderConnectionNotices() {
        if (view == null || isHidden || !binding.layoutSimpleMode.isVisible) return
        val connected = ownerActivity.mainViewModel.isRunning.value == true
        val pending = SettingsChangeManager.restartServicePending.value
        val applyStatus = SimpleRulesPresentation.applyStatus(connected, pending)
        val status = when (applyStatus) {
            ApplyStatus.PENDING -> R.string.routing_simple_v2_status_pending
            ApplyStatus.SAVED -> R.string.routing_simple_v2_status_saved
            ApplyStatus.SAVED_DISCONNECTED -> R.string.routing_simple_v2_status_saved_disconnected
        }
        binding.tvSimpleApplyStatus.apply {
            if (text != getString(status)) setText(status)
            val waiting = applyStatus == ApplyStatus.PENDING
            val backgroundColor = if (waiting) com.google.android.material.R.attr.colorTertiaryContainer
                else com.google.android.material.R.attr.colorPrimaryContainer
            val textColor = if (waiting) com.google.android.material.R.attr.colorOnTertiaryContainer
                else com.google.android.material.R.attr.colorOnPrimaryContainer
            backgroundTintList = ColorStateList.valueOf(MaterialColors.getColor(this, backgroundColor))
            setTextColor(MaterialColors.getColor(this, textColor))
        }

        // The SSID match is the same check used by the config builder; it isn't a reload ack.
        val canCheckWifi = connected && !pending && SettingsManager.isVpnMode() && !SettingsManager.isRootMode()
        binding.tvSimpleTrustedOverride.isVisible = SimpleRulesPresentation.showTrustedWifi(
            connected, pending, canCheckWifi && WifiSsidUtil.isOnTrustedWifi(requireContext()),
        )
        binding.tvSimpleTrustedOverride.setText(R.string.routing_simple_v2_trusted_override)
    }

    override fun onStart() {
        super.onStart()
        packageReceiver = requireContext().listenForPackageChanges(onetime = false) {
            if (view != null && !isHidden && binding.layoutSimpleMode.isVisible) renderAppsSummary()
        }
        val manager = requireContext().getSystemService(ConnectivityManager::class.java) ?: return
        try {
            manager.registerDefaultNetworkCallback(networkCallback, Handler(Looper.getMainLooper()))
            networkMonitor = manager
        } catch (e: RuntimeException) {
            LogUtil.w(AppConfig.TAG, "Unable to observe the current network: ${e.message}")
        }
    }

    override fun onStop() {
        packageReceiver?.let(requireContext()::unregisterReceiver)
        packageReceiver = null
        networkMonitor?.unregisterNetworkCallback(networkCallback)
        networkMonitor = null
        super.onStop()
    }

    override fun onResume() {
        super.onResume()
        refreshData()
        refreshSimpleMode()
    }

    private fun refreshSimpleMode() {
        renderSitesSummary()
        renderAppsSummary()
        renderFirewallCard()
        renderGeoFileStatus()
        renderConnectionNotices()
    }

    /**
     * Turning the firewall on takes over the tunnel backend, so it asks first. Everything else
     * lives on the dedicated screen — the card only owns the master switch and a summary.
     */
    private fun setupFirewall() {
        binding.switchFirewall.setOnCheckedChangeListener { button, checked ->
            if (!button.isPressed) return@setOnCheckedChangeListener
            if (checked) confirmEnableFirewall() else {
                FirewallManager.disable()
                SettingsChangeManager.makeRestartService()
                renderFirewallCard()
                renderAppsSummary()
            }
        }
        binding.btnFirewallOpen.setOnClickListener {
            // Through MainActivity's launcher, not startActivity: that callback is what consumes
            // the pending-restart flag, so rule changes made on the firewall screen reach the core
            // as soon as the user comes back instead of waiting for some unrelated restart.
            ownerActivity.requestActivityLauncher.launch(
                Intent(requireContext(), FirewallActivity::class.java)
            )
        }
        renderFirewallCard()
    }

    private fun confirmEnableFirewall() {
        // On ryNet nothing about the connection changes: the core finds the app behind a
        // connection itself. The other message is about Xray, which first has to move off the
        // hev tunnel to see apps.
        val onRynet = CoreEngine.preferred() == CoreEngine.Kind.RYNET &&
            SettingsManager.isVpnMode() && !SettingsManager.isRootMode()
        MaterialAlertDialogBuilder(ownerActivity)
            .setTitle(R.string.shrimp_firewall_enable_title)
            .setMessage(if (onRynet) R.string.shrimp_firewall_enable_message_rynet else R.string.shrimp_firewall_enable_message)
            .setPositiveButton(R.string.shrimp_firewall_enable_confirm) { _, _ ->
                FirewallManager.enable()
                SettingsChangeManager.makeRestartService()
                renderFirewallCard()
                renderAppsSummary()
            }
            .setNegativeButton(android.R.string.cancel) { _, _ -> renderFirewallCard() }
            .setOnCancelListener { renderFirewallCard() }
            .show()
    }

    private fun renderFirewallCard() {
        val enabled = FirewallManager.isEnabled()
        binding.switchFirewall.isChecked = enabled
        binding.btnFirewallOpen.visibility = if (enabled) View.VISIBLE else View.GONE
        binding.tvFirewallSummary.text = when {
            !enabled -> getString(R.string.shrimp_firewall_summary_off)
            !SettingsManager.isFirewallEffective() -> getString(R.string.shrimp_firewall_inactive_warning)
            else -> getString(
                R.string.shrimp_firewall_summary_on,
                FirewallManager.blockedAppCount(),
                FirewallManager.globalDomains().size,
                FirewallManager.globalIps().size,
            )
        }
    }

    private fun getDomainStrategy(): String {
        return MmkvManager.decodeSettingsString(AppConfig.PREF_ROUTING_DOMAIN_STRATEGY) ?: routingDomainStrategy.first()
    }

    private fun setDomainStrategy() {
        MaterialAlertDialogBuilder(ownerActivity).setItems(routingDomainStrategy.asList().toTypedArray()) { _, i ->
            try {
                val value = routingDomainStrategy[i]
                MmkvManager.encodeSettings(AppConfig.PREF_ROUTING_DOMAIN_STRATEGY, value)
                SettingsChangeManager.makeRestartService()
                binding.tvDomainStrategySummary.text = value
            } catch (e: Exception) {
                LogUtil.e(AppConfig.TAG, "Failed to set domain strategy", e)
            }
        }.show()
    }

    private fun importPredefined() {
        MaterialAlertDialogBuilder(ownerActivity).setItems(presetRulesets.asList().toTypedArray()) { _, i ->
            MaterialAlertDialogBuilder(ownerActivity).setMessage(R.string.routing_settings_import_rulesets_tip)
                .setPositiveButton(android.R.string.ok) { _, _ ->
                    try {
                        viewLifecycleOwner.lifecycleScope.launch(Dispatchers.IO) {
                            SettingsManager.resetRoutingRulesetsFromPresets(ownerActivity, i)
                            SettingsChangeManager.makeRestartService()
                            launch(Dispatchers.Main) {
                                refreshData()
                                ownerActivity.toastSuccess(R.string.toast_success)
                            }
                        }
                    } catch (e: Exception) {
                        LogUtil.e(AppConfig.TAG, "Failed to import predefined ruleset", e)
                    }
                }
                .setNegativeButton(android.R.string.cancel, null)
                .show()
        }.show()
    }

    private fun importFromClipboard() {
        MaterialAlertDialogBuilder(ownerActivity).setMessage(R.string.routing_settings_import_rulesets_tip)
            .setPositiveButton(android.R.string.ok) { _, _ ->
                val clipboard = try {
                    Utils.getClipboard(ownerActivity)
                } catch (e: Exception) {
                    LogUtil.e(AppConfig.TAG, "Failed to get clipboard content", e)
                    ownerActivity.toastError(R.string.toast_failure)
                    return@setPositiveButton
                }
                viewLifecycleOwner.lifecycleScope.launch(Dispatchers.IO) {
                    val result = SettingsManager.resetRoutingRulesets(clipboard)
                    withContext(Dispatchers.Main) {
                        if (result) {
                            SettingsChangeManager.makeRestartService()
                            refreshData()
                            ownerActivity.toastSuccess(R.string.toast_success)
                        } else {
                            ownerActivity.toastError(R.string.toast_failure)
                        }
                    }
                }
            }
            .setNegativeButton(android.R.string.cancel, null)
            .show()
    }

    private fun importQRcode(): Boolean {
        ownerActivity.launchQrScanner { scanResult ->
            if (scanResult != null) {
                importRulesetsFromQRcode(scanResult)
            }
        }
        return true
    }

    private fun export2Clipboard() {
        val rulesetList = MmkvManager.decodeRoutingRulesets()
        if (rulesetList.isNullOrEmpty()) {
            ownerActivity.toastError(R.string.toast_failure)
        } else {
            Utils.setClipboard(ownerActivity, JsonUtil.toJson(rulesetList))
            ownerActivity.toastSuccess(R.string.toast_success)
        }
    }

    private fun importRulesetsFromQRcode(qrcode: String?) {
        MaterialAlertDialogBuilder(ownerActivity).setMessage(R.string.routing_settings_import_rulesets_tip)
            .setPositiveButton(android.R.string.ok) { _, _ ->
                viewLifecycleOwner.lifecycleScope.launch(Dispatchers.IO) {
                    val result = SettingsManager.resetRoutingRulesets(qrcode)
                    withContext(Dispatchers.Main) {
                        if (result) {
                            SettingsChangeManager.makeRestartService()
                            refreshData()
                            ownerActivity.toastSuccess(R.string.toast_success)
                        } else {
                            ownerActivity.toastError(R.string.toast_failure)
                        }
                    }
                }
            }
            .setNegativeButton(android.R.string.cancel, null)
            .show()
    }

    @SuppressLint("NotifyDataSetChanged")
    fun refreshData() {
        viewModel.reload()
        adapter.notifyDataSetChanged()
    }

    /**
     * Through MainActivity's launcher, not startActivity: its callback consumes the pending-reload
     * flag the editor sets, so a new or changed rule reaches a running connection as soon as the
     * user is back, rather than at the next reconnect.
     */
    private fun openRuleEditor(intent: Intent) {
        ownerActivity.requestActivityLauncher.launch(intent)
    }

    override fun onPause() {
        super.onPause()
        applyPendingChanges()
    }

    override fun onHiddenChanged(hidden: Boolean) {
        super.onHiddenChanged(hidden)
        if (hidden) applyPendingChanges() else if (view != null) refreshSimpleMode()
    }

    /**
     * Everything on this tab shapes the running config, and nothing used to apply it short of a
     * reconnect: the flag the switches set was consumed only on return from another screen.
     * Applied when the user leaves the tab, so a run of taps costs one reload, not one each.
     */
    private fun applyPendingChanges() {
        if (SettingsChangeManager.consumeRestartService() && ownerActivity.mainViewModel.isRunning.value == true) {
            ownerActivity.restartV2Ray()
        }
    }

    private inner class ActivityAdapterListener : BaseAdapterListener {
        override fun onEdit(guid: String, position: Int) {
            openRuleEditor(
                Intent(ownerActivity, RoutingEditActivity::class.java)
                    .putExtra("position", position)
            )
        }

        override fun onRemove(guid: String, position: Int) = Unit
        override fun onShare(url: String) = Unit
        override fun onRefreshData() = refreshData()
    }
}
