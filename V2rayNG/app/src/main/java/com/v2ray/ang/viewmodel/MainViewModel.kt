package com.v2ray.ang.viewmodel

import android.app.Application
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.res.AssetManager
import android.os.IBinder
import android.os.RemoteException
import androidx.core.content.ContextCompat
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.MutableLiveData
import androidx.lifecycle.viewModelScope
import com.v2ray.ang.AngApplication
import com.v2ray.ang.AppConfig
import com.v2ray.ang.R
import com.v2ray.ang.dto.GroupMapItem
import com.v2ray.ang.dto.SubscriptionUpdateResult
import com.v2ray.ang.dto.TestServiceMessage
import com.v2ray.ang.dto.entities.ServersCache
import com.v2ray.ang.dto.entities.SubscriptionCache
import com.v2ray.ang.extension.matchesPattern
import com.v2ray.ang.extension.toastError
import com.v2ray.ang.handler.AngConfigManager
import com.v2ray.ang.handler.FavoritesManager
import com.v2ray.ang.handler.MmkvManager
import com.v2ray.ang.handler.SettingsManager
import com.v2ray.ang.util.LogUtil
import com.v2ray.ang.util.MessageUtil
import com.v2ray.ang.util.NetworkMeteredUtil
import com.v2ray.ang.util.NetworkServerTag
import com.v2ray.ang.util.Utils
import java.util.Collections
import java.util.regex.PatternSyntaxException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class MainViewModel(application: Application) : AndroidViewModel(application) {
    private var serverList = mutableListOf<String>() // MmkvManager.decodeServerList()
    var subscriptionId: String = MmkvManager.decodeSettingsString(AppConfig.CACHE_SUBSCRIPTION_ID, "").orEmpty()
    var keywordFilter = ""
    var currentNetworkKind: NetworkMeteredUtil.Kind = NetworkMeteredUtil.currentKind(application)

    fun refreshNetworkKind() {
        val kind = NetworkMeteredUtil.currentKind(getApplication())
        if (kind != currentNetworkKind) {
            currentNetworkKind = kind
            reloadServerList()
        }
    }
    val serversCache = mutableListOf<ServersCache>()
    val isRunning by lazy { MutableLiveData<Boolean>() }
    val updateListAction by lazy { MutableLiveData<Int>() }
    val updateTestResultAction by lazy { MutableLiveData<String>() }

    /** Servers with a measurement outstanding, so their rows can say so instead of showing 0. */
    val testingGuids by lazy { MutableLiveData<Set<String>>(emptySet()) }

    /** Fires whenever the subscription list itself changes (add/hide/remove/reorder) — lets
     *  Главное refresh its chip row immediately even while it's the backgrounded tab. */
    val subscriptionsChangedAction by lazy { MutableLiveData<Int>() }

    fun notifySubscriptionsChanged() {
        subscriptionsChangedAction.value = (subscriptionsChangedAction.value ?: 0) + 1
    }

    /**
     * Subscriptions being refreshed from a button right now. Held here rather than in a fragment
     * so both places with a refresh button — the card on Главное and the row on Подписки — spin
     * for the same request and neither can start a second one for it. Main thread only.
     */
    val refreshingSubscriptions by lazy { MutableLiveData<Set<String>>(emptySet()) }

    /** @return false when [subId] is already being refreshed, and the caller should do nothing. */
    fun beginSubscriptionRefresh(subId: String): Boolean {
        val current = refreshingSubscriptions.value.orEmpty()
        if (subId in current) return false
        refreshingSubscriptions.value = current + subId
        return true
    }

    fun endSubscriptionRefresh(subId: String) {
        refreshingSubscriptions.value = refreshingSubscriptions.value.orEmpty() - subId
    }

    /**
     * Refer to the official documentation for [registerReceiver](https://developer.android.com/reference/androidx/core/content/ContextCompat#registerReceiver(android.content.Context,android.content.BroadcastReceiver,android.content.IntentFilter,int):
     * `registerReceiver(Context, BroadcastReceiver, IntentFilter, int)`.
     */
    fun startListenBroadcast() {
        isRunning.value = false
        val mFilter = IntentFilter(AppConfig.BROADCAST_ACTION_ACTIVITY)
        ContextCompat.registerReceiver(getApplication(), mMsgReceiver, mFilter, Utils.receiverFlags())
        MessageUtil.sendMsg2Service(getApplication(), AppConfig.MSG_REGISTER_CLIENT, "")
    }

    /**
     * Called when the ViewModel is cleared.
     */
    override fun onCleared() {
        getApplication<AngApplication>().unregisterReceiver(mMsgReceiver)
        watchService(null)
        LogUtil.i(AppConfig.TAG, "Main ViewModel is cleared")
        super.onCleared()
    }

    /** The service process's token from its last "running" message, see [MessageUtil.aliveToken]. */
    private var serviceToken: IBinder? = null

    /**
     * The service process died without a word (a low-memory kill, a crash): the tunnel went with
     * it, so "connected" must not stay on screen while traffic goes out directly.
     */
    private val serviceDeath = IBinder.DeathRecipient {
        LogUtil.w(AppConfig.TAG, "Main ViewModel: the service process died")
        isRunning.postValue(false)
    }

    /** Hear of the death of the process behind [token]; null stops listening. Main thread only. */
    private fun watchService(token: IBinder?) {
        if (token === serviceToken) return
        serviceToken?.unlinkToDeath(serviceDeath, 0)
        serviceToken = null
        if (token == null) return
        try {
            token.linkToDeath(serviceDeath, 0)
            serviceToken = token
        } catch (e: RemoteException) {
            // Died between saying it runs and this line.
            isRunning.value = false
        }
    }

    /**
     * Reloads the server list based on current subscription filter.
     */
    fun reloadServerList() {
        serverList = if (subscriptionId.isEmpty()) {
            MmkvManager.decodeAllServerList()
        } else {
            MmkvManager.decodeServerList(subscriptionId)
        }

        updateCache()
        updateListAction.value = -1
    }

    /**
     * Removes a server by its GUID.
     * @param guid The GUID of the server to remove.
     */
    fun removeServer(guid: String) {
        serverList.remove(guid)
        MmkvManager.removeServer(guid)
        val index = getPosition(guid)
        if (index >= 0) {
            serversCache.removeAt(index)
        }
    }

    /**
     * Swaps the positions of two servers.
     * @param fromPosition The initial position of the server.
     * @param toPosition The target position of the server.
     */
    fun swapServer(fromPosition: Int, toPosition: Int) {
        if (subscriptionId.isEmpty()) {
            return
        }

        Collections.swap(serverList, fromPosition, toPosition)
        Collections.swap(serversCache, fromPosition, toPosition)

        MmkvManager.encodeServerList(serverList, subscriptionId)
    }

    /**
     * Updates the cache of servers.
     */
    @Synchronized
    fun updateCache() {
        serversCache.clear()
        val kw = keywordFilter.trim()
        val searchRegex = try {
            if (kw.isNotEmpty()) Regex(kw, setOf(RegexOption.IGNORE_CASE)) else null
        } catch (e: PatternSyntaxException) {
            null // Fallback to literal search if regex is invalid
        }
        // Decoded once in the provider's order, before the search filter and the favorites sort,
        // so a category header's count reflects the subscription, not the current view of it.
        val decoded = serverList.mapNotNull { guid ->
            MmkvManager.decodeServerConfig(guid)?.let { guid to it }
        }
        val categoryCounts = Utils.categoryMemberCounts(decoded.map { it.second })

        val filterByNetwork = MmkvManager.decodeSettingsBool(AppConfig.PREF_FILTER_SERVERS_BY_NETWORK, true)
        val selectedWhileRunning = if (isRunning.value == true) MmkvManager.getSelectServer() else null

        decoded.forEachIndexed { index, (guid, profile) ->
            if (filterByNetwork &&
                !Utils.isPlaceholderServerAddress(profile.server) &&
                guid != selectedWhileRunning &&
                !NetworkServerTag.isCompatible(profile.remarks, currentNetworkKind)
            ) {
                return@forEachIndexed
            }
            val item = ServersCache(guid, profile, categoryCounts[index])
            if (kw.isEmpty()) {
                serversCache.add(item)
                return@forEachIndexed
            }

            val remarks = profile.remarks
            val description = profile.description.orEmpty()
            val server = profile.server.orEmpty()
            val protocol = profile.configType.name
            if (remarks.matchesPattern(searchRegex, kw)
                || description.matchesPattern(searchRegex, kw)
                || server.matchesPattern(searchRegex, kw)
                || protocol.matchesPattern(searchRegex, kw)
            ) {
                serversCache.add(item)
            }
        }

        // Starred servers float to the top, overriding whatever order the provider sent. The sort
        // is stable, so within each group the provider's own ordering is left untouched. A
        // category header stays where it is even if it was starred before it was recognized as
        // one: moved to the top it would no longer head anything.
        val favorites = FavoritesManager.all()
        if (favorites.isNotEmpty()) {
            serversCache.sortBy {
                val starred = FavoritesManager.keyOf(it.profile) in favorites
                if (starred && !Utils.isPlaceholderServerAddress(it.profile.server)) 0 else 1
            }
        }
    }

    /**
     * Updates the configuration via subscription for all servers.
     * @return Detailed result of the subscription update operation.
     */
    fun updateConfigViaSubAll(): SubscriptionUpdateResult {
        if (subscriptionId.isEmpty()) {
            return AngConfigManager.updateConfigViaSubAll()
        } else {
            val subItem = MmkvManager.decodeSubscription(subscriptionId) ?: return SubscriptionUpdateResult()
            return AngConfigManager.updateConfigViaSub(SubscriptionCache(subscriptionId, subItem))
        }
    }


    /**
     * Tests the real ping for all servers.
     */
    fun testAllRealPing() {
        MessageUtil.sendMsg2TestService(
            getApplication(),
            TestServiceMessage(key = AppConfig.MSG_MEASURE_CONFIG_CANCEL)
        )
        val guids = serversCache.map { it.guid }
        MmkvManager.clearAllTestDelayResults(guids)
        testingGuids.value = guids.toSet()
        updateListAction.value = -1

        viewModelScope.launch(Dispatchers.Default) {
            if (serversCache.isEmpty()) {
                return@launch
            }
            MessageUtil.sendMsg2TestService(
                getApplication(),
                TestServiceMessage(
                    key = AppConfig.MSG_MEASURE_CONFIG_START,
                    subscriptionId = subscriptionId,
                    serverGuids = if (keywordFilter.isNotEmpty()) serversCache.map { it.guid } else emptyList()
                )
            )
        }
    }

    /**
     * Tests the real ping for one server, leaving every other result alone.
     *
     * The test service already accepts a list of GUIDs; a list of one is all a single measurement
     * needs, so this shares the whole worker path with the measure-everything button.
     */
    fun testSingleServerRealPing(guid: String) {
        if (guid.isBlank()) return
        MmkvManager.clearAllTestDelayResults(listOf(guid))
        testingGuids.value = testingGuids.value.orEmpty() + guid
        updateListAction.value = -1
        MessageUtil.sendMsg2TestService(
            getApplication(),
            TestServiceMessage(key = AppConfig.MSG_MEASURE_CONFIG_START, serverGuids = listOf(guid))
        )
    }

    /**
     * Tests the real ping for the current server.
     */
    fun testCurrentServerRealPing() {
        MessageUtil.sendMsg2Service(getApplication(), AppConfig.MSG_MEASURE_DELAY, "")
    }

    /**
     * Changes the subscription ID.
     * @param id The new subscription ID.
     */
    fun subscriptionIdChanged(id: String) {
        if (subscriptionId != id) {
            subscriptionId = id
            MmkvManager.encodeSettings(AppConfig.CACHE_SUBSCRIPTION_ID, subscriptionId)
        }
        reloadServerList()
    }

    /**
     * Gets the subscriptions.
     * @param context The context.
     * @return A pair of lists containing the subscription IDs and remarks.
     */
    fun getSubscriptions(context: Context): List<GroupMapItem> {
        val subscriptions = MmkvManager.decodeSubscriptions()
        if (subscriptionId.isNotEmpty()
            && !subscriptions.map { it.guid }.contains(subscriptionId)
        ) {
            subscriptionIdChanged("")
        }

        val groups = mutableListOf<GroupMapItem>()
        if (MmkvManager.decodeSettingsBool(AppConfig.PREF_GROUP_ALL_DISPLAY)) {
            groups.add(
                GroupMapItem(
                    id = "",
                    remarks = context.getString(R.string.filter_config_all)
                )
            )
        }
        subscriptions.forEach { sub ->
            groups.add(
                GroupMapItem(
                    id = sub.guid,
                    remarks = sub.subscription.remarks
                )
            )
        }
        return groups
    }

    /**
     * Gets the position of a server by its GUID.
     * @param guid The GUID of the server.
     * @return The position of the server.
     */
    fun getPosition(guid: String): Int {
        serversCache.forEachIndexed { index, it ->
            if (it.guid == guid)
                return index
        }
        return -1
    }


    /**
     * Removes all servers.
     * @return The number of removed servers.
     */
    fun removeAllServer(): Int {
        val count =
            if (subscriptionId.isEmpty() && keywordFilter.isEmpty()) {
                MmkvManager.removeAllServer()
            } else {
                val serversCopy = serversCache.toList()
                for (item in serversCopy) {
                    MmkvManager.removeServer(item.guid)
                }
                serversCache.toList().count()
            }
        return count
    }

    /**
     * Removes invalid servers.
     * @return The number of removed servers.
     */
    fun removeInvalidServer(): Int {
        var count = 0
        if (subscriptionId.isEmpty() && keywordFilter.isEmpty()) {
            count += MmkvManager.removeInvalidServer("")
        } else {
            val serversCopy = serversCache.toList()
            for (item in serversCopy) {
                count += MmkvManager.removeInvalidServer(item.guid)
            }
        }
        return count
    }

    /**
     * Sorts servers by their test results.
     */
    fun sortByTestResults() {
        if (subscriptionId.isEmpty()) {
            MmkvManager.decodeSubsList().forEach { guid ->
                sortByTestResultsForSub(guid)
            }
        } else {
            sortByTestResultsForSub(subscriptionId)
        }
    }

    /**
     * Sorts servers by their test results for a specific subscription.
     * @param subId The subscription ID to sort servers for.
     */
    private fun sortByTestResultsForSub(subId: String) {
        // Within each category: headers are never pinged, so sorting the whole list by delay
        // sent all of them to the bottom, under servers that belonged to other categories.
        val sortedServerList = Utils.sortWithinCategories(
            MmkvManager.decodeServerList(subId),
            isHeader = { guid -> Utils.isPlaceholderServerAddress(MmkvManager.decodeServerConfig(guid)?.server) },
            key = { guid ->
                val delay = MmkvManager.decodeServerAffiliationInfo(guid)?.testDelayMillis ?: 0L
                if (delay <= 0L) 999999 else delay
            },
        ).toMutableList()

        // Save the sorted list for this subscription
        MmkvManager.encodeServerList(sortedServerList, subId)
    }


    /**
     * Initializes assets.
     * @param assets The asset manager.
     */
    fun initAssets(assets: AssetManager) {
        viewModelScope.launch(Dispatchers.Default) {
            SettingsManager.initAssets(getApplication<AngApplication>(), assets)
        }
    }

    /**
     * Filters the configuration by a keyword.
     * @param keyword The keyword to filter by.
     */
    fun filterConfig(keyword: String) {
        if (keyword == keywordFilter) {
            return
        }
        keywordFilter = keyword
        reloadServerList()
    }

    fun findSubscriptionIdBySelect(): String? {
        // Get the selected server GUID
        val selectedGuid = MmkvManager.getSelectServer()
        if (selectedGuid.isNullOrEmpty()) {
            return null
        }

        val config = MmkvManager.decodeServerConfig(selectedGuid)
        return config?.subscriptionId
    }

    fun onTestsFinished() {
        viewModelScope.launch(Dispatchers.Default) {
            if (MmkvManager.decodeSettingsBool(AppConfig.PREF_AUTO_REMOVE_INVALID_AFTER_TEST)) {
                removeInvalidServer()
            }

            if (MmkvManager.decodeSettingsBool(AppConfig.PREF_AUTO_SORT_AFTER_TEST)) {
                sortByTestResults()
            }

            withContext(Dispatchers.Main) {
                reloadServerList()
            }
        }
    }

    private val mMsgReceiver = object : BroadcastReceiver() {
        override fun onReceive(ctx: Context?, intent: Intent?) {
            when (intent?.getIntExtra("key", 0)) {
                AppConfig.MSG_STATE_RUNNING -> {
                    isRunning.value = true
                    watchService(MessageUtil.aliveToken(intent))
                }

                AppConfig.MSG_STATE_NOT_RUNNING -> {
                    isRunning.value = false
                }

                AppConfig.MSG_STATE_START_SUCCESS -> {
                    // The toast is raised by the service, which is present on every path; showing
                    // it here too would double it up whenever the app happens to be open.
                    isRunning.value = true
                    watchService(MessageUtil.aliveToken(intent))
                }

                AppConfig.MSG_STATE_START_FAILURE -> {
                    val errorMessage = intent.getStringExtra("content")
                    if (!errorMessage.isNullOrBlank()) {
                        getApplication<AngApplication>().toastError(errorMessage)
                    } else {
                        getApplication<AngApplication>().toastError(R.string.toast_services_failure)
                    }
                    isRunning.value = false
                }

                AppConfig.MSG_STATE_STOP_SUCCESS -> {
                    isRunning.value = false
                }

                AppConfig.MSG_MEASURE_DELAY_SUCCESS -> {
                    updateTestResultAction.value = intent.getStringExtra("content")
                }

                AppConfig.MSG_MEASURE_CONFIG_SUCCESS -> {
                    val content = intent.getStringExtra("content")
                    content?.let { testingGuids.value = testingGuids.value.orEmpty() - it }
                    updateListAction.value = getPosition(content ?: "")
                }

                AppConfig.MSG_MEASURE_CONFIG_NOTIFY -> {
                    // Progress is shown on the rows themselves now — each one being measured
                    // carries a spinner — so a toast counting them was saying the same thing over
                    // the top of the list it was describing.
                }

                AppConfig.MSG_SUBSCRIPTION_UPDATED -> {
                    // A refresh — usually the background one, in another process — replaced
                    // every profile and its GUID. The cached list is now entirely stale.
                    reloadServerList()
                }

                AppConfig.MSG_MEASURE_CONFIG_FINISH -> {
                    // Nothing is outstanding once the run ends, including anything that failed
                    // without reporting a result — a spinner left turning would never stop.
                    testingGuids.value = emptySet()
                    val content = intent.getStringExtra("content")
                    if (content == "0") {
                        onTestsFinished()
                    }
                }
            }
        }
    }
}
