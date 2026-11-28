package com.v2ray.ang.ui

import android.graphics.Color
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import androidx.core.content.ContextCompat
import androidx.core.view.isVisible
import androidx.recyclerview.widget.RecyclerView
import com.google.android.material.color.MaterialColors
import com.v2ray.ang.R
import com.v2ray.ang.contracts.BaseAdapterListener
import com.v2ray.ang.core.RuleProcess
import com.v2ray.ang.databinding.ItemRecyclerRoutingSettingBinding
import com.v2ray.ang.helper.ItemTouchHelperAdapter
import com.v2ray.ang.helper.ItemTouchHelperViewHolder
import com.v2ray.ang.viewmodel.RoutingSettingsViewModel

class RoutingSettingRecyclerAdapter(
    private val viewModel: RoutingSettingsViewModel,
    private val adapterListener: BaseAdapterListener?
) : RecyclerView.Adapter<RoutingSettingRecyclerAdapter.MainViewHolder>(),
    ItemTouchHelperAdapter {

    override fun getItemCount() = viewModel.getAll().size

    override fun onBindViewHolder(holder: MainViewHolder, position: Int) {
        val rulesets = viewModel.getAll()
        val ruleset = rulesets[position]

        holder.itemRoutingSettingBinding.remarks.text = ruleset.remarks
        holder.itemRoutingSettingBinding.domainIp.text = (ruleset.domain ?: ruleset.ip ?: ruleset.process ?: ruleset.port)?.toString()
        holder.itemRoutingSettingBinding.outboundTag.text = ruleset.outboundTag
        holder.itemRoutingSettingBinding.outboundTag.setTextColor(
            ContextCompat.getColor(holder.itemView.context, outboundTagColor(ruleset.outboundTag))
        )
        holder.itemRoutingSettingBinding.chkEnable.isChecked = ruleset.enabled
        holder.itemRoutingSettingBinding.imgLocked.isVisible = ruleset.locked == true
        holder.itemView.setBackgroundColor(Color.TRANSPARENT)
        bindRuleState(holder, ruleset)

        holder.itemRoutingSettingBinding.layoutEdit.setOnClickListener {
            adapterListener?.onEdit("", position)
        }

        holder.itemRoutingSettingBinding.chkEnable.setOnCheckedChangeListener { it, isChecked ->
            if (!it.isPressed) return@setOnCheckedChangeListener
            ruleset.enabled = isChecked
            viewModel.update(position, ruleset)
        }
    }

    private fun bindRuleState(holder: MainViewHolder, ruleset: com.v2ray.ang.dto.entities.RulesetItem) {
        val row = holder.itemRoutingSettingBinding
        val plan = RuleProcess.forItem(holder.itemView.context, ruleset)
        val inactive = ruleset.enabled && plan.inactive
        row.infoContainer.alpha = if (inactive) 0.45f else 1f
        val reason = if (ruleset.enabled) reasonText(holder.itemView.context, plan) else null
        row.ruleReason.isVisible = reason != null
        row.ruleReason.text = reason
        if (reason != null) {
            val attr = if (inactive) androidx.appcompat.R.attr.colorError else com.google.android.material.R.attr.colorOnSurfaceVariant
            row.ruleReason.setTextColor(MaterialColors.getColor(row.ruleReason, attr))
        }
    }

    private fun reasonText(context: android.content.Context, plan: RuleProcess.Outcome): String? {
        val parts = ArrayList<String>(2)
        if (plan.missing.isNotEmpty()) {
            parts.add(context.getString(R.string.routing_rule_package_missing, plan.missing.joinToString(", ")))
        }
        if (plan.appsSkipped) {
            val id = when (RuleProcess.skipWhy()) {
                RuleProcess.SkipWhy.PROXY_ONLY -> R.string.routing_rule_apps_proxy_only
                RuleProcess.SkipWhy.OLD_ANDROID -> R.string.routing_rule_apps_old_android
                else -> if (plan.inactive) R.string.routing_rule_apps_tunnel_inactive else R.string.routing_rule_apps_tunnel
            }
            parts.add(context.getString(id))
        } else if (plan.inactive && plan.missing.isEmpty()) {
            parts.add(context.getString(R.string.routing_rule_no_conditions))
        }
        return parts.takeIf { it.isNotEmpty() }?.joinToString(" ")
    }

    private fun outboundTagColor(outboundTag: String?): Int = when (outboundTag?.lowercase()) {
        "block" -> R.color.colorPingRed
        "direct" -> R.color.colorPing
        else -> R.color.colorConfigType
    }

    override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): MainViewHolder {
        return MainViewHolder(
            ItemRecyclerRoutingSettingBinding.inflate(
                LayoutInflater.from(parent.context),
                parent,
                false
            )
        )
    }

    class MainViewHolder(val itemRoutingSettingBinding: ItemRecyclerRoutingSettingBinding) :
        BaseViewHolder(itemRoutingSettingBinding.root), ItemTouchHelperViewHolder

    open class BaseViewHolder(itemView: View) : RecyclerView.ViewHolder(itemView) {
        fun onItemSelected() {
            itemView.setBackgroundColor(Color.LTGRAY)
        }

        fun onItemClear() {
            itemView.setBackgroundColor(0)
        }
    }

    override fun onItemMove(fromPosition: Int, toPosition: Int): Boolean {
        viewModel.swap(fromPosition, toPosition)
        notifyItemMoved(fromPosition, toPosition)
        return true
    }

    override fun onItemMoveCompleted() {
        adapterListener?.onRefreshData()
    }

    override fun onItemDismiss(position: Int) {
    }
}
