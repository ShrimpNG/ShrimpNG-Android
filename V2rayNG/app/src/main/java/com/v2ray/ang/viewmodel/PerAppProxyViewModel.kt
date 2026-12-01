package com.v2ray.ang.viewmodel

import androidx.lifecycle.ViewModel


class PerAppProxyViewModel internal constructor(
    initialSelection: Set<String>,
    private val persistSelection: (Set<String>) -> Unit,
) : ViewModel() {
    private val selectedPackages = initialSelection.toMutableSet()

    fun contains(packageName: String): Boolean = packageName in selectedPackages

    fun getAll(): Set<String> = selectedPackages.toSet()

    fun loadSelection(selection: Set<String>) {
        selectedPackages.clear()
        selectedPackages.addAll(selection)
    }

    fun add(packageName: String): Boolean {
        val changed = selectedPackages.add(packageName)
        if (changed) {
            save()
        }
        return changed
    }

    fun remove(packageName: String): Boolean {
        val changed = selectedPackages.remove(packageName)
        if (changed) {
            save()
        }
        return changed
    }

    fun toggle(packageName: String) {
        if (contains(packageName)) {
            remove(packageName)
        } else {
            add(packageName)
        }
    }

    fun addAll(packages: Collection<String>) {
        if (selectedPackages.addAll(packages)) {
            save()
        }
    }

    fun removeAll(packages: Collection<String>) {
        if (selectedPackages.removeAll(packages.toSet())) {
            save()
        }
    }

    fun invert(packages: Set<String>) {
        if (packages.isEmpty()) return
        packages.forEach { if (!selectedPackages.remove(it)) selectedPackages.add(it) }
        save()
    }

    fun clear() {
        if (selectedPackages.isNotEmpty()) {
            selectedPackages.clear()
            save()
        }
    }

    private fun save() {
        // Write an empty set too: only a missing preference falls back to the preset.
        persistSelection(selectedPackages)
    }
}