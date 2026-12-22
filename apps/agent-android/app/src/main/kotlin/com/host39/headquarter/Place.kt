package com.host39.headquarter

import android.content.res.ColorStateList
import android.content.res.Resources
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.Switch
import android.widget.TextView

/** The places of the bar, in order. [path] is the portal's address of a place; This Phone has none. */
internal enum class Place(val path: String?, val label: Int, val icon: Int) {
    HOME("/", R.string.home, R.drawable.home),
    DEVICES("/devices", R.string.devices, R.drawable.devices),
    APPS("/apps", R.string.apps, R.drawable.apps),
    PHONE(null, R.string.this_phone, R.drawable.phone),
    SETTINGS("/settings", R.string.settings, R.drawable.settings),
}

/** Shows [text], or hides the view without one. */
internal fun TextView.showText(text: CharSequence?) {
    this.text = text
    visibility = if (text.isNullOrEmpty()) View.GONE else View.VISIBLE
}

/** Adds a switch to this card. Without [change] it cannot be moved. */
internal fun ViewGroup.addSwitch(
    name: String,
    note: String?,
    on: Boolean,
    change: ((Boolean) -> Unit)? = null,
): Switch {
    val row = LayoutInflater.from(context).inflate(R.layout.row, this, false)
    row.findViewById<TextView>(R.id.name).text = name
    row.findViewById<TextView>(R.id.note).showText(note)
    val toggle = row.findViewById<Switch>(R.id.toggle)
    toggle.contentDescription = name
    toggle.isChecked = on
    toggle.isEnabled = change != null
    // Theme.DeviceDefault tints switches with the system's own colors.
    toggle.trackTintList = colors(resources, R.color.track)
    toggle.thumbTintList = colors(resources, R.color.surface)
    change?.let { toggle.setOnCheckedChangeListener { _, checked -> it(checked) } }
    addView(row)
    return toggle
}

private fun ViewGroup.colors(resources: Resources, id: Int): ColorStateList =
    resources.getColorStateList(id, context.theme)
