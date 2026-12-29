package com.host39.headquarter

import android.content.Intent
import android.content.res.ColorStateList
import android.net.Uri
import android.os.Build
import android.os.PowerManager
import android.provider.Settings
import android.text.format.DateUtils
import android.view.View
import android.view.ViewGroup
import android.widget.Button
import android.widget.RadioGroup
import android.widget.TextView
import org.json.JSONArray
import org.json.JSONObject

/** This Phone: the connection, how often it reports, and the device policy as switches. */
internal class Phone(private val main: Main) {
    val view: View = View.inflate(main, R.layout.phone, null)
    private val cadence = view.findViewById<RadioGroup>(R.id.cadence)
    private val report = view.findViewById<Button>(R.id.report)
    private val fields = view.findViewById<ViewGroup>(R.id.fields)
    private val explanation = view.findViewById<TextView>(R.id.explanation)

    init {
        report.setOnClickListener { reportNow() }
        view.findViewById<View>(R.id.again).setOnClickListener { main.showEnroll() }
        view.findViewById<View>(R.id.unrestrict).setOnClickListener {
            main.startActivity(
                Intent(
                    Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                    Uri.fromParts("package", main.packageName, null),
                ),
            )
        }
    }

    /** Reads the state again; it changes while the job runs in the background. */
    fun refresh() {
        main.run({ agent -> Triple(agent.status(), agent.policy(), agent.lastReport()) }) { (status, policy, last) ->
            show(status.optJSONObject("ok") ?: JSONObject(), policy.optJSONObject("ok") ?: JSONObject(), last)
        }
    }

    private fun show(status: JSONObject, policy: JSONObject, last: Agent.Report) {
        val name = Settings.Global.getString(main.contentResolver, Settings.Global.DEVICE_NAME) ?: Build.MODEL
        view.findViewById<TextView>(R.id.subtitle).text =
            if (policy.optBoolean("read_only")) "$name · ${main.getString(R.string.read_only)}" else name
        view.findViewById<TextView>(R.id.hub).text = status.optString("hub")
        showConnection(status, last)
        showCadence(status.optLong("interval"), policy.optLong("interval"))
        showFields(policy)
        val exempt =
            main.getSystemService(PowerManager::class.java).isIgnoringBatteryOptimizations(main.packageName)
        view.findViewById<View>(R.id.battery).visibility = if (exempt) View.GONE else View.VISIBLE
    }

    private fun showConnection(status: JSONObject, last: Agent.Report) {
        view.findViewById<TextView>(R.id.reported).text =
            if (last.reportedAt == 0L) {
                main.getString(R.string.no_report)
            } else {
                val ago =
                    DateUtils.getRelativeTimeSpanString(
                        last.reportedAt,
                        System.currentTimeMillis(),
                        DateUtils.MINUTE_IN_MILLIS,
                    )
                main.getString(R.string.last_report, ago)
            }
        val removed = last.reason == "removed"
        val (label, text, tint) =
            when {
                removed -> Triple(R.string.removed, R.color.down_fg, R.color.down_tint)
                last.reason != null -> Triple(R.string.not_connected, R.color.down_fg, R.color.down_tint)
                last.state == "active" -> Triple(R.string.connected, R.color.up_fg, R.color.up_tint)
                last.state == "pending" -> Triple(R.string.waiting, R.color.degraded_fg, R.color.degraded_tint)
                else -> Triple(R.string.not_yet, R.color.muted, R.color.divider)
            }
        with(view.findViewById<TextView>(R.id.state)) {
            setText(label)
            setTextColor(main.getColor(text))
            backgroundTintList = ColorStateList.valueOf(main.getColor(tint))
        }
        explanation.showText(
            when {
                removed -> main.getString(R.string.removed_note)
                last.reason == "unreachable" -> main.getString(R.string.unreachable)
                last.state == "pending" ->
                    main.getString(R.string.fingerprint, status.optString("fingerprint"))
                else -> null
            },
        )
        view.findViewById<View>(R.id.again).visibility = if (removed) View.VISIBLE else View.GONE
        view.findViewById<View>(R.id.controls).visibility = if (removed) View.GONE else View.VISIBLE
    }

    /** [asked] is the hub's interval, [accepted] the shortest this phone accepts; the longer counts. */
    private fun showCadence(asked: Long, accepted: Long) {
        cadence.setOnCheckedChangeListener(null)
        cadence.check(if (maxOf(asked, accepted) >= HOUR) R.id.hour else R.id.quarter)
        cadence.setOnCheckedChangeListener { _, id ->
            val seconds = if (id == R.id.hour) HOUR else null
            setPolicy("interval", seconds ?: JSONObject.NULL) {
                if (seconds == null && asked >= HOUR) {
                    explanation.showText(minutes(asked))
                    showCadence(asked, 0)
                } else {
                    refresh()
                }
            }
        }
    }

    private fun minutes(seconds: Long): String {
        val minutes = (seconds / 60).toInt()
        return main.resources.getQuantityString(R.plurals.hub_slower, minutes, minutes)
    }

    private fun showFields(policy: JSONObject) {
        // The heading stays.
        fields.removeViews(1, fields.childCount - 1)
        fields.addSwitch(main.getString(R.string.last_seen), main.getString(R.string.always), true)
        val device = policy.optJSONObject("device") ?: JSONObject()
        val unavailable = device.optJSONArray("unavailable").strings()
        // Without a list of its own the phone allows every field.
        val allowed = (policy.optJSONArray("fields") ?: policy.optJSONArray("supported")).strings()
        val supported = policy.optJSONArray("supported").strings()
        val shared = policy.optJSONArray("shared").strings()
        val ids = main.resources.getStringArray(R.array.fields)
        val names = main.resources.getStringArray(R.array.field_names)
        for ((id, name) in ids.zip(names)) {
            if (id !in supported) continue
            if (id in unavailable) {
                fields.addSwitch(name, main.getString(R.string.no_source), false)
                continue
            }
            val on = id in allowed
            val note = if (on && id !in shared) main.getString(R.string.off_on_hub) else null
            fields.addSwitch(name, note, on) { checked ->
                val next = if (checked) allowed + id else allowed - id
                val all = next.containsAll(supported)
                setPolicy("fields", if (all) JSONObject.NULL else JSONArray(next)) { refresh() }
            }
        }
        fields.addSwitch(main.getString(R.string.location), main.getString(R.string.location_note), false)
        fields.addSwitch(main.getString(R.string.calls), main.getString(R.string.calls_note), false)
    }

    private fun setPolicy(key: String, value: Any, done: () -> Unit) {
        val change = JSONObject().put(key, value)
        main.run({ agent -> agent.setPolicy(change) }) { done() }
    }

    private fun reportNow() {
        report.isEnabled = false
        report.setText(R.string.reporting)
        main.run({ agent -> agent.reportNow() }) {
            report.isEnabled = true
            report.setText(R.string.report_now)
            refresh()
        }
    }

    private fun JSONArray?.strings(): Set<String> =
        if (this == null) emptySet() else (0 until length()).mapTo(LinkedHashSet(), ::getString)

    private companion object {
        const val HOUR = 3600L
    }
}
