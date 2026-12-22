package com.host39.headquarter

import android.content.Context
import org.json.JSONObject

/** How the last cycle went, for This Phone. */
internal class LastRun(
    /** When the hub last took a report, in milliseconds since the epoch; 0 before the first. */
    val reportedAt: Long,
    /** `active` or `pending` after a cycle that reached the hub. */
    val state: String?,
    /** Why the last cycle failed: `removed`, `unreachable` or `failed`. */
    val reason: String?,
) {
    companion object {
        private const val FILE = "last-run"
        private const val REPORTED = "reported"
        private const val STATE = "state"
        private const val REASON = "reason"

        fun load(context: Context): LastRun =
            with(context.getSharedPreferences(FILE, Context.MODE_PRIVATE)) {
                LastRun(getLong(REPORTED, 0), getString(STATE, null), getString(REASON, null))
            }

        fun save(context: Context, answer: JSONObject) {
            val state = answer.optJSONObject("ok")?.let { if (it.isNull("state")) null else it.getString("state") }
            context.getSharedPreferences(FILE, Context.MODE_PRIVATE).edit().run {
                if (state == "active") putLong(REPORTED, System.currentTimeMillis())
                putString(STATE, state)
                putString(REASON, if (answer.has("ok")) null else answer.optString("reason", "failed"))
                apply()
            }
        }

        fun clear(context: Context) {
            context.getSharedPreferences(FILE, Context.MODE_PRIVATE).edit().clear().apply()
        }
    }
}
