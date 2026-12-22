package com.host39.headquarter

import android.app.usage.UsageStatsManager
import android.content.Context
import android.os.PowerManager
import android.util.Log
import java.security.GeneralSecurityException
import org.json.JSONObject

/** Calls into the agent core with the paths, the seal key, the fields and the background limits. */
internal class Agent(private val context: Context) {
    /**
     * Redeems [token] with the hub at [hub] and schedules the periodic job. The keys of [policy]
     * count from the first message to the hub.
     */
    fun enroll(hub: String?, token: String?, policy: JSONObject? = null): JSONObject {
        val answer =
            call("enroll", fresh = true) {
                put("hub", hub)
                put("token", token)
                put("policy", policy)
            }
        answer.optJSONObject("ok")?.let { ReportJob.schedule(context, it.getLong("interval")) }
        return answer
    }

    /** One run: report, take settings and commands, and keep the job at the hub's interval. */
    fun cycle(): JSONObject {
        val answer = call("cycle")
        val ok = answer.optJSONObject("ok")
        LastRun.save(context, answer)
        when {
            ok != null -> ReportJob.schedule(context, ok.getLong("interval"))
            answer.optString("error") == NOT_ENROLLED -> ReportJob.cancel(context)
            else -> Log.w(TAG, "agent.android.cycle.failed ${answer.optString("error")}")
        }
        return answer
    }

    /** Changes keys of the device policy and moves the job to the interval that then counts. */
    fun setPolicy(change: JSONObject): JSONObject {
        val answer = call("policy-set") { put("policy", change) }
        val accepted = answer.optJSONObject("ok")?.optLong("interval") ?: return answer
        call("status").optJSONObject("ok")?.optLong("interval")?.let { asked ->
            ReportJob.schedule(context, maxOf(asked, accepted))
        }
        return answer
    }

    fun call(
        method: String,
        fresh: Boolean = false,
        fill: JSONObject.() -> Unit = {},
    ): JSONObject {
        val seal =
            try {
                Seal.key(context, fresh)
            } catch (error: GeneralSecurityException) {
                Log.w(TAG, "agent.android.seal.failed", error)
                return JSONObject().put("error", "The state cannot be opened on this phone; enroll again")
            }
        val request =
            JSONObject()
                .put("method", method)
                .put("files", context.filesDir.path)
                .put("state", context.noBackupFilesDir.path)
                .put("seal", seal)
                .put("snapshot", Fields(context).snapshot())
                .put("background", background())
        request.fill()
        val answer = Native.call(request.toString().toByteArray(Charsets.UTF_8))
        return JSONObject(String(answer, Charsets.UTF_8))
    }

    /** The App Standby bucket and the battery exemption, which the portal shows (ADR-013). */
    private fun background(): JSONObject? {
        val bucket =
            BUCKETS[context.getSystemService(UsageStatsManager::class.java).appStandbyBucket]
                ?: return null
        val exempt =
            context.getSystemService(PowerManager::class.java)
                .isIgnoringBatteryOptimizations(context.packageName)
        return JSONObject().put("bucket", bucket).put("exempt", exempt)
    }

    companion object {
        const val TAG = "Headquarter"
        const val NOT_ENROLLED = "Not enrolled"

        /** App Standby buckets by value; 5 is `STANDBY_BUCKET_EXEMPTED`, a system API constant. */
        private val BUCKETS =
            mapOf(
                5 to "exempted",
                UsageStatsManager.STANDBY_BUCKET_ACTIVE to "active",
                UsageStatsManager.STANDBY_BUCKET_WORKING_SET to "working_set",
                UsageStatsManager.STANDBY_BUCKET_FREQUENT to "frequent",
                UsageStatsManager.STANDBY_BUCKET_RARE to "rare",
                UsageStatsManager.STANDBY_BUCKET_RESTRICTED to "restricted",
            )
    }
}
