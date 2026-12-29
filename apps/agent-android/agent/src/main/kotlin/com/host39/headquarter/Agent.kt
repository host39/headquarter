package com.host39.headquarter

import android.app.usage.UsageStatsManager
import android.content.Context
import android.os.PowerManager
import android.util.Log
import java.io.File
import java.security.GeneralSecurityException
import org.json.JSONObject

/**
 * The Android device agent. Call these synchronous operations on a worker thread.
 * Operations answer with an `ok` value or an `error` message and optional `reason`.
 */
class Agent(context: Context) {
    private val context = context.applicationContext

    // Keep an installed standalone app's enrollment. Embedders get dedicated directories.
    private val standalone = this.context.packageName == STANDALONE
    private val noBackup = this.context.noBackupFilesDir
    private val state = if (standalone) noBackup else File(noBackup, "headquarter-agent")
    private val files = if (standalone) this.context.filesDir else state

    data class Report(val reportedAt: Long, val state: String?, val reason: String?)

    /**
     * Redeems [token] with the hub at [hub] and schedules the periodic job. The keys of [policy]
     * count from the first message to the hub.
     */
    fun enroll(hub: String?, token: String?, policy: JSONObject? = null): JSONObject = synchronized(operations) {
        val answer =
            call("enroll", fresh = true) {
                put("hub", hub)
                put("token", token)
                put("policy", policy)
            }
        answer.optJSONObject("ok")?.let {
            LastRun.clear(context)
            ReportJob.schedule(context, it.getLong("interval"))
        }
        answer
    }

    /** One run: report, take settings and commands, and keep the job at the hub's interval. */
    fun reportNow(): JSONObject = synchronized(operations) {
        val answer = call("cycle")
        val ok = answer.optJSONObject("ok")
        LastRun.save(context, answer)
        when {
            ok != null -> ReportJob.schedule(context, ok.getLong("interval"))
            answer.optString("error") == NOT_ENROLLED -> ReportJob.cancel(context)
            else -> Log.w(TAG, "agent.android.cycle.failed ${answer.optString("error")}")
        }
        answer
    }

    /** Changes keys of the device policy and moves the job to the interval that then counts. */
    fun setPolicy(change: JSONObject): JSONObject = synchronized(operations) {
        val answer = call("policy-set") { put("policy", change) }
        val accepted = answer.optJSONObject("ok")?.optLong("interval") ?: return@synchronized answer
        call("status").optJSONObject("ok")?.optLong("interval")?.let { asked ->
            ReportJob.schedule(context, maxOf(asked, accepted))
        }
        answer
    }

    /** Reads this app's enrollment and the hub's current settings. */
    fun status(): JSONObject = synchronized(operations) { call("status") }

    /** Reads the device policy and fields supported on this phone. */
    fun policy(): JSONObject = synchronized(operations) { call("policy-get") }

    /** The last report seen by this app. A timestamp of zero means none was accepted. */
    fun lastReport(): Report = synchronized(operations) {
        LastRun.load(context).let { Report(it.reportedAt, it.state, it.reason) }
    }

    /** Stops reporting and discards local enrollment. The hub's device record remains. */
    fun disconnect(): JSONObject = synchronized(operations) {
        ReportJob.cancel(context)
        val answer = native(
            JSONObject().put("method", "disconnect").put("files", files.path).put("state", state.path),
        )
        if (answer.has("ok")) LastRun.clear(context)
        answer
    }

    private fun call(
        method: String,
        fresh: Boolean = false,
        fill: JSONObject.() -> Unit = {},
    ): JSONObject {
        val seal =
            try {
                if ((!files.isDirectory && !files.mkdirs()) || (!state.isDirectory && !state.mkdirs())) {
                    throw GeneralSecurityException("agent.android.storage.unavailable")
                }
                Seal.key(state, fresh)
            } catch (error: GeneralSecurityException) {
                Log.w(TAG, "agent.android.seal.failed", error)
                return JSONObject().put("error", "The state cannot be opened on this phone; enroll again")
            }
        val request =
            JSONObject()
                .put("method", method)
                .put("files", files.path)
                .put("state", state.path)
                .put("seal", seal)
                .put("snapshot", Fields(context).snapshot())
                .put("background", background())
        request.fill()
        return native(request)
    }

    private fun native(request: JSONObject): JSONObject {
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
        internal const val TAG = "Headquarter"
        internal const val STANDALONE = "com.host39.headquarter"
        private const val NOT_ENROLLED = "Not enrolled"
        private val operations = Any()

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
