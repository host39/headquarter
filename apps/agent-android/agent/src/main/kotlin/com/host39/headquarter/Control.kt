package com.host39.headquarter

import android.Manifest
import android.content.ContentProvider
import android.content.ContentValues
import android.content.pm.PackageManager
import android.database.Cursor
import android.net.Uri
import android.os.Bundle
import org.json.JSONException
import org.json.JSONObject

/**
 * Enrollment and the device policy without screens (ADR-013): `adb shell content call --uri
 * content://<applicationId>.control --method <method> [--arg <arg>] [--extra token:s:<token>]`.
 * The answer is the bundle's `result`, JSON.
 *
 * - `enroll`: `--arg` is the hub's `host:port`, the token comes as the `token` extra.
 * - `status`, `policy-get`, `report-now` (one cycle now), `disconnect`.
 * - `policy-set`: `--arg` is JSON with `fields`, `read_only` or `interval`; `null` resets a key.
 *
 * `call()` is not covered by the provider's permission attribute, so it checks DUMP itself: the
 * adb shell holds it and no installed app can.
 */
class Control : ContentProvider() {
    override fun onCreate(): Boolean = true

    override fun call(method: String, arg: String?, extras: Bundle?): Bundle {
        val context = requireContext()
        if (context.checkCallingPermission(Manifest.permission.DUMP) != PackageManager.PERMISSION_GRANTED) {
            throw SecurityException("Only adb may call the Headquarter agent")
        }
        val agent = Agent(context)
        val answer =
            when (method) {
                "enroll" -> agent.enroll(arg, extras?.getString("token"))
                "status" -> agent.status()
                "policy-get" -> agent.policy()
                "policy-set" ->
                    try {
                        agent.setPolicy(JSONObject(arg ?: ""))
                    } catch (error: JSONException) {
                        JSONObject().put("error", "The policy is not JSON: ${error.message}")
                    }
                "report-now" -> agent.reportNow()
                "disconnect" -> agent.disconnect()
                else ->
                    JSONObject().put(
                        "error",
                        "Unknown method $method; one of enroll, status, policy-get, policy-set, report-now, disconnect",
                    )
            }
        return Bundle().apply { putString("result", answer.toString()) }
    }

    override fun query(
        uri: Uri,
        projection: Array<out String>?,
        selection: String?,
        selectionArgs: Array<out String>?,
        sortOrder: String?,
    ): Cursor? = null

    override fun getType(uri: Uri): String? = null

    override fun insert(uri: Uri, values: ContentValues?): Uri? = null

    override fun delete(uri: Uri, selection: String?, selectionArgs: Array<out String>?): Int = 0

    override fun update(
        uri: Uri,
        values: ContentValues?,
        selection: String?,
        selectionArgs: Array<out String>?,
    ): Int = 0
}
