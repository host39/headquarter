package com.host39.headquarter

import android.content.ActivityNotFoundException
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.provider.MediaStore
import android.provider.Settings
import android.view.View
import android.view.ViewGroup
import android.widget.Button
import android.widget.Switch
import android.widget.TextView
import org.json.JSONObject

/** Enroll This Phone: the hub's address and the token, typed or from the portal's code. */
internal class Enroll(private val main: Main) {
    val view: View = View.inflate(main, R.layout.enroll, null)
    private val hub = view.findViewById<TextView>(R.id.hub)
    private val token = view.findViewById<TextView>(R.id.token)
    private val problem = view.findViewById<TextView>(R.id.problem)
    private val button = view.findViewById<Button>(R.id.enroll)
    private val readOnly: Switch
    private var portal: String? = null

    init {
        val name = Settings.Global.getString(main.contentResolver, Settings.Global.DEVICE_NAME)
        view.findViewById<TextView>(R.id.intro).text =
            main.getString(R.string.enroll_note, name ?: Build.MODEL)
        with(view.findViewById<ViewGroup>(R.id.choices)) {
            readOnly =
                addSwitch(main.getString(R.string.read_only), main.getString(R.string.read_only_note), true) {}
            addSwitch(main.getString(R.string.location), main.getString(R.string.location_note), false)
            addSwitch(main.getString(R.string.calls), main.getString(R.string.calls_note), false)
        }
        view.findViewById<View>(R.id.scan).setOnClickListener { scan() }
        button.setOnClickListener { enroll() }
    }

    /** Takes over what the portal's code says. The person still checks it and presses the button. */
    fun fill(link: Uri) {
        if (link.isOpaque) return
        link.getQueryParameter("hub")?.let(hub::setText)
        link.getQueryParameter("token")?.let(token::setText)
        portal = link.getQueryParameter("portal")
    }

    /** The phone's own camera app reads the code, so this app asks for no camera permission. */
    private fun scan() {
        try {
            main.startActivity(Intent(MediaStore.INTENT_ACTION_STILL_IMAGE_CAMERA))
        } catch (_: ActivityNotFoundException) {
            problem.showText(main.getString(R.string.no_camera))
        }
    }

    private fun enroll() {
        val address = hub.text.toString().trim()
        val secret = token.text.toString().trim()
        if (address.isEmpty() || secret.isEmpty()) {
            problem.showText(main.getString(R.string.needs_both))
            return
        }
        problem.showText(null)
        button.isEnabled = false
        button.setText(R.string.enrolling)
        val policy = JSONObject().put("read_only", readOnly.isChecked)
        main.run({ agent ->
            agent.enroll(if (':' in address) address else "$address:$PORT", secret, policy).also { answer ->
                if (answer.has("ok")) {
                    LastRun.clear(main)
                    agent.cycle()
                }
            }
        }) { answer ->
            button.isEnabled = true
            button.setText(R.string.enroll)
            if (answer.has("ok")) {
                Portal.save(main, portalOf(address))
                token.text = null
                main.showPhone()
            } else {
                problem.showText(explain(answer))
            }
        }
    }

    /**
     * The portal of the hub at [address]. A link may add the portal's port. One that names another
     * host is ignored: the form does not show it, and people sign in there.
     */
    private fun portalOf(address: String): String {
        val host = Uri.parse("https://$address").host
        return portal?.takeIf { Uri.parse(it).host.equals(host, ignoreCase = true) } ?: "https://$host"
    }

    private fun explain(answer: JSONObject): String =
        when (answer.optString("reason")) {
            "unreachable" -> main.getString(R.string.unreachable)
            // `agent.hub.status 422 <the hub's message>`
            else -> answer.optString("error").replace(Regex("^agent\\.hub\\.status \\d+ "), "")
        }

    private companion object {
        /** The hub's default port for devices. */
        const val PORT = 3443
    }
}
