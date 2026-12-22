package com.host39.headquarter

import android.annotation.SuppressLint
import android.annotation.TargetApi
import android.app.Activity
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.view.View
import android.view.ViewGroup
import android.widget.TextView
import android.widget.Toast
import android.window.OnBackInvokedCallback
import android.window.OnBackInvokedDispatcher
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors

/**
 * The app's one window (ADR-015): Enroll This Phone until the phone is enrolled, then This Phone,
 * and the portal behind the other places of the bar. In the portal the web app draws the bar.
 */
internal class Main : Activity() {
    private lateinit var agent: Agent
    private lateinit var portal: Portal
    private lateinit var phone: Phone
    private lateinit var enroll: Enroll

    /** The agent's calls wait for its files and the network, one after the other. */
    private lateinit var worker: ExecutorService
    private var shown: View? = null
    private var back: OnBackInvokedCallback? = null

    override fun onCreate(state: Bundle?) {
        super.onCreate(state)
        setContentView(R.layout.main)
        worker = Executors.newSingleThreadExecutor()
        agent = Agent(this)
        portal = Portal(this)
        phone = Phone(this)
        enroll = Enroll(this)
        // A rotated window gets the intent that opened it again, which it has already followed.
        val link = intent.data.takeIf { state == null }
        run({ it.call("status") }) { status ->
            when {
                status.optJSONObject("ok")?.optBoolean("enrolled") != true -> {
                    show(enroll.view)
                    link?.let(enroll::fill)
                }
                else -> {
                    showPhone()
                    link?.let(::follow)
                }
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        intent.data?.let(::follow)
    }

    override fun onResume() {
        super.onResume()
        if (shown === phone.view) phone.refresh()
    }

    override fun onDestroy() {
        worker.shutdown()
        portal.web.destroy()
        super.onDestroy()
    }

    /** Runs [call] away from the main thread and hands its answer to [done], unless the window is gone. */
    fun <T> run(call: (Agent) -> T, done: (T) -> Unit) {
        worker.execute {
            val answer = call(agent)
            runOnUiThread { if (!isDestroyed) done(answer) }
        }
    }

    /** The link of an enrollment code. An enrolled phone keeps its enrollment. */
    private fun follow(link: Uri) {
        if (shown === enroll.view) {
            enroll.fill(link)
        } else {
            Toast.makeText(this, R.string.already_enrolled, Toast.LENGTH_LONG).show()
        }
    }

    fun showPhone() {
        show(phone.view)
        phone.refresh()
    }

    fun showEnroll() = show(enroll.view)

    /** The bar under This Phone, and under the portal while the web app does not show. */
    fun showBar(visible: Boolean) {
        val bar = findViewById<ViewGroup>(R.id.places)
        bar.visibility = if (visible) View.VISIBLE else View.GONE
        if (!visible) return
        bar.removeAllViews()
        val places = portal.places()
        for (place in Place.entries) {
            if (place.path != null && place.path !in places) continue
            val item = layoutInflater.inflate(R.layout.place, bar, false) as TextView
            item.setText(place.label)
            item.setCompoundDrawablesRelativeWithIntrinsicBounds(0, place.icon, 0, 0)
            item.compoundDrawableTintList = item.textColors
            item.isSelected = place.path == null && shown === phone.view
            item.setOnClickListener {
                if (place.path == null) {
                    showPhone()
                } else {
                    show(portal.view)
                    portal.open(place.path)
                }
            }
            bar.addView(item)
        }
    }

    private fun show(view: View) {
        val screen = findViewById<ViewGroup>(R.id.screen)
        if (shown !== view) {
            screen.removeAllViews()
            screen.addView(view)
            shown = view
        }
        showBar(view === phone.view)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) catchBack(view === portal.view)
    }

    /** Back inside the portal walks its history, then returns to This Phone. */
    private fun leavePortal() {
        if (portal.web.canGoBack()) portal.web.goBack() else showPhone()
    }

    @SuppressLint("GestureBackNavigation") // Android 12 only; later versions use the callback.
    @Deprecated("Deprecated in Activity")
    override fun onBackPressed() {
        @Suppress("DEPRECATION")
        if (shown === portal.view) leavePortal() else super.onBackPressed()
    }

    @TargetApi(Build.VERSION_CODES.TIRAMISU)
    private fun catchBack(catch: Boolean) {
        back?.let(onBackInvokedDispatcher::unregisterOnBackInvokedCallback)
        back = if (catch) OnBackInvokedCallback(::leavePortal) else null
        back?.let {
            onBackInvokedDispatcher.registerOnBackInvokedCallback(
                OnBackInvokedDispatcher.PRIORITY_DEFAULT,
                it,
            )
        }
    }
}
