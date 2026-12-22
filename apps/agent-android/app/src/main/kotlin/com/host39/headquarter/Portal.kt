package com.host39.headquarter

import android.annotation.SuppressLint
import android.content.ActivityNotFoundException
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.net.http.SslError
import android.view.View
import android.webkit.SslErrorHandler
import android.webkit.WebResourceError
import android.webkit.WebResourceRequest
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.TextView

/**
 * The hub's own web app for the places other than This Phone. It knows from the user agent that it
 * runs here and adds This Phone to its bar, a link to `headquarter://this-phone` that carries the
 * places the person's role may open. Nothing of the agent is reachable from the page.
 */
internal class Portal(private val main: Main) {
    val view: View = View.inflate(main, R.layout.portal, null)
    val web: WebView = view.findViewById(R.id.web)
    private val failed = view.findViewById<View>(R.id.failed)
    private val address = view.findViewById<TextView>(R.id.address)
    private val problem = view.findViewById<TextView>(R.id.problem)
    private val preferences = main.getSharedPreferences(FILE, Context.MODE_PRIVATE)
    private var path = "/"

    init {
        @SuppressLint("SetJavaScriptEnabled") // The portal is the hub's own React app.
        web.settings.javaScriptEnabled = true
        web.settings.domStorageEnabled = true
        web.settings.allowContentAccess = false
        web.settings.userAgentString += " HeadquarterAndroid"
        web.setBackgroundColor(main.getColor(R.color.canvas))
        web.webViewClient = Client()
        view.findViewById<View>(R.id.open).setOnClickListener {
            save(main, address.text.toString())
            open(path)
        }
    }

    /** The portal's places for this person, every one until the portal said which. */
    fun places(): Set<String> =
        preferences.getStringSet(PLACES, null) ?: Place.entries.mapNotNullTo(HashSet()) { it.path }

    fun open(path: String) {
        this.path = path
        val origin = origin()
        address.text = origin
        if (origin == null) return fail(null)
        failed.visibility = View.GONE
        main.showBar(false)
        web.loadUrl(origin + path)
    }

    private fun origin(): String? = preferences.getString(ADDRESS, null)

    private fun fail(text: String?) {
        problem.showText(text)
        failed.visibility = View.VISIBLE
        main.showBar(true)
    }

    private inner class Client : WebViewClient() {
        override fun shouldOverrideUrlLoading(view: WebView, request: WebResourceRequest): Boolean {
            val link = request.url
            if (link.scheme == "headquarter") {
                if (link.host == "this-phone") {
                    link.getQueryParameter("places")?.let {
                        preferences.edit().putStringSet(PLACES, it.split(',').toSet()).apply()
                    }
                    main.showPhone()
                }
                return true
            }
            if (originOf(link) == origin()) return false
            if (request.hasGesture() && link.scheme in OUTSIDE) {
                try {
                    main.startActivity(Intent(Intent.ACTION_VIEW, link))
                } catch (_: ActivityNotFoundException) {
                    // No app opens it, so the page stays.
                }
            }
            return true
        }

        override fun onReceivedError(view: WebView, request: WebResourceRequest, error: WebResourceError) {
            if (request.isForMainFrame) fail(error.description.toString())
        }

        override fun onReceivedSslError(view: WebView, handler: SslErrorHandler, error: SslError) {
            handler.cancel()
            fail(main.getString(R.string.portal_untrusted, Uri.parse(error.url).host))
        }
    }

    companion object {
        private const val FILE = "portal"
        private const val ADDRESS = "address"
        private const val PLACES = "places"

        /** What a page's link may open in other apps. */
        private val OUTSIDE = setOf("https", "http", "mailto")

        /** Keeps the origin of [address], HTTPS whatever was typed. */
        fun save(context: Context, address: String) {
            val origin = originOf(Uri.parse("https://" + address.trim().substringAfter("://")))
            context.getSharedPreferences(FILE, Context.MODE_PRIVATE).edit().run {
                putString(ADDRESS, origin)
                remove(PLACES)
                apply()
            }
        }

        private fun originOf(link: Uri): String? =
            link.host?.takeIf { it.isNotEmpty() }?.let { host ->
                val port = link.port.takeIf { it != -1 }?.let { ":$it" } ?: ""
                "${link.scheme}://$host$port"
            }
    }
}
