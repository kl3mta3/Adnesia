package com.adnesia.android

import android.content.Intent
import android.net.Uri
import android.net.http.SslError
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.util.Log
import android.util.Patterns
import android.view.View
import android.view.ViewGroup
import android.view.WindowManager
import android.webkit.SslErrorHandler
import android.webkit.WebChromeClient
import android.webkit.WebResourceRequest
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.FrameLayout
import android.widget.TextView
import androidx.activity.OnBackPressedCallback
import androidx.appcompat.app.AppCompatActivity
import androidx.webkit.ProxyConfig
import androidx.webkit.ProxyController
import androidx.webkit.WebViewFeature
import java.io.ByteArrayInputStream
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import kotlin.concurrent.thread

/**
 * The share-sheet player: YouTube links shared or tapped open here, in a
 * WebView routed through the core's always-intercepting proxy port, so the
 * page gets the same cosmetic rules and player-response strip as the browser
 * version on Windows. The native YouTube app cannot be filtered by anyone
 * (it does not trust user certificates); this is the same answer AdGuard
 * gives, built from code Adnesia already had.
 */
class PlayerActivity : AppCompatActivity() {
    private lateinit var web: WebView
    private lateinit var statusText: TextView
    private lateinit var fullscreen: FrameLayout
    private var customView: View? = null
    private var customCallback: WebChromeClient.CustomViewCallback? = null
    private val handler = Handler(Looper.getMainLooper())
    private var caCert: X509Certificate? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setTheme(R.style.Theme_Adnesia_Player)
        setContentView(R.layout.activity_player)
        web = findViewById(R.id.player)
        statusText = findViewById(R.id.playerStatus)
        fullscreen = findViewById(R.id.fullscreenContainer)

        val url = urlFrom(intent)
        if (url == null) {
            statusText.setText(R.string.player_no_url)
            return
        }

        with(web.settings) {
            javaScriptEnabled = true
            domStorageEnabled = true
            mediaPlaybackRequiresUserGesture = false
            loadWithOverviewMode = true
            useWideViewPort = true
        }
        web.webViewClient = object : WebViewClient() {
            override fun shouldOverrideUrlLoading(view: WebView, request: WebResourceRequest): Boolean = false

            override fun onReceivedSslError(view: WebView, handler: SslErrorHandler, error: SslError) {
                if (signedByOurCA(error)) handler.proceed() else handler.cancel()
            }
        }
        web.webChromeClient = object : WebChromeClient() {
            override fun onShowCustomView(view: View, callback: CustomViewCallback) {
                customView?.let { callback.onCustomViewHidden(); return }
                customView = view
                customCallback = callback
                fullscreen.addView(view, ViewGroup.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT))
                fullscreen.visibility = View.VISIBLE
                web.visibility = View.GONE
                window.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
                @Suppress("DEPRECATION")
                window.decorView.systemUiVisibility = View.SYSTEM_UI_FLAG_FULLSCREEN or View.SYSTEM_UI_FLAG_HIDE_NAVIGATION or View.SYSTEM_UI_FLAG_IMMERSIVE_STICKY
            }

            override fun onHideCustomView() {
                val v = customView ?: return
                fullscreen.removeView(v)
                fullscreen.visibility = View.GONE
                web.visibility = View.VISIBLE
                customView = null
                customCallback?.onCustomViewHidden()
                customCallback = null
                window.clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
                @Suppress("DEPRECATION")
                window.decorView.systemUiVisibility = View.SYSTEM_UI_FLAG_VISIBLE
            }
        }
        onBackPressedDispatcher.addCallback(this, object : OnBackPressedCallback(true) {
            override fun handleOnBackPressed() {
                when {
                    customView != null -> web.webChromeClient?.onHideCustomView()
                    web.canGoBack() -> web.goBack()
                    else -> finish()
                }
            }
        })

        Core.ensureStarted(this)
        thread(isDaemon = true) {
            caCert = loadCA()
            var tries = 0
            while (!Core.portOpen(Core.PLAYER_PORT) && tries++ < 600) Thread.sleep(500)
            handler.post {
                statusText.visibility = View.GONE
                routeThroughCore { web.loadUrl(url) }
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        urlFrom(intent)?.let { if (::web.isInitialized) web.loadUrl(it) }
    }

    /** Point WebView at the player port; the dashboard and anything local stay direct. */
    private fun routeThroughCore(then: () -> Unit) {
        if (!WebViewFeature.isFeatureSupported(WebViewFeature.PROXY_OVERRIDE)) {
            Log.w(TAG, "WebView cannot be given a proxy on this device; the player will not be filtered")
            then()
            return
        }
        val config = ProxyConfig.Builder()
            .addProxyRule("127.0.0.1:${Core.PLAYER_PORT}")
            .addBypassRule("127.0.0.1")
            .addBypassRule("localhost")
            .build()
        ProxyController.getInstance().setProxyOverride(config, { it.run() }) { then() }
    }

    private fun loadCA(): X509Certificate? = try {
        Core.caFile(this).inputStream().use {
            CertificateFactory.getInstance("X.509").generateCertificate(it) as X509Certificate
        }
    } catch (e: Exception) {
        Log.w(TAG, "CA not readable yet: $e")
        null
    }

    /**
     * Accept a certificate only if it was minted by this device's Adnesia CA
     * for the host being loaded. That is what a user-installed CA would have
     * made Android accept anyway; this lets the player work before the user
     * gets round to installing it. Anything else is rejected as usual.
     */
    private fun signedByOurCA(error: SslError): Boolean {
        val ca = caCert ?: loadCA()?.also { caCert = it } ?: return false
        val leaf = error.certificate.x509Certificate ?: return false
        return try {
            leaf.checkValidity()
            leaf.verify(ca.publicKey)
            val host = Uri.parse(error.url).host ?: return false
            hostMatches(leaf, host)
        } catch (e: Exception) {
            false
        }
    }

    private fun hostMatches(cert: X509Certificate, host: String): Boolean {
        val names = cert.subjectAlternativeNames ?: return false
        for (entry in names) {
            val name = (entry.getOrNull(1) as? String)?.lowercase() ?: continue
            if (name == host) return true
            if (name.startsWith("*.") && host.endsWith(name.substring(1)) && host.count { it == '.' } == name.count { it == '.' }) return true
        }
        return false
    }

    private fun urlFrom(intent: Intent?): String? {
        intent ?: return null
        intent.data?.let { return it.toString() }
        val text = intent.getStringExtra(Intent.EXTRA_TEXT) ?: return null
        val m = Patterns.WEB_URL.matcher(text)
        while (m.find()) {
            val candidate = m.group()
            if ("youtu" in candidate) return if (candidate.startsWith("http")) candidate else "https://$candidate"
        }
        return null
    }

    override fun onDestroy() {
        web.destroy()
        super.onDestroy()
    }

    companion object {
        private const val TAG = "AdnesiaPlayer"
    }
}
