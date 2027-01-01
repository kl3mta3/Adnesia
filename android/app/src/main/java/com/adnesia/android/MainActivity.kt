package com.adnesia.android

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.Button
import android.widget.TextView
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.appcompat.widget.SwitchCompat
import androidx.core.content.ContextCompat
import kotlin.concurrent.thread

class MainActivity : AppCompatActivity() {
    private lateinit var vpnSwitch: SwitchCompat
    private lateinit var status: TextView
    private lateinit var dashboard: WebView
    private val handler = Handler(Looper.getMainLooper())
    private var dashboardLoaded = false
    private var settingSwitch = false

    private val vpnConsent = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
        if (result.resultCode == RESULT_OK) {
            AdnesiaVpnService.start(this)
        } else {
            Toast.makeText(this, R.string.vpn_denied, Toast.LENGTH_LONG).show()
            setSwitch(false)
        }
    }

    private val notificationPermission =
        registerForActivityResult(ActivityResultContracts.RequestPermission()) { }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)
        vpnSwitch = findViewById(R.id.vpnSwitch)
        status = findViewById(R.id.statusText)
        dashboard = findViewById(R.id.dashboard)

        dashboard.settings.javaScriptEnabled = true
        dashboard.settings.domStorageEnabled = true
        dashboard.setBackgroundColor(0xFF0E1013.toInt())
        dashboard.webViewClient = WebViewClient()

        vpnSwitch.setOnCheckedChangeListener { _, on ->
            if (settingSwitch) return@setOnCheckedChangeListener
            if (on) requestVpn() else AdnesiaVpnService.stop(this)
        }
        findViewById<Button>(R.id.certButton).setOnClickListener { CertInstaller.install(this) }
        findViewById<Button>(R.id.playerButton).setOnClickListener {
            startActivity(Intent(this, PlayerActivity::class.java).setData(android.net.Uri.parse("https://m.youtube.com/")))
        }

        AdnesiaVpnService.running.observe(this) { on ->
            setSwitch(on)
            refreshStatus()
        }

        if (Build.VERSION.SDK_INT >= 33 &&
            ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            notificationPermission.launch(Manifest.permission.POST_NOTIFICATIONS)
        }

        Core.ensureStarted(this)
        waitForDashboard()
    }

    override fun onResume() {
        super.onResume()
        probeCertificate()
    }

    private fun requestVpn() {
        val intent = VpnService.prepare(this)
        if (intent != null) vpnConsent.launch(intent) else AdnesiaVpnService.start(this)
    }

    private fun setSwitch(on: Boolean) {
        settingSwitch = true
        vpnSwitch.isChecked = on
        settingSwitch = false
    }

    private fun waitForDashboard() {
        thread(isDaemon = true) {
            var tries = 0
            while (!Core.portOpen(Core.DASHBOARD_PORT) && tries++ < 600) Thread.sleep(500)
            handler.post {
                if (!dashboardLoaded) {
                    dashboardLoaded = true
                    dashboard.loadUrl(Core.DASHBOARD_URL)
                }
                refreshStatus()
                probeCertificate()
            }
        }
    }

    private fun probeCertificate() {
        thread(isDaemon = true) {
            val trusted = CertInstaller.probeTrusted()
            if (trusted != Core.isCaTrusted()) {
                Core.setCaTrusted(trusted)
                handler.post {
                    refreshStatus()
                    if (dashboardLoaded) dashboard.reload()
                }
            } else {
                handler.post { refreshStatus() }
            }
        }
    }

    private fun refreshStatus() {
        val vpn = if (AdnesiaVpnService.running.value == true) getString(R.string.status_vpn_on) else getString(R.string.status_vpn_off)
        val cert = if (Core.isCaTrusted()) getString(R.string.cert_installed) else getString(R.string.cert_missing)
        val core = if (Core.ready) "" else getString(R.string.status_starting) + "\n"
        status.text = core + vpn + "\n" + cert
    }
}
