package com.adnesia.android

import android.app.Activity
import android.content.ContentValues
import android.content.Intent
import android.os.Environment
import android.provider.MediaStore
import android.provider.Settings
import android.widget.Toast
import androidx.appcompat.app.AlertDialog
import java.net.HttpURLConnection
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.URL

/**
 * Android lets an app neither install a CA certificate itself nor ask whether
 * one is installed. So: the certificate file goes to Downloads, the user is
 * walked to Settings, and afterwards trust is probed by making one HTTPS
 * request through the core's always-intercepting player port. This app's
 * network security config trusts user certificates, so that request succeeds
 * exactly when the user has installed Adnesia's CA.
 */
object CertInstaller {
    private const val FILE_NAME = "adnesia-ca.crt"

    fun install(activity: Activity) {
        val ca = Core.caFile(activity)
        if (!ca.exists()) {
            Toast.makeText(activity, R.string.status_starting, Toast.LENGTH_SHORT).show()
            return
        }
        val resolver = activity.contentResolver
        resolver.delete(
            MediaStore.Downloads.EXTERNAL_CONTENT_URI,
            "${MediaStore.Downloads.DISPLAY_NAME} = ?",
            arrayOf(FILE_NAME),
        )
        val values = ContentValues().apply {
            put(MediaStore.Downloads.DISPLAY_NAME, FILE_NAME)
            put(MediaStore.Downloads.MIME_TYPE, "application/x-x509-ca-cert")
            put(MediaStore.Downloads.RELATIVE_PATH, Environment.DIRECTORY_DOWNLOADS)
        }
        val uri = resolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values)
        if (uri != null) {
            resolver.openOutputStream(uri)?.use { out -> ca.inputStream().use { it.copyTo(out) } }
        }
        AlertDialog.Builder(activity)
            .setTitle(R.string.cert_dialog_title)
            .setMessage(R.string.cert_dialog_text)
            .setPositiveButton(R.string.cert_open_settings) { _, _ ->
                runCatching { activity.startActivity(Intent(Settings.ACTION_SECURITY_SETTINGS)) }
                    .onFailure { activity.startActivity(Intent(Settings.ACTION_SETTINGS)) }
            }
            .setNegativeButton(R.string.cert_later, null)
            .show()
    }

    /** Blocking; call off the main thread. */
    fun probeTrusted(): Boolean {
        if (!Core.portOpen(Core.PLAYER_PORT)) return false
        return try {
            val proxy = Proxy(Proxy.Type.HTTP, InetSocketAddress("127.0.0.1", Core.PLAYER_PORT))
            val conn = URL("https://connectivitycheck.gstatic.com/generate_204").openConnection(proxy) as HttpURLConnection
            conn.connectTimeout = 5000
            conn.readTimeout = 5000
            conn.instanceFollowRedirects = false
            val code = conn.responseCode
            conn.disconnect()
            code in 200..399
        } catch (_: Exception) {
            false
        }
    }
}
