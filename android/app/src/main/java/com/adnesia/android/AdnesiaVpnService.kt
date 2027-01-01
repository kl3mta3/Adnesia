package com.adnesia.android

import android.app.Notification
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.ProxyInfo
import android.net.VpnService
import android.os.ParcelFileDescriptor
import android.util.Log
import androidx.core.app.NotificationCompat
import androidx.lifecycle.MutableLiveData

/**
 * The VPN is only a capture point. It routes a single address, the virtual
 * DNS server, into the tunnel, so the core sees every app's DNS queries and
 * nothing else, and it hands apps the core as the network's HTTP proxy, which
 * browsers honour (and trust the user-installed CA for). All other traffic
 * takes the real network as before.
 */
class AdnesiaVpnService : VpnService() {
    private var tun: ParcelFileDescriptor? = null
    private var netCallback: ConnectivityManager.NetworkCallback? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                stopVpn()
                return START_NOT_STICKY
            }
            else -> startVpn()
        }
        return START_STICKY
    }

    private fun startVpn() {
        if (tun != null) return
        Core.ensureStarted(this)
        startForeground(NOTIFICATION_ID, buildNotification())

        val builder = Builder()
            .setSession(getString(R.string.app_name))
            .setMtu(1500)
            .addAddress(VPN_ADDRESS, 32)
            .addDnsServer(VPN_DNS)
            .addRoute(VPN_DNS, 32)
            .setBlocking(true)
            .setMetered(false)
            .setHttpProxy(ProxyInfo.buildDirectProxy("127.0.0.1", Core.PROXY_PORT))
        runCatching { builder.addDisallowedApplication(packageName) }

        val pfd = builder.establish()
        if (pfd == null) {
            Log.e(TAG, "establish() returned null; VPN not permitted")
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
            return
        }
        tun = pfd
        running.postValue(true)

        val dns = Core.underlyingDns(this)
        if (Core.ready) {
            Core.sendTun(pfd, dns)
        } else {
            Core.readyListeners += object : () -> Unit {
                override fun invoke() {
                    Core.readyListeners.remove(this)
                    tun?.let { Core.sendTun(it, Core.underlyingDns(this@AdnesiaVpnService)) }
                }
            }
        }
        watchNetwork()
        Log.i(TAG, "VPN up; DNS via $VPN_DNS, proxy 127.0.0.1:${Core.PROXY_PORT}")
    }

    private fun watchNetwork() {
        val cm = getSystemService(ConnectivityManager::class.java)
        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) = push()
            override fun onLost(network: Network) = push()
            private fun push() {
                val dns = Core.underlyingDns(this@AdnesiaVpnService)
                if (dns.isNotEmpty()) Core.sendDns(dns)
            }
        }
        val req = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .removeCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        cm.registerNetworkCallback(req, cb)
        netCallback = cb
    }

    private fun stopVpn() {
        netCallback?.let { runCatching { getSystemService(ConnectivityManager::class.java).unregisterNetworkCallback(it) } }
        netCallback = null
        Core.sendStop()
        runCatching { tun?.close() }
        tun = null
        running.postValue(false)
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
        Log.i(TAG, "VPN down")
    }

    override fun onRevoke() {
        stopVpn()
        super.onRevoke()
    }

    override fun onDestroy() {
        if (tun != null) stopVpn()
        super.onDestroy()
    }

    private fun buildNotification(): Notification {
        val open = PendingIntent.getActivity(
            this, 0, Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val stop = PendingIntent.getService(
            this, 1, Intent(this, AdnesiaVpnService::class.java).setAction(ACTION_STOP),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        return NotificationCompat.Builder(this, AdnesiaApp.CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_notification)
            .setContentTitle(getString(R.string.notification_title))
            .setContentText(getString(R.string.notification_text))
            .setContentIntent(open)
            .addAction(0, getString(R.string.notification_stop), stop)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .build()
    }

    companion object {
        private const val TAG = "AdnesiaVpn"
        const val ACTION_START = "com.adnesia.android.START"
        const val ACTION_STOP = "com.adnesia.android.STOP"
        const val VPN_ADDRESS = "10.111.222.2"
        const val VPN_DNS = "10.111.222.1"
        private const val NOTIFICATION_ID = 1

        val running = MutableLiveData(false)

        fun start(ctx: Context) {
            ctx.startForegroundService(Intent(ctx, AdnesiaVpnService::class.java).setAction(ACTION_START))
        }

        fun stop(ctx: Context) {
            ctx.startService(Intent(ctx, AdnesiaVpnService::class.java).setAction(ACTION_STOP))
        }
    }
}
