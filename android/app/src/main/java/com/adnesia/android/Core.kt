package com.adnesia.android

import android.content.Context
import android.net.ConnectivityManager
import android.net.LocalSocket
import android.net.LocalSocketAddress
import android.net.NetworkCapabilities
import android.os.ParcelFileDescriptor
import android.system.OsConstants
import android.util.Log
import org.json.JSONArray
import org.json.JSONObject
import java.io.BufferedReader
import java.io.File
import java.io.InputStreamReader
import java.io.OutputStream
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.CopyOnWriteArrayList
import kotlin.concurrent.thread

/**
 * Runs the Go core (lib/<abi>/libadnesia.so, an ordinary executable) as a
 * child process and talks to it over its Unix control socket.
 *
 * The core is the same code as the Windows build: filter lists, the MITM
 * proxy with cosmetic and YouTube injection, the bot-block page and the
 * dashboard. This class owns only what an app must own: the process, the
 * tunnel file descriptor hand-over, the "which app owns this connection"
 * answers the proxy needs to decide whom to intercept, and the certificate
 * status.
 */
object Core {
    const val PROXY_PORT = 8181
    const val DASHBOARD_PORT = 8182
    const val PLAYER_PORT = 8183
    const val DASHBOARD_URL = "http://127.0.0.1:$DASHBOARD_PORT/"

    private const val TAG = "AdnesiaCore"

    @Volatile var ready = false
        private set
    val readyListeners = CopyOnWriteArrayList<() -> Unit>()

    private var process: Process? = null
    private var stdin: OutputStream? = null
    private var control: ControlChannel? = null
    @Volatile private var caTrusted = false

    fun dataDir(ctx: Context): File = File(ctx.filesDir, "adnesia").apply { mkdirs() }
    fun caFile(ctx: Context): File = File(dataDir(ctx), "ca.crt")

    @Synchronized
    fun ensureStarted(ctx: Context) {
        if (process?.isAlive == true) return
        val app = ctx.applicationContext
        val exe = File(app.applicationInfo.nativeLibraryDir, "libadnesia.so")
        val data = dataDir(app)
        val sock = File(data, "control.sock")
        ready = false
        val pb = ProcessBuilder(
            exe.path,
            "-data", data.path,
            "-proxy", "127.0.0.1:$PROXY_PORT",
            "-player", "127.0.0.1:$PLAYER_PORT",
            "-dashboard", "127.0.0.1:$DASHBOARD_PORT",
            "-control", sock.path,
        ).redirectErrorStream(true)
        if (BuildConfig.DEBUG) pb.command().add("-v")
        pb.environment()["HOME"] = data.path
        pb.environment()["TMPDIR"] = app.cacheDir.path
        val p = pb.start()
        process = p
        stdin = p.outputStream
        thread(name = "adnesia-core-log", isDaemon = true) {
            BufferedReader(InputStreamReader(p.inputStream)).useLines { lines ->
                lines.forEach { Log.i(TAG, it) }
            }
            Log.w(TAG, "core exited with ${runCatching { p.waitFor() }.getOrNull()}")
            synchronized(this) {
                if (process === p) {
                    process = null
                    ready = false
                }
            }
        }
        control = ControlChannel(app, sock).also { it.start() }
    }

    @Synchronized
    fun stop() {
        control?.close()
        control = null
        runCatching { stdin?.close() }
        val p = process ?: return
        thread(isDaemon = true) {
            if (!p.waitFor(3, java.util.concurrent.TimeUnit.SECONDS)) p.destroy()
        }
        process = null
        ready = false
    }

    fun sendTun(pfd: ParcelFileDescriptor, dns: List<String>) = control?.sendTun(pfd, dns)
    fun sendStop() = control?.send(JSONObject().put("op", "stop"))
    fun sendDns(dns: List<String>) = control?.send(JSONObject().put("op", "dns").put("dns", JSONArray(dns)))

    fun setCaTrusted(trusted: Boolean) {
        caTrusted = trusted
        control?.send(JSONObject().put("op", "ca").put("trusted", trusted))
    }

    fun isCaTrusted() = caTrusted

    /** True once something answers on the given local port. */
    fun portOpen(port: Int): Boolean = try {
        Socket().use { it.connect(InetSocketAddress("127.0.0.1", port), 300); true }
    } catch (_: Exception) {
        false
    }

    /** The resolvers of the real network underneath the VPN. */
    fun underlyingDns(ctx: Context): List<String> {
        val cm = ctx.getSystemService(ConnectivityManager::class.java)
        val out = mutableListOf<String>()
        for (net in cm.allNetworks) {
            val caps = cm.getNetworkCapabilities(net) ?: continue
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) continue
            if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) continue
            val lp = cm.getLinkProperties(net) ?: continue
            for (addr in lp.dnsServers) {
                val host = addr.hostAddress ?: continue
                if ('%' in host) continue
                out += host
            }
        }
        return out.distinct()
    }

    private fun onReady() {
        ready = true
        readyListeners.forEach { runCatching { it() } }
    }

    /**
     * Newline-delimited JSON to the core's Unix socket. See control.go for the
     * messages. The file descriptor for the tunnel travels as SCM_RIGHTS
     * alongside the "tun" line.
     */
    private class ControlChannel(private val ctx: Context, private val path: File) {
        private var socket: LocalSocket? = null
        private var out: OutputStream? = null
        @Volatile private var closed = false

        fun start() {
            thread(name = "adnesia-control", isDaemon = true) { run() }
        }

        private fun run() {
            var attempt = 0
            while (!closed) {
                val s = LocalSocket()
                try {
                    s.connect(LocalSocketAddress(path.path, LocalSocketAddress.Namespace.FILESYSTEM))
                } catch (e: Exception) {
                    s.close()
                    if (attempt++ > 200) {
                        Log.e(TAG, "control socket never came up: $e")
                        return
                    }
                    Thread.sleep(250)
                    continue
                }
                synchronized(this) {
                    socket = s
                    out = s.outputStream
                }
                send(
                    JSONObject()
                        .put("op", "hello")
                        .put("package", ctx.packageName)
                        .put("dns", JSONArray(underlyingDns(ctx)))
                        .put("ca_trusted", caTrusted),
                )
                try {
                    BufferedReader(InputStreamReader(s.inputStream)).useLines { lines ->
                        lines.forEach { handle(it) }
                    }
                } catch (e: Exception) {
                    if (!closed) Log.w(TAG, "control read ended: $e")
                }
                synchronized(this) {
                    if (socket === s) {
                        socket = null
                        out = null
                    }
                }
                s.close()
                if (!closed) Thread.sleep(500)
            }
        }

        private fun handle(line: String) {
            val m = runCatching { JSONObject(line) }.getOrNull() ?: return
            when (m.optString("op")) {
                "ready" -> onReady()
                "owner" -> {
                    val port = m.optString("port").toIntOrNull() ?: return
                    send(
                        JSONObject()
                            .put("op", "owner")
                            .put("id", m.optLong("id"))
                            .put("package", ownerPackage(port)),
                    )
                }
            }
        }

        /** Which app opened the proxy connection from 127.0.0.1:port. */
        private fun ownerPackage(port: Int): String {
            val cm = ctx.getSystemService(ConnectivityManager::class.java)
            val uid = try {
                cm.getConnectionOwnerUid(
                    OsConstants.IPPROTO_TCP,
                    InetSocketAddress("127.0.0.1", port),
                    InetSocketAddress("127.0.0.1", PROXY_PORT),
                )
            } catch (e: Exception) {
                Log.d(TAG, "owner lookup failed: $e")
                return ""
            }
            if (uid == android.os.Process.INVALID_UID) return ""
            if (uid == android.os.Process.myUid()) return ctx.packageName
            return ctx.packageManager.getPackagesForUid(uid)?.firstOrNull() ?: ""
        }

        @Synchronized
        fun send(m: JSONObject) {
            val o = out ?: return
            try {
                o.write((m.toString() + "\n").toByteArray())
                o.flush()
            } catch (e: Exception) {
                Log.w(TAG, "control send failed: $e")
            }
        }

        @Synchronized
        fun sendTun(pfd: ParcelFileDescriptor, dns: List<String>) {
            val s = socket ?: return
            val o = out ?: return
            try {
                s.setFileDescriptorsForSend(arrayOf(pfd.fileDescriptor))
                val line = JSONObject().put("op", "tun").put("dns", JSONArray(dns)).toString() + "\n"
                o.write(line.toByteArray())
                o.flush()
            } catch (e: Exception) {
                Log.w(TAG, "tun hand-over failed: $e")
            } finally {
                s.setFileDescriptorsForSend(null)
            }
        }

        fun close() {
            closed = true
            synchronized(this) { socket?.close() }
        }
    }
}
