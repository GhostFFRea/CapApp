package com.luffy.capture.vpn

import android.app.Notification
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.graphics.drawable.Icon
import android.net.VpnService
import android.os.ParcelFileDescriptor
import com.luffy.capture.Capture
import com.luffy.capture.LuffyApp
import com.luffy.capture.Prefs
import com.luffy.capture.R
import com.luffy.capture.cert.CaManager
import com.luffy.capture.net.TunEngine
import com.luffy.capture.proxy.ProxyClient
import com.luffy.capture.proxy.ProxyStore
import com.luffy.capture.store.CaptureSession
import com.luffy.capture.ui.MainActivity

/**
 * Android VpnService used as a local tap: all app traffic enters our tun interface, is inspected, and is
 * forwarded through the selected upstream proxy. No remote VPN server is involved.
 */
class CaptureVpnService : VpnService() {
    companion object {
        const val ACTION_START = "com.luffy.capture.START"
        const val ACTION_STOP = "com.luffy.capture.STOP"
        private const val NOTIF_ID = 1

        fun start(ctx: Context) {
            val i = Intent(ctx, CaptureVpnService::class.java)
            i.action = ACTION_START
            ctx.startForegroundService(i)
        }

        fun stop(ctx: Context) {
            val i = Intent(ctx, CaptureVpnService::class.java)
            i.action = ACTION_STOP
            ctx.startService(i)
        }
    }

    private var engine: TunEngine? = null
    private var pfd: ParcelFileDescriptor? = null
    private var session: CaptureSession? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            stopEngine("Disconnected")
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
            return START_NOT_STICKY
        }
        startForeground(NOTIF_ID, notification("Starting..."))
        startEngine()
        return START_NOT_STICKY
    }

    private fun notification(text: String): Notification {
        val open = PendingIntent.getActivity(
            this, 0, Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        val stopI = Intent(this, CaptureVpnService::class.java)
        stopI.action = ACTION_STOP
        val stop = PendingIntent.getService(this, 1, stopI, PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        return Notification.Builder(this, LuffyApp.CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_stat)
            .setContentTitle("Luffy Capture")
            .setContentText(text)
            .setContentIntent(open)
            .setOngoing(true)
            .addAction(
                Notification.Action.Builder(
                    Icon.createWithResource(this, R.drawable.ic_stat), "Disconnect", stop
                ).build()
            )
            .build()
    }

    private fun startEngine() {
        if (engine != null) return
        val proxy = ProxyStore.current()
        if (proxy == null) {
            fail("No proxy selected. Add a proxy in the Proxies tab first.")
            return
        }
        try {
            val b = Builder()
            b.setSession("Luffy Capture")
            b.setMtu(1400)
            b.addAddress("10.8.0.2", 32)
            b.addRoute("0.0.0.0", 0)
            // IPv6 is routed into the tunnel and dropped, so it can never bypass the proxy
            b.addAddress("fd00:10:8::2", 128)
            b.addRoute("::", 0)
            b.addDnsServer("10.8.0.1")
            // our own sockets (to the proxy) must not loop back into the tunnel
            b.addDisallowedApplication(packageName)
            for (pkg in Prefs.excludedApps.split(",", " ", "\n")) {
                val p = pkg.trim()
                if (p.isEmpty() || p == packageName) continue
                try {
                    b.addDisallowedApplication(p)
                } catch (e: Exception) {
                    // package not installed: ignore
                }
            }
            val fd = b.establish()
            if (fd == null) {
                fail("VPN permission was not granted.")
                return
            }
            pfd = fd
            Capture.reset()
            val now = System.currentTimeMillis()
            val sess = CaptureSession(this, now, proxy.type.name + " " + proxy.label())
            session = sess
            val eng = TunEngine(fd, sess)
            engine = eng
            Capture.sessionPath.value = sess.dir.absolutePath
            Capture.startedAt.value = now
            Capture.running.value = true
            Capture.status.value = "Connected via " + proxy.label()
            sess.log("Started. Proxy " + proxy.type.name + " " + proxy.label())
            eng.start()
            val nm = getSystemService(NOTIFICATION_SERVICE) as android.app.NotificationManager
            nm.notify(NOTIF_ID, notification("Capturing via " + proxy.label()))
            if (Prefs.interceptHttps) Thread { CaManager.warmUp() }.start()
            Thread {
                try {
                    val r = ProxyClient.fetchExit(proxy)
                    Capture.exitInfo.value = r.first + (if (r.second.isNotEmpty()) "  " + r.second else "")
                } catch (e: Exception) {
                    Capture.exitInfo.value = "Exit IP unavailable: " + (e.message ?: e.javaClass.simpleName)
                }
            }.start()
        } catch (e: Exception) {
            fail("Could not start: " + (e.message ?: e.javaClass.simpleName))
        }
    }

    private fun fail(msg: String) {
        Capture.error.value = msg
        stopEngine("Disconnected")
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    private fun stopEngine(status: String) {
        val eng = engine
        val sess = session
        val fdToClose = pfd
        engine = null
        session = null
        pfd = null
        Capture.running.value = false
        Capture.status.value = status
        if (eng == null) {
            try { fdToClose?.close() } catch (e: Exception) { /* ignore */ }
        }
        if (eng != null) {
            eng.stop()
            if (sess != null) {
                // writing the final files can take a moment, so do it away from the main thread
                Thread {
                    try { sess.close() } catch (e: Exception) { /* nothing more we can do */ }
                }.start()
            }
        }
    }

    override fun onRevoke() {
        stopEngine("Disconnected (VPN was turned off by Android)")
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
        super.onRevoke()
    }

    override fun onDestroy() {
        stopEngine("Disconnected")
        super.onDestroy()
    }
}
