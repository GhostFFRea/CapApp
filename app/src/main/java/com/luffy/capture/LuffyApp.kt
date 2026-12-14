package com.luffy.capture

import android.app.Application
import android.app.NotificationChannel
import android.app.NotificationManager
import android.os.Build
import com.luffy.capture.cert.CaManager
import com.luffy.capture.proxy.ProxyStore

class LuffyApp : Application() {
    override fun onCreate() {
        super.onCreate()
        Prefs.init(this)
        CaManager.init(this)
        ProxyStore.load()
        if (Build.VERSION.SDK_INT >= 26) {
            val ch = NotificationChannel(CHANNEL_ID, "Luffy Capture", NotificationManager.IMPORTANCE_LOW)
            ch.description = "Shown while the capture tunnel is running"
            val nm = getSystemService(NOTIFICATION_SERVICE) as NotificationManager
            nm.createNotificationChannel(ch)
        }
    }

    companion object {
        const val CHANNEL_ID = "luffy_capture_channel"
    }
}
