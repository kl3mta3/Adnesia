package com.adnesia.android

import android.app.Application
import android.app.NotificationChannel
import android.app.NotificationManager

class AdnesiaApp : Application() {
    override fun onCreate() {
        super.onCreate()
        val nm = getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(
            NotificationChannel(
                CHANNEL_ID,
                getString(R.string.notification_channel),
                NotificationManager.IMPORTANCE_LOW,
            ).apply { setShowBadge(false) },
        )
    }

    companion object {
        const val CHANNEL_ID = "adnesia.protection"
    }
}
