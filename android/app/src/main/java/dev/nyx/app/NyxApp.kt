package dev.nyx.app

import android.app.Application
import android.app.NotificationChannel
import android.app.NotificationManager
import dev.nyx.app.core.NativeCore
import dev.nyx.app.data.NodeController
import dev.nyx.app.data.Retention

class NyxApp : Application() {
    override fun onCreate() {
        super.onCreate()
        NativeCore.nativeInstallContext(applicationContext)
        createChannel()
        Retention.schedule(this)
        NodeController.init(this)
    }

    private fun createChannel() {
        val nm = getSystemService(NotificationManager::class.java) ?: return
        val channel = NotificationChannel(
            CHANNEL_ID,
            "Nyx node",
            NotificationManager.IMPORTANCE_LOW,
        )
        channel.description = "Keeps the Nyx node connected in the background"
        channel.setShowBadge(false)
        nm.createNotificationChannel(channel)
    }

    companion object {
        const val CHANNEL_ID = "nyx_node"
    }
}
