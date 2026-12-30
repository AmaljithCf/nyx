package dev.nyx.app

import android.app.Notification
import android.app.PendingIntent
import android.app.Service
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import dev.nyx.app.data.NodeController

/** Keeps the Rust node alive while the app is configured. */
class NyxService : Service() {
    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val type = if (Build.VERSION.SDK_INT >= 34) {
            ServiceInfo.FOREGROUND_SERVICE_TYPE_REMOTE_MESSAGING
        } else {
            0
        }
        try {
            ServiceCompat.startForeground(this, NOTIFICATION_ID, buildNotification(), type)
        } catch (_: Exception) {
            // If the system refuses the foreground promotion we still attempt to run the node.
        }
        // Node startup opens SQLCipher and derives keys; keep it off the main thread.
        Thread({ NodeController.start() }, "nyx-start").start()
        return START_STICKY
    }

    override fun onDestroy() {
        Thread({ NodeController.stopNode() }, "nyx-stop").start()
        super.onDestroy()
    }

    override fun onBind(intent: Intent?): IBinder? = null

    private fun buildNotification(): Notification {
        val pending = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        return NotificationCompat.Builder(this, NyxApp.CHANNEL_ID)
            .setContentTitle("Nyx is running")
            .setContentText("Encrypted peer-to-peer messaging active")
            .setSmallIcon(android.R.drawable.stat_notify_chat)
            .setOngoing(true)
            .setContentIntent(pending)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .build()
    }

    companion object {
        private const val NOTIFICATION_ID = 4242
    }
}
