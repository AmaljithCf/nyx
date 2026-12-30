package dev.nyx.app

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.core.app.ActivityCompat
import androidx.core.content.ContextCompat
import dev.nyx.app.data.NodeController
import dev.nyx.app.ui.NyxRoot
import dev.nyx.app.ui.NyxTheme

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        maybeRequestNotifications()
        setContent {
            NyxTheme {
                NyxRoot()
            }
        }
    }

    override fun onStart() {
        super.onStart()
        if (NodeController.hasIdentity()) {
            startNyxService()
        }
    }

    private fun startNyxService() {
        try {
            ContextCompat.startForegroundService(this, Intent(this, NyxService::class.java))
        } catch (_: Exception) {
        }
    }

    private fun maybeRequestNotifications() {
        if (Build.VERSION.SDK_INT >= 33 &&
            ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) !=
            PackageManager.PERMISSION_GRANTED
        ) {
            ActivityCompat.requestPermissions(
                this,
                arrayOf(Manifest.permission.POST_NOTIFICATIONS),
                1001,
            )
        }
    }
}
