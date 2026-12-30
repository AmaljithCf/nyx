package dev.nyx.app.data

import android.content.Context
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import java.util.concurrent.TimeUnit

/** Local retention policy: message rows self-destruct after 7 days. */
object Retention {
    const val RETENTION_MS: Long = 7L * 24L * 60L * 60L * 1000L

    fun expiryFor(nowMs: Long): Long = nowMs + RETENTION_MS

    fun isExpired(expiresAtMs: Long, nowMs: Long): Boolean = expiresAtMs <= nowMs

    fun remainingMs(expiresAtMs: Long, nowMs: Long): Long = (expiresAtMs - nowMs).coerceAtLeast(0L)

    /** Schedules periodic purging of expired rows (also purged on every launch). */
    fun schedule(context: Context) {
        val request = PeriodicWorkRequestBuilder<RetentionWorker>(6, TimeUnit.HOURS).build()
        WorkManager.getInstance(context).enqueueUniquePeriodicWork(
            "nyx-retention",
            ExistingPeriodicWorkPolicy.KEEP,
            request,
        )
    }
}
