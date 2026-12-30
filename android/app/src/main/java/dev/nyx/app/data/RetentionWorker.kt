package dev.nyx.app.data

import android.content.Context
import androidx.work.Worker
import androidx.work.WorkerParameters

/** Purges expired messages without starting the network node. */
class RetentionWorker(context: Context, params: WorkerParameters) : Worker(context, params) {
    override fun doWork(): Result {
        return try {
            NyxDb.purgeIfPresent(applicationContext)
            Result.success()
        } catch (_: Exception) {
            Result.retry()
        }
    }
}
