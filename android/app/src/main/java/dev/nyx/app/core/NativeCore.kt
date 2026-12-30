package dev.nyx.app.core

import android.content.Context

/**
 * JNI bridge to the Rust `nyx-core` library (feature `jni`).
 *
 * Keep the native method names and parameter order in sync with
 * `core/src/jni_bridge.rs` (`Java_dev_nyx_app_core_NativeCore_*`).
 */
object NativeCore {
    init {
        System.loadLibrary("nyx_core")
    }

    /** Installs the Android VM + application Context for iroh's DNS resolver. Call once. */
    @JvmStatic
    external fun nativeInstallContext(context: Context): Boolean

    /** Opens a node. Returns a positive handle, or throws RuntimeException. */
    @JvmStatic
    external fun nativeOpen(
        dataDir: String,
        seed: ByteArray,
        name: String,
        persisted: ByteArray?,
        enableTor: Boolean,
        coverIntervalSecs: Long,
        maxRouteHops: Int,
        hopDelayMeanMs: Int,
    ): Long

    @JvmStatic
    external fun nativeClose(id: Long)

    @JvmStatic
    external fun nativeMyCard(id: Long): String

    @JvmStatic
    external fun nativePeerId(id: Long): String

    @JvmStatic
    external fun nativeAddContact(id: Long, invite: String)

    @JvmStatic
    external fun nativeRemoveContact(id: Long, peer: String): Boolean

    /** Returns the new message id (hex). */
    @JvmStatic
    external fun nativeSendText(id: Long, peer: String, text: String): String

    /** Blocks up to [timeoutMs] and returns one JSON event, or null on timeout. */
    @JvmStatic
    external fun nativeNextEvent(id: Long, timeoutMs: Long): String?

    @JvmStatic
    external fun nativeExportState(id: Long): ByteArray?

    @JvmStatic
    external fun nativeContacts(id: Long): String

    @JvmStatic
    external fun nativeStatus(id: Long): String

    @JvmStatic
    external fun nativeUpdateName(id: Long, name: String)
}
