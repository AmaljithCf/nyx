package dev.nyx.app.data

import android.content.Context
import android.content.SharedPreferences
import dev.nyx.app.core.CoreEvent
import dev.nyx.app.core.NativeCore
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.io.File

/**
 * Owns the lifecycle of the Rust node, bridges its event queue into the encrypted database,
 * and exposes observable state to Compose.
 */
object NodeController {
    data class StatusInfo(
        val running: Boolean = false,
        val peerId: String = "",
        val name: String = "",
        val invite: String = "",
        val irohReady: Boolean = false,
        val irohRelay: String? = null,
        val torEnabled: Boolean = true,
        val torReady: Boolean = false,
        val onion: String? = null,
        val contacts: Int = 0,
        val sessions: Int = 0,
        val lastStage: String = "",
        val lastMessage: String = "",
        val lastError: String? = null,
    )

    private const val KEY_INVITE = "my_invite"
    private const val KEY_ENABLE_TOR = "enable_tor"

    private lateinit var app: Context
    private lateinit var vault: Vault
    private lateinit var prefs: SharedPreferences
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val startLock = Any()
    private val eventLock = Any()

    @Volatile
    private var nodeId: Long = 0L

    @Volatile
    private var db: NyxDb? = null
    private var pollJob: Job? = null
    private var statusJob: Job? = null

    val status = MutableStateFlow(StatusInfo())
    val dataVersion = MutableStateFlow(0L)
    private val _errors = MutableSharedFlow<String>(extraBufferCapacity = 16)
    val errors = _errors.asSharedFlow()

    fun init(context: Context) {
        app = context.applicationContext
        vault = Vault(app)
        prefs = app.getSharedPreferences("nyx_settings", Context.MODE_PRIVATE)
    }

    fun hasIdentity(): Boolean = vault.hasIdentity()

    fun myInvite(): String {
        val cached = prefs.getString(KEY_INVITE, null)
        if (!cached.isNullOrEmpty()) return cached
        val id = nodeId
        if (id != 0L) {
            return try {
                NativeCore.nativeMyCard(id)
            } catch (_: Exception) {
                ""
            }
        }
        return ""
    }

    /** Creates a fresh identity + database passphrase and starts the node. */
    fun createIdentity(name: String) {
        synchronized(startLock) {
            stopNodeLocked()
            val seed = vault.createIdentity(name)
            seed.fill(0)
            prefs.edit().putBoolean(KEY_ENABLE_TOR, true).remove(KEY_INVITE).commit()
            startLocked()
        }
    }

    fun start() {
        synchronized(startLock) {
            if (nodeId != 0L) return
            startLocked()
        }
    }

    fun stopNode() {
        synchronized(startLock) {
            stopNodeLocked()
        }
    }

    private fun startLocked() {
        if (nodeId != 0L) return
        val seed = vault.seed() ?: return
        val pass = vault.dbPassphrase() ?: run {
            seed.fill(0)
            return
        }
        val database = try {
            NyxDb.open(app, pass)
        } catch (e: Exception) {
            pass.fill(0)
            seed.fill(0)
            status.value = status.value.copy(lastError = "Database: ${e.message}")
            return
        }
        pass.fill(0)
        val persisted = try {
            database.getKv(NyxDb.KV_ENGINE_STATE)
        } catch (_: Exception) {
            null
        }
        val enableTor = prefs.getBoolean(KEY_ENABLE_TOR, true)
        val name = vault.displayName()
        val dataDir = File(app.filesDir, "nyx").apply { mkdirs() }
        val id = try {
            NativeCore.nativeOpen(
                dataDir.absolutePath,
                seed,
                name,
                persisted,
                enableTor,
                // Anonymity-first defaults: frequent cover traffic, long per-hop mixing delays.
                15L,
                3,
                4000,
            )
        } catch (e: Exception) {
            seed.fill(0)
            database.close()
            status.value = status.value.copy(
                running = false,
                lastError = e.message ?: "Unable to open node",
            )
            return
        }
        seed.fill(0)
        nodeId = id
        db = database
        try {
            prefs.edit().putString(KEY_INVITE, NativeCore.nativeMyCard(id)).apply()
        } catch (_: Exception) {
        }
        try {
            database.purgeExpired(System.currentTimeMillis())
        } catch (_: Exception) {
        }
        refreshContactsLocked()
        bump()
        refreshStatus()
        startPollersLocked()
    }

    private fun stopNodeLocked() {
        val id = nodeId
        persistStateLocked()
        nodeId = 0L
        pollJob?.cancel()
        statusJob?.cancel()
        pollJob = null
        statusJob = null
        if (id != 0L) {
            try {
                NativeCore.nativeClose(id)
            } catch (_: Exception) {
            }
        }
        synchronized(eventLock) {
            try {
                db?.close()
            } catch (_: Exception) {
            }
            db = null
        }
        if (status.value.running) {
            status.value = status.value.copy(running = false)
        }
    }

    private fun startPollersLocked() {
        pollJob?.cancel()
        statusJob?.cancel()
        pollJob = scope.launch {
            while (isActive) {
                val id = nodeId
                if (id == 0L) break
                val raw = try {
                    NativeCore.nativeNextEvent(id, 1000L)
                } catch (e: Exception) {
                    if (nodeId == id) {
                        status.update { it.copy(lastError = e.message ?: "event poll failed") }
                        delay(250L)
                    }
                    continue
                }
                if (raw != null && nodeId == id) {
                    handleEvent(raw)
                }
            }
        }
        statusJob = scope.launch {
            while (isActive) {
                if (nodeId != 0L) refreshStatus()
                delay(2500L)
            }
        }
    }

    private fun handleEvent(raw: String) {
        val ev = CoreEvent.parse(raw)
        synchronized(eventLock) {
            val d = db
            when (ev) {
                is CoreEvent.Message -> {
                    if (d != null) {
                        val now = System.currentTimeMillis()
                        val received = if (ev.direction == "in" && ev.receivedAtMs in 1..(now + 60_000L)) {
                            ev.receivedAtMs
                        } else {
                            now
                        }
                        try {
                            d.insertMessage(
                                ev.peer,
                                ev.msgId,
                                ev.direction,
                                ev.timestampMs,
                                received,
                                ev.kind,
                                ev.text,
                                now,
                            )
                        } catch (_: Exception) {
                        }
                    }
                    bump()
                    persistStateLocked()
                }

                is CoreEvent.ContactChanged -> {
                    if (ev.name == null) {
                        try {
                            d?.deleteContact(ev.peer)
                        } catch (_: Exception) {
                        }
                    } else {
                        refreshContactsLocked()
                    }
                    bump()
                    persistStateLocked()
                }

                is CoreEvent.Session -> persistStateLocked()

                is CoreEvent.Card -> {
                    prefs.edit().putString(KEY_INVITE, ev.invite).apply()
                    status.value = status.value.copy(invite = ev.invite, name = ev.name)
                }

                is CoreEvent.Status -> {
                    status.value = status.value.copy(
                        lastStage = ev.stage,
                        lastMessage = ev.message,
                    )
                    if (ev.stage.endsWith("_online") || ev.stage.endsWith("_error")) {
                        refreshStatus()
                    }
                }

                is CoreEvent.Error -> {
                    status.value = status.value.copy(lastError = ev.message)
                    _errors.tryEmit(ev.message)
                }

                CoreEvent.Unknown -> {}
            }
        }
    }

    private fun persistStateLocked() {
        val id = nodeId
        val d = db
        if (id == 0L || d == null) return
        try {
            val bytes = NativeCore.nativeExportState(id) ?: return
            d.putKv(NyxDb.KV_ENGINE_STATE, bytes)
        } catch (_: Exception) {
        }
    }

    private fun bump() {
        dataVersion.value = dataVersion.value + 1L
    }

    private fun refreshContactsLocked() {
        val id = nodeId
        val d = db
        if (id == 0L || d == null) return
        val contacts = try {
            val arr = JSONArray(NativeCore.nativeContacts(id))
            val out = ArrayList<ContactRow>(arr.length())
            for (i in 0 until arr.length()) {
                val o = arr.getJSONObject(i)
                out.add(
                    ContactRow(
                        peer = o.getString("peer"),
                        name = o.optString("name", "Unknown"),
                        onion = if (o.isNull("onion")) null else o.optString("onion"),
                        relay = if (o.isNull("iroh_relay")) null else o.optString("iroh_relay"),
                    ),
                )
            }
            out
        } catch (_: Exception) {
            return
        }
        try {
            d.replaceContacts(contacts)
        } catch (_: Exception) {
        }
    }

    private fun refreshStatus() {
        val id = nodeId
        if (id == 0L) {
            if (status.value.running) status.value = status.value.copy(running = false)
            return
        }
        try {
            val o = JSONObject(NativeCore.nativeStatus(id))
            val prev = status.value
            status.value = StatusInfo(
                running = true,
                peerId = o.optString("peer_id"),
                name = o.optString("name"),
                invite = prefs.getString(KEY_INVITE, "") ?: "",
                irohReady = o.optBoolean("iroh_ready"),
                irohRelay = if (o.isNull("iroh_relay")) null else o.optString("iroh_relay"),
                torEnabled = o.optBoolean("tor_enabled", true),
                torReady = o.optBoolean("tor_ready"),
                onion = if (o.isNull("onion")) null else o.optString("onion"),
                contacts = o.optInt("contacts"),
                sessions = o.optInt("sessions"),
                lastStage = prev.lastStage,
                lastMessage = prev.lastMessage,
                lastError = prev.lastError,
            )
        } catch (e: Exception) {
            status.value = status.value.copy(lastError = e.message)
        }
    }

    private fun requireNode(): Long {
        val id = nodeId
        if (id == 0L) throw IllegalStateException("Node is not running")
        return id
    }

    // --- actions called from UI --------------------------------------------

    fun addContact(invite: String) {
        NativeCore.nativeAddContact(requireNode(), invite.trim())
    }

    fun removeContact(peer: String) {
        NativeCore.nativeRemoveContact(requireNode(), peer)
    }

    fun sendText(peer: String, text: String): String {
        return NativeCore.nativeSendText(requireNode(), peer, text)
    }

    fun updateName(name: String) {
        val id = requireNode()
        NativeCore.nativeUpdateName(id, name.trim())
        vault.setName(name)
        try {
            prefs.edit().putString(KEY_INVITE, NativeCore.nativeMyCard(id)).apply()
        } catch (_: Exception) {
        }
        refreshStatus()
    }

    fun clearError() {
        status.update { it.copy(lastError = null, lastMessage = "") }
    }

    /** Deletes local message history only (contacts, sessions and identity stay). */
    fun wipeMessages() {
        synchronized(eventLock) {
            try {
                db?.clearMessages()
            } catch (_: Exception) {
            }
        }
        bump()
    }

    /** Irreversibly deletes identity, keys, contacts, messages, database and Tor state. */
    fun wipeEverything() {
        synchronized(startLock) {
            stopNodeLocked()
            synchronized(eventLock) {
                try {
                    db?.close()
                } catch (_: Exception) {
                }
                db = null
            }
            NyxDb.deleteFiles(app)
            vault.wipeAll()
            prefs.edit().clear().commit()
            deleteRecursively(File(app.filesDir, "nyx"))
            deleteRecursively(File(app.filesDir, "tor"))
            try {
                app.cacheDir.listFiles()?.forEach { it.deleteRecursively() }
            } catch (_: Exception) {
            }
            status.value = StatusInfo()
            bump()
        }
    }

    private fun deleteRecursively(file: File) {
        try {
            if (file.exists()) file.deleteRecursively()
        } catch (_: Exception) {
        }
    }

    // --- queries -----------------------------------------------------------

    suspend fun contacts(): List<ContactRow> = withContext(Dispatchers.IO) {
        try {
            db?.listContacts() ?: emptyList()
        } catch (_: Exception) {
            emptyList()
        }
    }

    suspend fun chats(): List<ChatSummary> = withContext(Dispatchers.IO) {
        try {
            db?.listChats(System.currentTimeMillis()) ?: emptyList()
        } catch (_: Exception) {
            emptyList()
        }
    }

    suspend fun messages(peer: String): List<MessageRow> = withContext(Dispatchers.IO) {
        try {
            db?.listMessages(peer, System.currentTimeMillis()) ?: emptyList()
        } catch (_: Exception) {
            emptyList()
        }
    }
}
