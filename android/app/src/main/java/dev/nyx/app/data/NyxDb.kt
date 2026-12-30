package dev.nyx.app.data

import android.content.Context
import android.database.Cursor
import net.zetetic.database.sqlcipher.SQLiteDatabase
import java.io.File

data class ContactRow(
    val peer: String,
    val name: String,
    val onion: String?,
    val relay: String?,
)

data class MessageRow(
    val id: Long,
    val peer: String,
    val msgId: String,
    val direction: String,
    val ts: Long,
    val expiresAt: Long,
    val kind: Int,
    val body: String,
)

data class ChatSummary(
    val peer: String,
    val name: String,
    val lastBody: String,
    val lastTs: Long,
    val lastDirection: String,
)

/**
 * SQLCipher-encrypted local store: messages (7-day expiry), contact metadata and the opaque
 * engine state blob (contacts + ratchet sessions).
 */
class NyxDb private constructor(private val db: SQLiteDatabase) {

    companion object {
        const val DB_NAME = "nyx.db"
        const val KV_ENGINE_STATE = "engine_state"

        fun open(context: Context, passphrase: ByteArray): NyxDb {
            System.loadLibrary("sqlcipher")
            val file = context.getDatabasePath(DB_NAME)
            file.parentFile?.mkdirs()
            val db = SQLiteDatabase.openOrCreateDatabase(file, passphrase, null, null)
            try {
                db.execSQL("PRAGMA secure_delete = ON")
            } catch (_: Exception) {
            }
            try {
                db.execSQL("PRAGMA foreign_keys = ON")
            } catch (_: Exception) {
            }
            val instance = NyxDb(db)
            instance.migrate()
            return instance
        }

        fun file(context: Context): File = context.getDatabasePath(DB_NAME)

        /** Opens the database (if present), purges expired rows, and closes it. */
        fun purgeIfPresent(context: Context) {
            val f = file(context)
            if (!f.exists()) return
            val pass = Vault(context).dbPassphrase() ?: return
            val db = open(context, pass)
            pass.fill(0)
            try {
                db.purgeExpired(System.currentTimeMillis())
            } finally {
                db.close()
            }
        }

        fun deleteFiles(context: Context) {
            val f = file(context)
            val dir = f.parentFile
            if (dir != null) {
                for (name in listOf(f.name, f.name + "-wal", f.name + "-shm", f.name + "-journal")) {
                    File(dir, name).delete()
                }
            }
            try {
                SQLiteDatabase.deleteDatabase(f)
            } catch (_: Exception) {
            }
        }

        private fun Cursor.stringOrNull(index: Int): String? =
            if (isNull(index)) null else getString(index)
    }

    private fun migrate() {
        db.execSQL(
            "CREATE TABLE IF NOT EXISTS messages (" +
                "id INTEGER PRIMARY KEY AUTOINCREMENT, " +
                "peer TEXT NOT NULL, " +
                "msg_id TEXT NOT NULL, " +
                "direction TEXT NOT NULL, " +
                "ts INTEGER NOT NULL, " +
                "received_at INTEGER NOT NULL, " +
                "kind INTEGER NOT NULL, " +
                "body TEXT NOT NULL, " +
                "expires_at INTEGER NOT NULL)",
        )
        db.execSQL(
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_messages_unique ON messages(peer, msg_id, direction)",
        )
        db.execSQL(
            "CREATE INDEX IF NOT EXISTS idx_messages_peer_ts ON messages(peer, ts)",
        )
        db.execSQL(
            "CREATE INDEX IF NOT EXISTS idx_messages_expires ON messages(expires_at)",
        )
        db.execSQL(
            "CREATE TABLE IF NOT EXISTS contacts (" +
                "peer TEXT PRIMARY KEY, " +
                "name TEXT NOT NULL, " +
                "onion TEXT, " +
                "relay TEXT, " +
                "added_at INTEGER NOT NULL)",
        )
        db.execSQL(
            "CREATE TABLE IF NOT EXISTS kv (key TEXT PRIMARY KEY, value BLOB NOT NULL)",
        )
    }

    // --- contacts ----------------------------------------------------------

    @Synchronized
    fun setContact(contact: ContactRow, nowMs: Long) {
        db.execSQL(
            "INSERT OR REPLACE INTO contacts(peer, name, onion, relay, added_at) " +
                "VALUES(?, ?, ?, ?, COALESCE((SELECT added_at FROM contacts WHERE peer = ?), ?))",
            arrayOf<Any?>(
                contact.peer,
                contact.name,
                contact.onion,
                contact.relay,
                contact.peer,
                nowMs,
            ),
        )
    }

    /** Replaces the contacts table with [contacts] (preserving added_at for existing peers). */
    @Synchronized
    fun replaceContacts(contacts: List<ContactRow>) {
        val keep = contacts.map { it.peer }.toHashSet()
        val existing = ArrayList<String>()
        db.rawQuery("SELECT peer FROM contacts", null).use { c ->
            while (c.moveToNext()) existing.add(c.getString(0))
        }
        for (peer in existing) {
            if (peer !in keep) db.execSQL("DELETE FROM contacts WHERE peer = ?", arrayOf<Any?>(peer))
        }
        for (c in contacts) setContact(c, System.currentTimeMillis())
    }

    @Synchronized
    fun deleteContact(peer: String) {
        db.execSQL("DELETE FROM contacts WHERE peer = ?", arrayOf<Any?>(peer))
    }

    @Synchronized
    fun listContacts(): List<ContactRow> {
        val out = ArrayList<ContactRow>()
        db.rawQuery("SELECT peer, name, onion, relay FROM contacts ORDER BY name COLLATE NOCASE", null)
            .use { c ->
                while (c.moveToNext()) {
                    out.add(
                        ContactRow(
                            peer = c.getString(0),
                            name = c.getString(1),
                            onion = c.stringOrNull(2),
                            relay = c.stringOrNull(3),
                        ),
                    )
                }
            }
        return out
    }

    // --- messages ----------------------------------------------------------

    @Synchronized
    fun insertMessage(
        peer: String,
        msgId: String,
        direction: String,
        ts: Long,
        receivedAt: Long,
        kind: Int,
        body: String,
        nowMs: Long,
    ) {
        val expiresAt = Retention.expiryFor(nowMs)
        db.execSQL(
            "INSERT OR IGNORE INTO messages(peer, msg_id, direction, ts, received_at, kind, body, expires_at) " +
                "VALUES(?, ?, ?, ?, ?, ?, ?, ?)",
            arrayOf<Any?>(peer, msgId, direction, ts, receivedAt, kind, body, expiresAt),
        )
    }

    @Synchronized
    fun listMessages(peer: String, nowMs: Long): List<MessageRow> {
        val out = ArrayList<MessageRow>()
        db.rawQuery(
            "SELECT id, msg_id, direction, ts, expires_at, kind, body FROM messages " +
                "WHERE peer = ? AND kind = 1 AND expires_at > ? ORDER BY ts ASC, id ASC",
            arrayOf(peer, nowMs.toString()),
        ).use { c ->
            while (c.moveToNext()) {
                out.add(
                    MessageRow(
                        id = c.getLong(0),
                        peer = peer,
                        msgId = c.getString(1),
                        direction = c.getString(2),
                        ts = c.getLong(3),
                        expiresAt = c.getLong(4),
                        kind = c.getInt(5),
                        body = c.getString(6),
                    ),
                )
            }
        }
        return out
    }

    @Synchronized
    fun listChats(nowMs: Long): List<ChatSummary> {
        val out = ArrayList<ChatSummary>()
        val now = nowMs.toString()
        db.rawQuery(
            "SELECT m.peer, COALESCE(c.name, substr(m.peer, 1, 12)), m.body, m.ts, m.direction " +
                "FROM messages m LEFT JOIN contacts c ON c.peer = m.peer " +
                "WHERE m.kind = 1 AND m.expires_at > ? AND m.id = (" +
                "SELECT m2.id FROM messages m2 WHERE m2.peer = m.peer AND m2.kind = 1 " +
                "AND m2.expires_at > ? ORDER BY m2.ts DESC, m2.id DESC LIMIT 1) " +
                "ORDER BY m.ts DESC",
            arrayOf(now, now),
        ).use { c ->
            while (c.moveToNext()) {
                out.add(
                    ChatSummary(
                        peer = c.getString(0),
                        name = c.getString(1),
                        lastBody = c.getString(2),
                        lastTs = c.getLong(3),
                        lastDirection = c.getString(4),
                    ),
                )
            }
        }
        return out
    }

    @Synchronized
    fun purgeExpired(nowMs: Long): Int {
        db.execSQL("DELETE FROM messages WHERE expires_at <= ?", arrayOf<Any?>(nowMs))
        return 0
    }

    @Synchronized
    fun clearMessages() {
        db.execSQL("DELETE FROM messages")
        try {
            db.execSQL("VACUUM")
        } catch (_: Exception) {
        }
    }

    // --- key/value metadata (engine state) ----------------------------------

    @Synchronized
    fun putKv(key: String, value: ByteArray) {
        db.execSQL("INSERT OR REPLACE INTO kv(key, value) VALUES(?, ?)", arrayOf<Any?>(key, value))
    }

    @Synchronized
    fun getKv(key: String): ByteArray? {
        db.rawQuery("SELECT value FROM kv WHERE key = ?", arrayOf(key)).use { c ->
            if (c.moveToFirst() && !c.isNull(0)) return c.getBlob(0)
        }
        return null
    }

    /** Deletes all rows (messages, contacts, engine state) and compacts the database file. */
    @Synchronized
    fun clearAll() {
        db.execSQL("DELETE FROM messages")
        db.execSQL("DELETE FROM contacts")
        db.execSQL("DELETE FROM kv")
        try {
            db.execSQL("VACUUM")
        } catch (_: Exception) {
        }
    }

    @Synchronized
    fun close() {
        try {
            db.close()
        } catch (_: Exception) {
        }
    }
}
