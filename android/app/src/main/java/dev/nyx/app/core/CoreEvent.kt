package dev.nyx.app.core

import org.json.JSONObject

/** Events emitted by the Rust core and parsed from the JSON event queue. */
sealed class CoreEvent {
    data class Message(
        val direction: String,
        val peer: String,
        val msgId: String,
        val timestampMs: Long,
        val receivedAtMs: Long,
        val kind: Int,
        val text: String,
    ) : CoreEvent()

    data class ContactChanged(val peer: String, val name: String?) : CoreEvent()
    data class Session(val peer: String, val sessionId: String) : CoreEvent()
    data class Card(val peerId: String, val name: String, val invite: String) : CoreEvent()
    data class Status(val stage: String, val message: String) : CoreEvent()
    data class Error(val message: String) : CoreEvent()
    object Unknown : CoreEvent()

    companion object {
        fun parse(raw: String): CoreEvent {
            return try {
                val o = JSONObject(raw)
                when (o.optString("type")) {
                    "message" -> Message(
                        direction = o.optString("direction", "in"),
                        peer = o.optString("peer"),
                        msgId = o.optString("msg_id"),
                        timestampMs = o.optLong("timestamp_ms"),
                        receivedAtMs = o.optLong("received_at_ms", 0L),
                        kind = o.optInt("kind", 1),
                        text = o.optString("text"),
                    )
                    "contact_added" -> ContactChanged(o.optString("peer"), o.optString("name"))
                    "contact_removed" -> ContactChanged(o.optString("peer"), null)
                    "session" -> Session(o.optString("peer"), o.optString("session_id"))
                    "card" -> Card(
                        peerId = o.optString("peer_id"),
                        name = o.optString("name"),
                        invite = o.optString("invite"),
                    )
                    "status" -> Status(o.optString("stage"), o.optString("message"))
                    "error" -> Error(o.optString("message"))
                    else -> Unknown
                }
            } catch (_: Exception) {
                Unknown
            }
        }
    }
}
