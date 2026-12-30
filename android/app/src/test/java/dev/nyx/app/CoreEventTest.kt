package dev.nyx.app

import dev.nyx.app.core.CoreEvent
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class CoreEventTest {
    @Test
    fun parsesMessage() {
        val raw = """{"type":"message","direction":"in","peer":"abcd","msg_id":"01","timestamp_ms":123,"received_at_ms":456,"kind":1,"text":"hello"}"""
        val ev = CoreEvent.parse(raw) as CoreEvent.Message
        assertEquals("in", ev.direction)
        assertEquals("abcd", ev.peer)
        assertEquals("01", ev.msgId)
        assertEquals(123L, ev.timestampMs)
        assertEquals(456L, ev.receivedAtMs)
        assertEquals(1, ev.kind)
        assertEquals("hello", ev.text)
    }

    @Test
    fun parsesContactAddedAndRemoved() {
        val added = CoreEvent.parse("""{"type":"contact_added","peer":"aa","name":"Bob"}""") as CoreEvent.ContactChanged
        assertEquals("aa", added.peer)
        assertEquals("Bob", added.name)
        val removed = CoreEvent.parse("""{"type":"contact_removed","peer":"aa"}""") as CoreEvent.ContactChanged
        assertEquals("aa", removed.peer)
        assertEquals(null, removed.name)
    }

    @Test
    fun parsesSessionCardStatusError() {
        val s = CoreEvent.parse("""{"type":"session","peer":"p","session_id":"s1"}""") as CoreEvent.Session
        assertEquals("s1", s.sessionId)
        val c = CoreEvent.parse("""{"type":"card","peer_id":"p","name":"N","invite":"NYX1"}""") as CoreEvent.Card
        assertEquals("NYX1", c.invite)
        val st = CoreEvent.parse("""{"type":"status","stage":"iroh_online","message":"ok"}""") as CoreEvent.Status
        assertEquals("iroh_online", st.stage)
        val e = CoreEvent.parse("""{"type":"error","message":"boom"}""") as CoreEvent.Error
        assertEquals("boom", e.message)
    }

    @Test
    fun unknownOrMalformedIsUnknown() {
        assertTrue(CoreEvent.parse("""{"type":"wat"}""") is CoreEvent.Unknown)
        assertTrue(CoreEvent.parse("not json") is CoreEvent.Unknown)
        assertTrue(CoreEvent.parse("") is CoreEvent.Unknown)
    }
}
