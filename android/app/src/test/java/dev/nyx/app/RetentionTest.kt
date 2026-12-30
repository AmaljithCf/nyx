package dev.nyx.app

import dev.nyx.app.data.Retention
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class RetentionTest {
    @Test
    fun retentionIsSevenDays() {
        assertEquals(7L * 24 * 60 * 60 * 1000, Retention.RETENTION_MS)
    }

    @Test
    fun expiryAddsRetention() {
        val now = 1_700_000_000_000L
        assertEquals(now + Retention.RETENTION_MS, Retention.expiryFor(now))
    }

    @Test
    fun expiredBoundaryIsInclusive() {
        val now = 1_700_000_000_000L
        val exp = Retention.expiryFor(now)
        assertTrue(Retention.isExpired(exp, exp))
        assertTrue(Retention.isExpired(exp, exp + 1))
        assertFalse(Retention.isExpired(exp, exp - 1))
    }

    @Test
    fun remainingClampsToZero() {
        assertEquals(0L, Retention.remainingMs(100L, 200L))
        assertEquals(50L, Retention.remainingMs(200L, 150L))
    }
}
