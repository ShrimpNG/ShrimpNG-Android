package com.v2ray.ang.handler

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class DecoyGateTest {

    @Test
    fun `shouldGateBehindDecoy gates only active locked non-bypass screens`() {
        assertTrue(shouldGateBehindDecoy(decoyActive = true, unlocked = false, bypassGate = false))
        assertFalse(shouldGateBehindDecoy(decoyActive = true, unlocked = true, bypassGate = false))
        assertFalse(shouldGateBehindDecoy(decoyActive = true, unlocked = false, bypassGate = true))
        assertFalse(shouldGateBehindDecoy(decoyActive = false, unlocked = false, bypassGate = false))
    }

    @Test
    fun `DecoyAutoLock unlock and lock transitions update state`() {
        DecoyAutoLock.markLocked()
        assertFalse(DecoyAutoLock.isUnlocked())
        DecoyAutoLock.markUnlocked()
        assertTrue(DecoyAutoLock.isUnlocked())
        DecoyAutoLock.markLocked()
        assertFalse(DecoyAutoLock.isUnlocked())
    }
}
