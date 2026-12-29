package com.example.prism.scan

import com.example.prism.ThreatLevel
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class AutoProtectionPolicyTest {
    @Test fun armedNeedsPlusSwitchAndLogin() {
        assertTrue(AutoProtectionPolicy.armed("PLUS", switchOn = true, hasToken = true))
        assertFalse("Free plan", AutoProtectionPolicy.armed("FREE", true, true))
        assertFalse("no plan chosen", AutoProtectionPolicy.armed(null, true, true))
        assertFalse("switch off", AutoProtectionPolicy.armed("PLUS", false, true))
        assertFalse("logged out", AutoProtectionPolicy.armed("PLUS", true, false))
    }

    @Test fun googleOnlyForATappedLinkWhileArmed() {
        assertTrue(AutoProtectionPolicy.useGoogle(armed = true, interactive = true))
        assertFalse("link merely on screen", AutoProtectionPolicy.useGoogle(true, false))
        assertFalse("not armed, even if tapped", AutoProtectionPolicy.useGoogle(false, true))
        assertFalse(AutoProtectionPolicy.useGoogle(false, false))
    }

    @Test fun passiveResultIsNotCachedWhileArmedSoTheTapStillReachesGoogle() {
        assertFalse(AutoProtectionPolicy.passiveResultCacheable(armed = true, interactive = false))
        assertTrue("tapped: CombinedScan decides", AutoProtectionPolicy.passiveResultCacheable(true, true))
        assertTrue("not armed: caching unchanged", AutoProtectionPolicy.passiveResultCacheable(false, false))
        assertTrue(AutoProtectionPolicy.passiveResultCacheable(false, true))
    }

    @Test fun chatsAreNeverReadWithoutATap() {
        assertFalse("WhatsApp, LINE...: only tapped links", AutoProtectionPolicy.watchWindow(isBrowser = false))
        assertTrue("browser: the address bar (page opened)", AutoProtectionPolicy.watchWindow(isBrowser = true))
    }

    @Test fun openedLinkIsDecidedByGoogleAndTheUsersLists() {
        assertEquals(ThreatLevel.DANGER, AutoProtectionPolicy.openedLinkLevel(blocked = false, trusted = false, googleListed = true))
        assertEquals(ThreatLevel.SAFE, AutoProtectionPolicy.openedLinkLevel(false, false, googleListed = false))
        assertNull("Google unreachable: no false alarm", AutoProtectionPolicy.openedLinkLevel(false, false, googleListed = null))
        assertEquals("block list beats all", ThreatLevel.DANGER, AutoProtectionPolicy.openedLinkLevel(true, true, false))
        assertEquals("trusted", ThreatLevel.SAFE, AutoProtectionPolicy.openedLinkLevel(false, true, null))
    }

    @Test fun whenGoogleCannotAnswerTheTappedLinkFallsBackToPrismsOwnCheck() {
        assertEquals("server asleep, phone says dangerous: still blocked", ThreatLevel.DANGER,
            AutoProtectionPolicy.openedLinkLevel(false, false, googleListed = null, localLevel = ThreatLevel.DANGER))
        assertEquals(ThreatLevel.WARNING,
            AutoProtectionPolicy.openedLinkLevel(false, false, null, localLevel = ThreatLevel.WARNING))
        assertNull("phone finds nothing: 'could not check', never 'looks safe'",
            AutoProtectionPolicy.openedLinkLevel(false, false, null, localLevel = ThreatLevel.SAFE))
        assertEquals("Google answered: Google wins over the phone", ThreatLevel.SAFE,
            AutoProtectionPolicy.openedLinkLevel(false, false, googleListed = false, localLevel = ThreatLevel.DANGER))
    }
}
