package com.example.prism.accessibility

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class TappedLinkMatcherTest {
    private val phishing = "http://testsafebrowsing.appspot.com/s/phishing.html"
    private val other = "https://example.com/page"

    @Test fun theLinkShownOnTheOpenedScreenIsTheTappedOne() {
        val m = TappedLinkMatcher()
        m.record(listOf(phishing, other), "com.whatsapp", now = 1_000)
        // a small browser window shows only the site name
        assertEquals(phishing, m.match(listOf("testsafebrowsing.appspot.com"), now = 3_000))
        assertEquals(other, m.match(listOf("https://www.example.com/page?x=1"), now = 3_000))
        assertEquals("com.whatsapp", m.lastChatPackage)
    }

    @Test fun aScreenShowingAnotherSiteIsNotATap() {
        val m = TappedLinkMatcher()
        m.record(listOf(phishing), "com.whatsapp", now = 1_000)
        assertNull(m.match(listOf("https://news.example.org"), now = 2_000))
    }

    @Test fun linksSeenLongAgoDoNotCount() {
        val m = TappedLinkMatcher(windowMs = 20_000)
        m.record(listOf(phishing), "com.whatsapp", now = 1_000)
        assertTrue(m.hasRecent(now = 20_000))
        assertFalse(m.hasRecent(now = 30_000))
        assertNull(m.match(listOf("testsafebrowsing.appspot.com"), now = 30_000))
    }

    @Test fun noReadableLinkOnTheNewScreenFallsBackOnlyWhenOneSiteWasVisible() {
        val one = TappedLinkMatcher()
        one.record(listOf(phishing), "com.whatsapp", now = 1_000)
        assertEquals(phishing, one.match(emptyList(), now = 2_000, allowSingleFallback = true))
        assertNull("fallback not allowed", one.match(emptyList(), now = 2_000))

        val two = TappedLinkMatcher()
        two.record(listOf(phishing, other), "com.whatsapp", now = 1_000)
        assertNull("two sites: cannot tell which was tapped", two.match(emptyList(), now = 2_000, allowSingleFallback = true))
    }

    @Test fun aHandledLinkIsNotMatchedAgain() {
        val m = TappedLinkMatcher()
        m.record(listOf(phishing), "com.whatsapp", now = 1_000)
        m.consume(phishing)
        assertNull(m.match(listOf("testsafebrowsing.appspot.com"), now = 2_000))
    }

    @Test fun seeingTheLinkAgainKeepsItFresh() {
        val m = TappedLinkMatcher(windowMs = 20_000)
        m.record(listOf(phishing), "com.whatsapp", now = 1_000)
        m.record(listOf(phishing), "com.whatsapp", now = 25_000)   // still on screen
        assertEquals(phishing, m.match(listOf("testsafebrowsing.appspot.com"), now = 30_000))
    }
}
