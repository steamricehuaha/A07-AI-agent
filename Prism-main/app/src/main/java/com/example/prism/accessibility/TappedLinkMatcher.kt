package com.example.prism.accessibility

import com.example.prism.data.UrlKeys

/**
 * Works out which chat link the user tapped.
 *
 * Chat apps (WhatsApp, LINE...) usually do NOT report a tap on a link inside a message: the link is part
 * of the message text. So the screen monitor silently remembers the links visible in a chat ([record]),
 * without checking them or showing anything. When a new screen opens shortly afterwards (a browser, a
 * small browser window, WhatsApp's own in-app browser, a "open this link?" dialog) and it shows one of
 * those links, that link is the one the user tapped ([match]).
 *
 * Pure logic (no Android), so it is unit tested. Times are in milliseconds from any monotonic clock.
 */
class TappedLinkMatcher(
    /** A link counts as "just seen" for this long after it was last visible in the chat. */
    private val windowMs: Long = 20_000L,
    private val capacity: Int = 32
) {
    private data class Seen(val url: String, val host: String, val at: Long)

    /** key = host; the newest URL for that host. Insertion order = last seen. */
    private val seen = LinkedHashMap<String, Seen>()

    /** The chat app the links were last seen in. */
    var lastChatPackage: String? = null
        private set

    @Synchronized
    fun record(urls: List<String>, chatPackage: String, now: Long) {
        if (urls.isEmpty()) return
        lastChatPackage = chatPackage
        for (url in urls) {
            val host = UrlKeys.host(url) ?: continue
            seen.remove(host)
            seen[host] = Seen(url, host, now)
        }
        while (seen.size > capacity) seen.remove(seen.keys.first())
    }

    /** A chat link was visible a moment ago, so a screen opening now may be the result of a tap. */
    @Synchronized
    fun hasRecent(now: Long): Boolean = seen.values.any { now - it.at <= windowMs }

    /**
     * The chat link that [openedUrls] (the links readable on the newly opened screen) belongs to, or null.
     * Matched by site: "testsafebrowsing.appspot.com" on the new screen matches the full link from the chat.
     * When the new screen shows no readable link at all (some in-app browsers show only the page title) and
     * exactly one site was visible in the chat, that one is taken: it is the only link that could be tapped.
     */
    @Synchronized
    fun match(openedUrls: List<String>, now: Long, allowSingleFallback: Boolean = false): String? {
        val recent = seen.values.filter { now - it.at <= windowMs }
        if (recent.isEmpty()) return null
        for (url in openedUrls) {
            val host = UrlKeys.host(url) ?: continue
            recent.lastOrNull { sameSite(it.host, host) }?.let { return it.url }
        }
        if (allowSingleFallback && openedUrls.isEmpty() && recent.size == 1) return recent.single().url
        return null
    }

    /** This link was handled (checked once): forget it so the same tap is not checked twice. */
    @Synchronized
    fun consume(url: String) {
        val host = UrlKeys.host(url) ?: return
        seen.keys.filter { sameSite(it, host) }.forEach { seen.remove(it) }
    }

    private fun sameSite(a: String, b: String): Boolean =
        a == b || a.endsWith(".$b") || b.endsWith(".$a")
}
