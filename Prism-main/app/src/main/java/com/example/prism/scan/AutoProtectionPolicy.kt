package com.example.prism.scan

import com.example.prism.ThreatLevel

/**
 * When does the screen monitor use the Google link check?
 *
 *  - Only while **Auto-Protection** is on, which is a Plus feature (Plus plan + the switch + a login).
 *  - Only when the user actually **opens (taps) a link**. Links that merely sit on the screen get the
 *    Normal scan on the phone, which is free and offline. That keeps the number of Google calls small:
 *    one per link the user opens, and the 7-day cache makes repeats free.
 *
 * Pure logic (no Android), so it is unit tested.
 */
object AutoProtectionPolicy {
    /** Auto-Protection is really active for this user. */
    fun armed(plan: String?, switchOn: Boolean, hasToken: Boolean): Boolean =
        plan == "PLUS" && switchOn && hasToken

    /** Ask Google for this link? Only for a tapped link while armed. */
    fun useGoogle(armed: Boolean, interactive: Boolean): Boolean = armed && interactive

    /**
     * May this Normal-only result be remembered? While armed, a passive result must NOT be cached:
     * otherwise the later tap on the same link would hit the cache and skip Google.
     * (A tapped link's cacheability comes from CombinedScan: cached only if Google answered.)
     */
    fun passiveResultCacheable(armed: Boolean, interactive: Boolean): Boolean = !(armed && !interactive)

    /**
     * Should the screen monitor read the whole window of this app, without a tap?
     * Only for browsers, and there only the address bar (the page the user opened). Chats (WhatsApp, LINE...)
     * are never read passively: their messages produced false alarms. A link in a chat is checked when tapped.
     */
    fun watchWindow(isBrowser: Boolean): Boolean = isBrowser

    /**
     * Verdict for a link the user opened, decided by Google Web Risk (plus the user's own lists).
     *  - on the user's block list, or listed by Google -> DANGER (block screen)
     *  - on the user's trust list, or Google lists nothing -> SAFE
     *  - Google could not answer ([googleListed] = null, e.g. the free server was still waking up):
     *    Prism's own check on the phone ([localLevel]) decides, so a dangerous link is never let through
     *    in silence. If that check finds nothing -> null: show "could not check" (never "looks safe").
     * Only links the user opened get here, so ordinary chat text never raises an alarm.
     */
    fun openedLinkLevel(
        blocked: Boolean,
        trusted: Boolean,
        googleListed: Boolean?,
        localLevel: ThreatLevel? = null
    ): ThreatLevel? = when {
        blocked -> ThreatLevel.DANGER
        trusted -> ThreatLevel.SAFE
        googleListed == true -> ThreatLevel.DANGER
        googleListed == false -> ThreatLevel.SAFE
        localLevel != null && localLevel != ThreatLevel.SAFE -> localLevel
        else -> null
    }

    /**
     * How long the screen monitor waits for Google on a tapped link. Short on purpose: the page is already
     * opening, so a late answer is useless. Under 8 s, ApiClient does not stretch it to wait for a sleeping
     * server; the server is woken earlier instead, when a watched app comes to the front ([WAKE_INTERVAL_MS]).
     */
    const val OPENED_LINK_GOOGLE_TIMEOUT_MS = 7_000

    /** Wake the server when a watched app comes to the front, at most this often, so it is ready before a tap. */
    const val WAKE_INTERVAL_MS = 5 * 60_000L
}
