package com.example.prism.accessibility

import android.accessibilityservice.AccessibilityService
import android.content.Intent
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import android.util.Log
import android.view.accessibility.AccessibilityEvent
import android.widget.Toast
import com.example.prism.ThreatLevel
import com.example.prism.data.UrlKeys
import com.example.prism.net.ApiClient
import com.example.prism.scan.AutoProtectionPolicy
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * Prism Screen Shield - the accessibility layer of the merged app.
 *
 * Only links the user TAPS are checked, and a warning appears only when the link is bad:
 *  - Chats (WhatsApp, LINE, SMS): the links on screen are remembered silently, never checked or shown.
 *    A tap is recognised when the app reports it, or when the screen that opens right after (a browser,
 *    a small browser window, an in-app browser, a dialog) shows one of those links; see [TappedLinkMatcher].
 *  - Browsers: the page in the address bar (the link that was opened).
 * Prism decides ([ScreenScanCoordinator]): block/trust lists, on-device rules + ML, and Google Web Risk.
 *
 * Decisions:
 *  - DANGER  -> full-screen blocking shield; a tap also cancels the navigation.
 *  - WARNING -> caution shield.
 *  - SAFE    -> nothing is shown.
 *  - "I trust this site" writes the host to the encrypted whitelist through the repository.
 *
 * Performance: events are throttled, tree walks are node-capped, analysis runs on
 * [Dispatchers.Default]/IO, and only the overlay is touched on the main thread.
 */
class PhishingDetectionService : AccessibilityService() {

    companion object {
        private const val TAG = "PrismShield"

        private const val WINDOW_SCAN_INTERVAL_MS = 350L
        /** How long the screen opened by a tap is watched for its link to appear (pages load slowly). */
        private const val OPENED_SCREEN_WINDOW_MS = 8_000L

        /**
         * A URL already handled from the screen is not re-analysed (and therefore not written to
         * History again) for this long. Interactive clicks bypass it. Five minutes keeps the
         * encrypted history readable while still catching links that change after a blacklist sync.
         */
        private const val URL_DEDUPE_TTL_MS = 5 * 60_000L
        private const val SAFE_TOAST_INTERVAL_MS = 10 * 60_000L
        private const val AUTO_BACK_DELAY_MS = 300L

        private const val MAX_URLS_PER_WINDOW = 5
        private const val MAX_CLICK_URLS = 2
        private const val RECENT_URL_CAPACITY = 128

        @Volatile
        private var connected = false

        /** True while the service is bound and able to shield the screen. */
        fun isRunning(): Boolean = connected
    }

    private var serviceScope = newScope()
    private val mainHandler = Handler(Looper.getMainLooper())

    private var coordinator: ScreenScanCoordinator? = null
    private var settings: ScreenShieldSettings? = null
    private var shield: ThreatShieldController? = null

    private var lastWindowScanAt = 0L
    private val matcher = TappedLinkMatcher()
    /** The screen that opened after a chat link was visible (in-app browser, browser window, dialog). */
    private var openedPackage: String? = null
    private var openedUntil = 0L
    private var lastWakeAt = 0L
    private var autoBackPendingForUrl: String? = null
    private var autoBackDoneForUrl: String? = null

    /** Insertion-ordered LRU of recently handled URLs. */
    private val recentUrls = LinkedHashMap<String, Long>(64, 0.75f, true)
    private val continuedUrls = HashSet<String>()
    private val warningToastAt = HashMap<String, Long>()

    // ---------------------------------------------------------------------------------------
    // Lifecycle
    // ---------------------------------------------------------------------------------------

    override fun onServiceConnected() {
        super.onServiceConnected()

        serviceScope.cancel()
        serviceScope = newScope()

        val app = applicationContext
        coordinator = ScreenScanCoordinator(app)
        settings = ScreenShieldSettings(app)
        if (shield == null) shield = ThreatShieldController(this)

        connected = true
        Log.i(TAG, "Prism screen shield connected")
    }

    override fun onAccessibilityEvent(event: AccessibilityEvent?) {
        val currentEvent = event ?: return
        try {
            handleEvent(currentEvent)
        } catch (throwable: Throwable) {
            Log.w(TAG, "Skipped an accessibility event", throwable)
        }
    }

    override fun onInterrupt() {
        shield?.dismiss()
    }

    override fun onUnbind(intent: Intent?): Boolean {
        connected = false
        shield?.dismiss()
        Log.i(TAG, "Prism screen shield unbound")
        return super.onUnbind(intent)
    }

    override fun onDestroy() {
        connected = false
        serviceScope.cancel()
        shield?.destroy()
        shield = null
        super.onDestroy()
    }

    // ---------------------------------------------------------------------------------------
    // Event handling
    // ---------------------------------------------------------------------------------------

    private fun handleEvent(event: AccessibilityEvent) {
        val sourcePackage = event.packageName?.toString() ?: return

        // Never analyse our own overlay (would be an infinite feedback loop).
        if (sourcePackage == packageName) return
        if (sourcePackage in MonitoredApps.IGNORED) return
        if (shield?.isShowing == true) return

        val shieldSettings = settings ?: return
        val monitored = shieldSettings.monitorAllApps || MonitoredApps.isMonitored(sourcePackage)
        val now = SystemClock.elapsedRealtime()
        // An unlisted app matters only when it opens right after a chat link was on screen
        // (a small browser window or another browser showing the tapped link).
        if (!monitored && !matcher.hasRecent(now)) return
        // Screen monitoring is a Plus feature (as in 2.0).
        if (coordinator?.isActive() != true) return

        val isBrowser = MonitoredApps.isBrowser(sourcePackage)
        if (event.eventType == AccessibilityEvent.TYPE_WINDOW_STATE_CHANGED) {
            // Wake the free online server as soon as a watched app comes to the front, so Google can
            // answer quickly when a link is tapped. A sleeping server takes up to a minute to start.
            if (monitored) wakeServerIfIdle()
            onScreenChanged(event, sourcePackage, isBrowser, monitored, now)
            return
        }

        when (event.eventType) {
            AccessibilityEvent.TYPE_VIEW_CLICKED -> handleClick(event, sourcePackage)

            AccessibilityEvent.TYPE_WINDOW_CONTENT_CHANGED,
            AccessibilityEvent.TYPE_VIEW_SCROLLED,
            AccessibilityEvent.TYPE_VIEW_TEXT_CHANGED,
            AccessibilityEvent.TYPE_VIEW_FOCUSED -> when {
                isBrowser -> scanAddressBar(sourcePackage)
                // the screen that opened after a tap is still loading: its link may appear now
                sourcePackage == openedPackage && now < openedUntil -> readOpenedScreen(now)
                monitored -> rememberChatLinks(sourcePackage, now)
            }

            else -> Unit
        }
    }

    private fun wakeServerIfIdle() {
        val now = SystemClock.elapsedRealtime()
        if (lastWakeAt != 0L && now - lastWakeAt < AutoProtectionPolicy.WAKE_INTERVAL_MS) return
        lastWakeAt = now
        serviceScope.launch(Dispatchers.IO) { ApiClient.wakeUp() }
    }

    /**
     * A chat screen: remember the links on it, silently. Nothing is checked and nothing is shown for a
     * link that is only visible: only a tap triggers a check (see [TappedLinkMatcher]).
     */
    private fun rememberChatLinks(sourcePackage: String, now: Long) {
        if (now - lastWindowScanAt < WINDOW_SCAN_INTERVAL_MS) return
        lastWindowScanAt = now
        val scan = UrlExtractor.scanWindow(rootInActiveWindow ?: return)
        matcher.record(scan.urls, sourcePackage, now)
    }

    /**
     * A new screen came to the front. If a chat link was visible a moment ago and this screen is where a
     * tapped link lands (another app, an in-app browser, or a dialog), find out which link was tapped.
     */
    private fun onScreenChanged(event: AccessibilityEvent, sourcePackage: String, isBrowser: Boolean, monitored: Boolean, now: Long) {
        if (isBrowser) {
            lastWindowScanAt = 0L
            scanAddressBar(sourcePackage)   // a browser: the address bar is the link that was opened
            return
        }
        val scan = UrlExtractor.scanWindow(rootInActiveWindow ?: return)
        val className = event.className?.toString().orEmpty()
        val chatPackage = matcher.lastChatPackage
        val landingScreen = matcher.hasRecent(now) && (
            sourcePackage != chatPackage ||
                scan.hasWebView ||
                className.contains("Dialog", ignoreCase = true) ||
                className.contains("Browser", ignoreCase = true) ||
                className.contains("WebView", ignoreCase = true)
            )
        if (landingScreen) {
            openedPackage = sourcePackage
            openedUntil = now + OPENED_SCREEN_WINDOW_MS
            checkTappedLink(scan.urls, now, allowSingleFallback = true)
        } else if (monitored) {
            // Back in the chat: the next tap is a new visit, so it must be checked (and warned) again,
            // even for a link that was already checked or that the user chose to continue to.
            forgetHandledLinks()
            matcher.record(scan.urls, sourcePackage, now)
        }
    }

    /**
     * The repeat guards only stop a page that stays open from popping up again and again. Once the
     * user is back in a chat they are cleared, so every tap on a dangerous link warns again.
     */
    private fun forgetHandledLinks() {
        synchronized(recentUrls) { recentUrls.clear() }
        synchronized(continuedUrls) { continuedUrls.clear() }
    }

    /** The screen that opened after a tap is still loading: look for the link again. */
    private fun readOpenedScreen(now: Long) {
        if (now - lastWindowScanAt < WINDOW_SCAN_INTERVAL_MS) return
        lastWindowScanAt = now
        val scan = UrlExtractor.scanWindow(rootInActiveWindow ?: return)
        checkTappedLink(scan.urls, now, allowSingleFallback = false)
    }

    private fun checkTappedLink(openedUrls: List<String>, now: Long, allowSingleFallback: Boolean) {
        val tapped = matcher.match(openedUrls, now, allowSingleFallback) ?: return
        matcher.consume(tapped)
        openedUntil = 0L
        Log.i(TAG, "Tapped chat link: $tapped")
        enqueueAnalysis(tapped, matcher.lastChatPackage ?: openedPackage ?: return, tapped = true)
    }

    /** A tap the app reported: check the link(s) on what was tapped. */
    private fun handleClick(event: AccessibilityEvent, sourcePackage: String) {
        val urls = UrlExtractor.aroundNode(event.source)
        if (urls.isEmpty()) return
        urls.take(MAX_CLICK_URLS).forEach { url ->
            matcher.consume(url)
            enqueueAnalysis(url, sourcePackage, tapped = true)
        }
    }

    /** A browser: the page in the address bar is the link the user opened. */
    private fun scanAddressBar(sourcePackage: String) {
        val now = SystemClock.elapsedRealtime()
        if (now - lastWindowScanAt < WINDOW_SCAN_INTERVAL_MS) return
        lastWindowScanAt = now

        val root = rootInActiveWindow ?: return
        val scan = UrlExtractor.scanWindow(root, addressBarOnly = true)
        scan.urls.take(MAX_URLS_PER_WINDOW).forEach { url ->
            matcher.consume(url)
            enqueueAnalysis(url, sourcePackage, tapped = false)
        }
    }

    private fun enqueueAnalysis(
        url: String,
        sourcePackage: String,
        tapped: Boolean
    ) {
        val interactive = true   // every link checked here was opened by the user (see AutoProtectionPolicy)
        val cacheKey = UrlTextParser.cacheKey(url)
        if (cacheKey.length < 5) return

        val now = SystemClock.elapsedRealtime()
        synchronized(recentUrls) {
            val lastSeen = recentUrls[cacheKey]
            if (!tapped && lastSeen != null && now - lastSeen < URL_DEDUPE_TTL_MS) return
            recentUrls[cacheKey] = now
            if (recentUrls.size > RECENT_URL_CAPACITY) {
                recentUrls.keys.firstOrNull()?.let(recentUrls::remove)
            }
        }

        val scanCoordinator = coordinator ?: return
        serviceScope.launch {
            val verdict = runCatching { scanCoordinator.scan(url) }.getOrNull()
            withContext(Dispatchers.Main) {
                if (verdict != null) onVerdict(verdict, sourcePackage, interactive)
                else if (tapped) showUncheckedToast(url)
            }
        }
    }

    // ---------------------------------------------------------------------------------------
    // Decision execution
    // ---------------------------------------------------------------------------------------

    private fun onVerdict(verdict: UrlVerdict, sourcePackage: String, interactive: Boolean) {
        Log.i(TAG, "Screen verdict ${verdict.level} (${verdict.score}): ${verdict.url}")

        when (verdict.level) {
            ThreatLevel.SAFE -> Unit   // a good link: nothing is shown

            ThreatLevel.WARNING, ThreatLevel.DANGER -> {
                val cacheKey = UrlTextParser.cacheKey(verdict.url)
                val alreadyContinued = synchronized(continuedUrls) { continuedUrls.contains(cacheKey) }
                val shouldShow = !alreadyContinued && shouldPresentShield(verdict, sourcePackage, interactive)

                if (!alreadyContinued && !shouldShow) {
                    // A suspicious link sitting in a chat stays quiet until it is tapped.
                    showWarningToast(verdict, sourcePackage)
                }
                if (shouldShow) {
                    presentShield(verdict, sourcePackage, interactive)
                }
            }
        }
    }

    private fun shouldPresentShield(
        verdict: UrlVerdict,
        sourcePackage: String,
        interactive: Boolean
    ): Boolean = when (verdict.level) {
        ThreatLevel.DANGER -> true
        ThreatLevel.WARNING -> interactive || MonitoredApps.isBrowser(sourcePackage)
        ThreatLevel.SAFE -> false
    }

    private fun presentShield(
        verdict: UrlVerdict,
        sourcePackage: String,
        interactive: Boolean
    ): Boolean {
        val shieldController = shield ?: return false
        val shieldSettings = settings ?: return false
        val domain = verdict.domain ?: verdict.host

        autoBackPendingForUrl = null
        autoBackDoneForUrl = null

        if (!shieldSettings.overlayEnabled) {
            Toast.makeText(
                this,
                "Prism: suspicious link detected (${domain ?: verdict.url})",
                Toast.LENGTH_LONG
            ).show()
            return false
        }

        shieldController.show(
            verdict = verdict,
            sourceLabel = "Detected in ${MonitoredApps.displayName(sourcePackage)}",
            actions = ShieldActions(
                onLeave = { leavePage(verdict.url) },
                onContinue = {
                    synchronized(continuedUrls) { continuedUrls.add(UrlTextParser.cacheKey(verdict.url)) }
                    autoBackPendingForUrl = null
                    autoBackDoneForUrl = null
                    Toast.makeText(
                        this,
                        "Continuing to ${domain ?: "this site"} - stay alert.",
                        Toast.LENGTH_SHORT
                    ).show()
                },
                onTrust = {
                    synchronized(continuedUrls) { continuedUrls.add(UrlTextParser.cacheKey(verdict.url)) }
                    autoBackPendingForUrl = null
                    autoBackDoneForUrl = null
                    val target = verdict.url
                    serviceScope.launch {
                        val ok = runCatching { coordinator?.trust(target) ?: false }.getOrDefault(false)
                        withContext(Dispatchers.Main) {
                            Toast.makeText(
                                this@PhishingDetectionService,
                                if (ok) {
                                    "${domain ?: target} added to your allowlist"
                                } else {
                                    "Could not trust this site"
                                },
                                Toast.LENGTH_SHORT
                            ).show()
                        }
                    }
                }
            )
        )

        // For a click on a dangerous link, cancel the navigation that is already in flight.
        if (verdict.level == ThreatLevel.DANGER && interactive) {
            val targetUrl = verdict.url
            autoBackPendingForUrl = targetUrl
            mainHandler.postDelayed({
                if (autoBackPendingForUrl != targetUrl) return@postDelayed
                autoBackPendingForUrl = null
                if (shield?.isShowing == true) {
                    performGlobalAction(GLOBAL_ACTION_BACK)
                    autoBackDoneForUrl = targetUrl
                }
            }, AUTO_BACK_DELAY_MS)
        }
        return true
    }

    private fun leavePage(url: String) {
        forgetHandledLinks()   // the user left the page: tapping the link again warns again
        val alreadyCancelled = autoBackDoneForUrl == url
        autoBackPendingForUrl = null
        autoBackDoneForUrl = null
        if (!alreadyCancelled) performGlobalAction(GLOBAL_ACTION_BACK)
    }

    private fun showWarningToast(verdict: UrlVerdict, sourcePackage: String) {
        val domain = verdict.domain ?: verdict.host ?: return
        if (!reserveToastSlot(warningToastAt, domain)) return
        Toast.makeText(
            this,
            "Prism: suspicious link in ${MonitoredApps.displayName(sourcePackage)} - check before tapping",
            Toast.LENGTH_SHORT
        ).show()
    }

    /** Google could not answer (offline, server waking up): say so instead of guessing. */
    private fun showUncheckedToast(url: String) {
        val domain = UrlKeys.host(url)?.let { UrlTextParser.registrableDomain(it) } ?: url
        if (!reserveToastSlot(warningToastAt, "unchecked:$domain")) return
        Toast.makeText(this, "Prism: could not check $domain with Google right now", Toast.LENGTH_SHORT).show()
    }

    /** True when this domain has not produced a toast recently, so we never spam the user. */
    private fun reserveToastSlot(tracker: MutableMap<String, Long>, key: String): Boolean {
        val now = SystemClock.elapsedRealtime()
        synchronized(tracker) {
            val last = tracker[key]
            if (last != null && now - last < SAFE_TOAST_INTERVAL_MS) return false
            tracker[key] = now
            return true
        }
    }

    private fun newScope(): CoroutineScope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
}
