package com.example.prism.accessibility

import android.content.Context
import android.util.Log
import com.example.prism.ScanReason
import com.example.prism.ThreatLevel
import com.example.prism.data.PrismDatabase
import com.example.prism.data.ScanRepository
import com.example.prism.data.ScanSource
import com.example.prism.data.UrlKeys
import com.example.prism.net.ApiClient
import com.example.prism.net.WebRiskResult
import com.example.prism.scan.AutoProtectionPolicy
import com.example.prism.scan.CombinedScan
import com.example.prism.scan.GoogleStatus
import com.example.prism.scan.ManualScanAnalyzer
import com.example.prism.scan.PhoneNumbers
import com.example.prism.scan.UrlMlModel
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext

/**
 * Bridge between the accessibility service and the app's existing detection stack.
 *
 * Only links the user opens are checked (a tap in a chat, or the page in a browser address bar).
 * Google Web Risk decides, with the user's block and trust lists. The link still goes through the
 * Manual Scan pipeline (`blacklist -> whitelist -> cache -> rules + ML + Google -> save to Room`), so it
 * appears in History and updates the dashboard counters, but the on-device rules never raise an alarm here.
 */
class ScreenScanCoordinator(private val context: Context) {

    private val initLock = Mutex()

    @Volatile
    private var repository: ScanRepository? = null

    @Volatile
    private var model: UrlMlModel? = null

    @Volatile
    private var ready = false

    /** Auto-Protection is on for this user (Plus plan + the switch + signed in). The screen monitor does nothing otherwise. */
    fun isArmed(): Boolean {
        val prefs = context.getSharedPreferences("prism_prefs", Context.MODE_PRIVATE)
        return AutoProtectionPolicy.armed(
            prefs.getString("prism_plan", null),
            prefs.getBoolean("prism_auto_protection", false),
            prefs.getString("prism_token", null) != null
        )
    }

    /**
     * Checks a link the user opened (tapped in a chat, or the page in a browser's address bar).
     * Google Web Risk decides, together with the user's block and trust lists; see
     * [AutoProtectionPolicy.openedLinkLevel]. The on-device rules and ML still run so History has the
     * full analysis, but they never raise an alarm on their own: that produced false alarms on chat text.
     *
     * If Google cannot answer in time (offline, the free server still waking up), Prism's own check of this
     * tapped link decides instead, so a dangerous link is never let through in silence.
     * Returns null only when Google could not answer and Prism's own check found nothing: "could not check".
     */
    suspend fun scan(rawUrl: String): UrlVerdict? {
        val prefs = context.getSharedPreferences("prism_prefs", Context.MODE_PRIVATE)
        val token = prefs.getString("prism_token", null) ?: return null
        val google: suspend (String) -> WebRiskResult =
            { links -> withContext(Dispatchers.IO) { ApiClient.webRiskCheck(token, links, GOOGLE_TIMEOUT_MS) } }

        ensureReady()
        val repo = repository ?: return googleOnly(rawUrl, google)

        val result = runCatching {
            withContext(Dispatchers.IO) {
                val blocked = repo.blacklistValues()
                repo.scan(rawUrl) { text ->
                    val manual = ManualScanAnalyzer.analyze(text, model, true, blocked)
                    val outcome = manual.copy(
                        reasons = manual.reasons + ScanReason(
                            rule = "screen_scan",
                            detail = "Checked when you opened the link",
                            points = 0,
                            severity = "low"
                        ),
                        infoLines = manual.infoLines + "Source: screen monitoring"
                    )
                    CombinedScan.run(outcome, google)
                }
            }
        }.onFailure { Log.w(TAG, "Screen scan failed, asking Google only", it) }
            .getOrNull() ?: return googleOnly(rawUrl, google)

        val outcome = result.outcome
        val listedReason = outcome.reasons.firstOrNull { it.rule == "web_risk" }
        val googleListed: Boolean? = when {
            listedReason != null -> true
            result.source == ScanSource.FRESH ->
                if (outcome.googleStatus == GoogleStatus.CHECKED) false else null
            // a cached result may come from a scan without Google: ask Google now
            result.source == ScanSource.CACHE -> runCatching { google(rawUrl).isDangerous }.getOrNull()
            else -> null   // block / trust list: decided below without Google
        }
        val blocked = result.source == ScanSource.BLACKLIST
        val trusted = result.source == ScanSource.WHITELIST
        val level = AutoProtectionPolicy.openedLinkLevel(
            blocked = blocked,
            trusted = trusted,
            googleListed = googleListed,
            localLevel = outcome.threat
        ) ?: return null
        val decidedByPhone = !blocked && !trusted && googleListed == null

        val reason = when {
            blocked -> "You blocked this site"
            trusted -> "You trust this site"
            listedReason != null -> listedReason.detail
            googleListed == true -> "Google lists this site as dangerous"
            decidedByPhone -> outcome.reasons
                .filter { it.points > 0 && it.rule != "screen_scan" && it.rule != "from_cache" }
                .maxByOrNull { it.points }?.detail
                ?.let { "$it (Google could not be reached in time: Prism's own check)" }
                ?: "Prism's own check flagged this link (Google could not be reached in time)"
            else -> "Not on Google's list of dangerous sites"
        }
        return verdict(rawUrl, level, reason, if (decidedByPhone) "Prism check" else "Google Web Risk", when (result.source) {
            ScanSource.WHITELIST -> VerdictSource.WHITELIST
            ScanSource.BLACKLIST -> VerdictSource.BLACKLIST
            ScanSource.CACHE -> VerdictSource.CACHE
            ScanSource.FRESH -> VerdictSource.LOCAL
        })
    }

    /** The database could not be opened: still let Google decide. */
    private suspend fun googleOnly(rawUrl: String, google: suspend (String) -> WebRiskResult): UrlVerdict? {
        val listed = runCatching { google(rawUrl).isDangerous }.getOrNull()
        val level = AutoProtectionPolicy.openedLinkLevel(false, false, listed) ?: return null
        val reason = if (listed == true) "Google lists this site as dangerous" else "Not on Google's list of dangerous sites"
        return verdict(rawUrl, level, reason, "Google Web Risk", VerdictSource.LOCAL)
    }

    private fun verdict(rawUrl: String, level: ThreatLevel, reason: String, by: String, source: VerdictSource): UrlVerdict {
        val host = UrlKeys.host(rawUrl)
        val flagged = level != ThreatLevel.SAFE
        return UrlVerdict(
            url = rawUrl,
            host = host,
            domain = host?.let { UrlTextParser.registrableDomain(it) },
            level = level,
            score = when (level) { ThreatLevel.DANGER -> 100; ThreatLevel.WARNING -> 60; ThreatLevel.SAFE -> 0 },
            reason = reason,
            signals = if (flagged) listOf(RiskSignal(by, 100, reason)) else emptyList(),
            source = source
        )
    }

    /** Adds the URL's host to the encrypted whitelist (manual override loop). */
    suspend fun trust(rawUrl: String): Boolean {
        ensureReady()
        val repo = repository ?: return false
        return runCatching {
            withContext(Dispatchers.IO) { repo.trust(rawUrl) }
        }.onFailure { Log.w(TAG, "Could not trust $rawUrl", it) }
            .getOrDefault(false)
    }

    // ---------------------------------------------------------------------------------------

    private suspend fun ensureReady() {
        if (ready) return
        initLock.withLock {
            if (ready) return
            withContext(Dispatchers.IO) {
                runCatching {
                    // Merge glue (2.0): the service can start without the UI, and the 2.0 analyzer needs
                    // libphonenumber initialised. Idempotent; same call as AppStateViewModel.
                    PhoneNumbers.init(context)
                    val db = PrismDatabase.open(context)
                    repository = ScanRepository(
                        db.historyDao(),
                        db.whitelistDao(),
                        db.blacklistDao(),
                        db.urlCacheDao()
                    )
                    model = runCatching {
                        UrlMlModel.fromJson(
                            context.assets.open("url_model.json").bufferedReader().use { it.readText() }
                        )
                    }.getOrNull()
                    ready = true
                    Log.i(TAG, "Screen scanner ready (ML model: ${model != null})")
                }.onFailure {
                    Log.e(TAG, "Could not open the encrypted database; using heuristics only", it)
                }
            }
        }
    }

    private companion object {
        const val TAG = "PrismShield"
        const val GOOGLE_TIMEOUT_MS = AutoProtectionPolicy.OPENED_LINK_GOOGLE_TIMEOUT_MS
    }
}
