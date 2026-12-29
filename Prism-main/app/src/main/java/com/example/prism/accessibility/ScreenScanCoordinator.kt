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
 * Only links the user taps are checked (see [TappedLinkMatcher]); they go through the same pipeline as
 * Manual Scan on Plus (`blacklist -> whitelist -> cache -> rules + ML + Google -> save to Room`), so they
 * appear in History and update the dashboard counters.
 */
class ScreenScanCoordinator(private val context: Context) {

    private val initLock = Mutex()

    @Volatile
    private var repository: ScanRepository? = null

    @Volatile
    private var model: UrlMlModel? = null

    @Volatile
    private var ready = false

    /** The screen monitor works for Plus members (as in 2.0). It only ever checks links the user taps. */
    fun isActive(): Boolean {
        val prefs = context.getSharedPreferences("prism_prefs", Context.MODE_PRIVATE)
        return prefs.getString("prism_plan", null) == "PLUS"
    }

    /**
     * Checks a link the user tapped (in a chat, or opened in a browser). **Prism decides**, exactly like a
     * Manual Scan on Plus: the user's block/trust lists, the on-device rules + ML, and Google Web Risk.
     * Google has priority when it answers; if it cannot answer in time (offline, the free server still
     * waking up), the on-device check decides, so a dangerous link is never let through in silence.
     * See [CombinedScan.merge]. Returns null only if the check itself crashed.
     */
    suspend fun scan(rawUrl: String): UrlVerdict? {
        val prefs = context.getSharedPreferences("prism_prefs", Context.MODE_PRIVATE)
        val token = prefs.getString("prism_token", null)
        val google: suspend (String) -> WebRiskResult = { links ->
            if (token == null) throw IllegalStateException("signed out")
            withContext(Dispatchers.IO) { ApiClient.webRiskCheck(token, links, GOOGLE_TIMEOUT_MS) }
        }

        ensureReady()
        val repo = repository ?: return withoutDatabase(rawUrl, google)

        val result = runCatching {
            withContext(Dispatchers.IO) {
                val blocked = repo.blacklistValues()
                repo.scan(rawUrl) { text ->
                    val manual = ManualScanAnalyzer.analyze(text, model, true, blocked)
                    val outcome = manual.copy(
                        reasons = manual.reasons + ScanReason(
                            rule = "screen_scan",
                            detail = "Checked when you tapped the link",
                            points = 0,
                            severity = "low"
                        ),
                        infoLines = manual.infoLines + "Source: screen monitoring"
                    )
                    CombinedScan.run(outcome, google)
                }
            }
        }.onFailure { Log.w(TAG, "Screen scan failed, using the quick check", it) }
            .getOrNull() ?: return withoutDatabase(rawUrl, google)

        val outcome = result.outcome
        val shown = outcome.reasons
            .filter { it.points > 0 && it.rule !in HIDDEN_RULES }
            .sortedByDescending { it.points }
        val googleReason = shown.firstOrNull { it.rule == "web_risk" }
        val reason = when (result.source) {
            ScanSource.BLACKLIST -> "You blocked this site"
            ScanSource.WHITELIST -> "You trust this site"
            else -> googleReason?.detail ?: shown.firstOrNull()?.detail ?: "No threats detected"
        }
        return verdict(
            rawUrl, outcome.threat, reason,
            signals = shown.take(4).map { RiskSignal(it.rule, it.points, it.detail) },
            source = when (result.source) {
                ScanSource.WHITELIST -> VerdictSource.WHITELIST
                ScanSource.BLACKLIST -> VerdictSource.BLACKLIST
                ScanSource.CACHE -> VerdictSource.CACHE
                ScanSource.FRESH -> VerdictSource.LOCAL
            }
        )
    }

    /** The encrypted database could not be opened: Google, then the quick on-device check. */
    private suspend fun withoutDatabase(rawUrl: String, google: suspend (String) -> WebRiskResult): UrlVerdict {
        val listed = runCatching { google(rawUrl).isDangerous }.getOrNull()
        if (listed == true) {
            val reason = "Google lists this site as dangerous"
            return verdict(rawUrl, ThreatLevel.DANGER, reason, listOf(RiskSignal("web_risk", 100, reason)), VerdictSource.LOCAL)
        }
        val local = UrlHeuristics.analyze(rawUrl)
        return verdict(rawUrl, local.level, local.summary, local.signals, VerdictSource.LOCAL)
    }

    private fun verdict(
        rawUrl: String,
        level: ThreatLevel,
        reason: String,
        signals: List<RiskSignal>,
        source: VerdictSource
    ): UrlVerdict {
        val host = UrlKeys.host(rawUrl)
        val points = signals.sumOf { it.weight }
        return UrlVerdict(
            url = rawUrl,
            host = host,
            domain = host?.let { UrlTextParser.registrableDomain(it) },
            level = level,
            score = when (level) {
                ThreatLevel.DANGER -> points.coerceIn(80, 100)
                ThreatLevel.WARNING -> points.coerceIn(45, 79)
                ThreatLevel.SAFE -> points.coerceIn(0, 20)
            },
            reason = reason,
            signals = if (level == ThreatLevel.SAFE) emptyList() else signals,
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
        /** Bookkeeping reasons that are not findings. */
        val HIDDEN_RULES = setOf("screen_scan", "from_cache", "no_issues")
    }
}
