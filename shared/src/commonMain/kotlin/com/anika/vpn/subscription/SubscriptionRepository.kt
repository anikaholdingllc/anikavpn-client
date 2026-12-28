package com.anika.vpn.subscription

import app.cash.sqldelight.coroutines.asFlow
import app.cash.sqldelight.coroutines.mapToList
import com.anika.vpn.data.Database
import com.anika.vpn.db.Server as ServerRow
import com.anika.vpn.db.Subscription as SubscriptionRow
import com.anika.vpn.domain.Server
import com.anika.vpn.domain.ServerLimits
import com.anika.vpn.domain.Subscription
import com.anika.vpn.logs.AppLog
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext

sealed interface RefreshResult {
    data class Ok(val subscriptionId: Long, val servers: Int, val skipped: Int, val format: String) : RefreshResult
    /** [devices]: who holds the seats, only when [reason] is [DeviceLimit.REASON] and the site told. */
    data class Failed(val reason: String, val devices: List<SeatDevice> = emptyList()) : RefreshResult
}

/** The answer to "list the devices of this subscription" (the Devices section). */
sealed interface DeviceListResult {
    data class Ok(val list: DeviceList) : DeviceListResult
    /** HTTP 429: asked too often, try later. */
    data object TooOften : DeviceListResult
    data object Failed : DeviceListResult
}

/**
 * Add / refresh subscriptions. A refresh replaces the servers of the subscription in one transaction and keeps
 * favourites by server name; a failed refresh keeps the old servers and records the error.
 * The subscription URL is a secret: it is stored only in the app's private DB.
 */
class SubscriptionRepository(
    private val database: Database,
    private val fetcher: SubscriptionFetcher,
    private val device: DeviceInfo,
    /** Ask the site to free a seat when the device limit stops a load (tests turn it off). */
    private val claimSeats: Boolean = true,
    private val clock: () -> Long = ::nowMs,
) {
    private val q get() = database.db.anikaQueries
    private val lock = Mutex()

    /**
     * A load the user asked for ([add], [refresh] with byUser) was stopped by the device limit. Background
     * refreshes do not report here: they only record the error on the subscription.
     */
    private val _deviceLimitHits = MutableSharedFlow<DeviceLimitHit>(extraBufferCapacity = 4)
    val deviceLimitHits: SharedFlow<DeviceLimitHit> = _deviceLimitHits.asSharedFlow()

    /** The id of every subscription put in by [add] (a link, a QR code, the sign-in, a purchase) once its servers are in. */
    private val _added = MutableSharedFlow<Long>(extraBufferCapacity = 4)
    val added: SharedFlow<Long> = _added.asSharedFlow()

    val subscriptions: Flow<List<Subscription>> =
        q.allSubscriptions().asFlow().mapToList(Dispatchers.Default).map { rows -> rows.map { it.toDomain() } }

    /** Servers with the traffic limit of their subscription attached. */
    val servers: Flow<List<Server>> = combine(
        q.allServers().asFlow().mapToList(Dispatchers.Default),
        subscriptions.map { subs -> subs.associate { it.id to it.limits } },
    ) { rows, limits ->
        rows.map { r -> r.toDomain().let { s -> s.copy(limit = ServerLimits.limitOf(s, limits[s.subscriptionId].orEmpty())) } }
    }

    suspend fun add(rawUrl: String): RefreshResult {
        val url = rawUrl.trim()
        if (url.startsWith("http://", true)) return RefreshResult.Failed(PLAIN_HTTP)
        if (!url.startsWith("https://", true)) return RefreshResult.Failed("not a subscription link")
        return lock.withLock { load(url, existingId = db { q.subscriptionIdByUrl(url).executeAsOneOrNull() }) }
            .also {
                if (it is RefreshResult.Ok) {
                    _added.tryEmit(it.subscriptionId)
                    refreshLimits(it.subscriptionId, force = true)
                } else reportLimit(url, it)
            }
    }

    /**
     * Called when a subscription's link answers 404 (the link was changed on another device or on the site): gets
     * the new link, puts it into the same row and loads it; null = not the account's link, or no new link.
     * Set by [AccountKeeper].
     */
    var linkHealer: (suspend (id: Long, url: String) -> RefreshResult?)? = null

    /**
     * [byUser]: the user pressed Update (a device limit then opens its dialog, see [deviceLimitHits]).
     * [heal]: a 404 asks [linkHealer] once (a load the healer starts itself passes false).
     */
    suspend fun refresh(id: Long, byUser: Boolean = false, heal: Boolean = true): RefreshResult {
        var url: String? = null
        val r = lock.withLock {
            val sub = db { q.subscriptionById(id).executeAsOneOrNull() } ?: return@withLock RefreshResult.Failed("no subscription")
            url = sub.url
            load(sub.url, sub.id)
        }
        val old = url
        if (heal && old != null && r is RefreshResult.Failed && mayBeGone(r.reason)) {
            linkHealer?.invoke(id, old)?.let { return it }
        }
        if (r is RefreshResult.Ok) refreshLimits(id, force = true) else if (byUser) url?.let { reportLimit(it, r) }
        return r
    }

    /**
     * Puts [newUrl] into the row [id] in place of its link: the id, own name, interval, favourites and the selected
     * server stay. A second row that already holds [newUrl] goes (it is the same subscription). False = no such row.
     */
    suspend fun replaceUrl(id: Long, newUrl: String): Boolean = lock.withLock {
        val url = newUrl.trim()
        relinkSink?.invoke(id) // before the new link is loaded
        db {
            database.db.transactionWithResult {
                if (q.subscriptionById(id).executeAsOneOrNull() == null) return@transactionWithResult false
                q.subscriptionIdByUrl(url).executeAsOneOrNull()?.takeIf { it != id }?.let { q.deleteServersOf(it); q.deleteSubscription(it) }
                q.setUrl(url, id)
                true
            }
        }
    }

    /** Told when a subscription's link is being replaced (set by [ServerReporter]). */
    var relinkSink: (suspend (id: Long) -> Unit)? = null

    private fun reportLimit(url: String, r: RefreshResult) {
        if (r is RefreshResult.Failed && r.reason == DeviceLimit.REASON) _deviceLimitHits.tryEmit(DeviceLimitHit(url, r.devices))
    }

    /**
     * Removes one device of the subscription on our site (the user's choice in the device limit dialog), only for
     * our own subscriptions.
     */
    suspend fun removeSeat(url: String, deviceId: String): RemoveResult {
        if (!ServerLimits.isOurs(url)) return RemoveResult.FAILED
        val res = runCatching { fetcher.postJson(DeviceLimit.removeEndpoint, DeviceLimit.headers(device), DeviceLimit.removeBody(url, deviceId)) }
            .getOrElse { AppLog.w("subscription", "device remove: no answer (${it::class.simpleName})"); return RemoveResult.FAILED }
        val r = DeviceLimit.removeResult(res.code, res.body)
        AppLog.i("subscription", "device remove: HTTP ${res.code}, $r")
        return r
    }

    /** The devices of one of our own subscriptions, as the site lists them (this device marked "current"). */
    suspend fun listDevices(url: String): DeviceListResult {
        if (!ServerLimits.isOurs(url)) return DeviceListResult.Failed
        val res = runCatching { fetcher.postJson(DeviceLimit.listEndpoint, DeviceLimit.headers(device), DeviceLimit.listBody(url)) }
            .getOrElse { AppLog.w("subscription", "device list: no answer (${it::class.simpleName})"); return DeviceListResult.Failed }
        AppLog.i("subscription", "device list: HTTP ${res.code}")
        if (res.code == 429) return DeviceListResult.TooOften
        if (res.code != 200) return DeviceListResult.Failed
        return DeviceLimit.parseList(res.body)?.let { DeviceListResult.Ok(it) } ?: DeviceListResult.Failed
    }

    /**
     * Asks the site how much is left on the limited servers, only for our own subscriptions
     * ([ServerLimits.isOurs]); at most every [ServerLimits.EVERY_MS], or [ServerLimits.FORCED_MIN_MS] when [force]
     * (after a subscription refresh). A failed ask keeps the last answer. Returns true when the site answered.
     * [report] goes with the ask (domain.Allowance.report); [minGapMs]: the caller keeps its own pace
     * (subscription.AllowanceKeeper).
     */
    suspend fun refreshLimits(
        id: Long, force: Boolean = false, report: com.anika.vpn.domain.LimitReport? = null,
        minGapMs: Long = if (force) ServerLimits.FORCED_MIN_MS else ServerLimits.EVERY_MS,
    ): Boolean {
        val sub = db { q.subscriptionById(id).executeAsOneOrNull() } ?: return false
        if (!ServerLimits.isOurs(sub.url)) return false
        val now = clock()
        if (sub.limitsAt != 0L && now >= sub.limitsAt && now - sub.limitsAt < minGapMs) return false
        db { q.markLimitsAsked(now, id) }
        val headers = RequestHeaders.site(device)
        val test = runCatching { limitsTest?.invoke() }.getOrNull()
        if (test != null) AppLog.w("subscription", "limits: TEST answer from a file, the site is not asked")
        val res = if (test != null) FetchResult(200, emptyMap(), test)
        else runCatching { fetcher.postJson(ServerLimits.endpoint, headers, ServerLimits.requestBody(sub.url, report)) }
            .getOrElse { AppLog.w("subscription", "limits: no answer (${it::class.simpleName})"); return false }
        val (limits, siteNow) = when (res.code) {
            200 -> ServerLimits.parseAnswer(res.body) ?: run { AppLog.w("subscription", "limits: bad answer"); return false }
            404 -> emptyList<com.anika.vpn.domain.TrafficLimit>() to 0L // the site does not know this link: nothing to show
            else -> { AppLog.w("subscription", "limits: HTTP ${res.code}"); return false }
        }
        AppLog.i("subscription", "limits: HTTP ${res.code}${if (report != null) " (with a report)" else ""}, " +
            limits.joinToString { "${it.match.joinToString("/")} ${it.used / 1_048_576} of ${it.total / 1_048_576} MB${if (it.paused) " paused" else ""}" }
                .ifEmpty { "none" })
        // the subscription may have been deleted meanwhile: the UPDATE then touches no row
        db { q.setLimits(ServerLimits.encode(limits), now, id) }
        runCatching { limitsSink?.invoke(sub.url, limits, siteNow) }
        return true
    }

    /** Every valid limits answer of the site also goes here (set by subscription.AllowanceKeeper: the VPN layer's copy). */
    var limitsSink: ((url: String, limits: List<com.anika.vpn.domain.TrafficLimit>, siteNow: Long) -> Unit)? = null

    /**
     * Test switch, null in every released build (set only by a debuggable Android build and by a desktop build with
     * test hooks): a text = the limits answer to use in place of asking the site; null = ask the site.
     */
    var limitsTest: (() -> String?)? = null

    /** The test answer of a file: `$MTIME` in it = the time the file was written (epoch seconds), so `asOf` stands still. */
    fun limitsTestFile(exists: () -> Boolean, read: () -> String, modifiedMs: () -> Long) {
        limitsTest = { if (exists()) read().replace("\$MTIME", (modifiedMs() / 1000).toString()) else null }
    }

    /** [refreshLimits] for every subscription whose last ask is old enough. */
    suspend fun refreshLimitsDue() {
        db { q.allSubscriptions().executeAsList() }.forEach { refreshLimits(it.id) }
    }

    /** Refreshes every subscription whose interval has passed. Returns how many were tried. */
    suspend fun refreshDue(): Int {
        val now = clock()
        val due = db { q.allSubscriptions().executeAsList() }
            .filter { UpdatePolicy.isDue(it.updatedAt, it.lastAttemptAt, it.userIntervalMin ?: it.providerIntervalMin, now) }
        due.forEach { refresh(it.id) }
        return due.size
    }

    /** See [DeviceInfo.homeCountry]. */
    val homeCountry: String? get() = device.homeCountry

    /** See [DeviceInfo.country]. */
    val country: String? get() = device.country

    /** Name and full config of a server row (the config holds keys: only for the VPN layer). */
    suspend fun serverRow(id: Long): Pair<String, String>? =
        db { q.serverById(id).executeAsOneOrNull() }?.let { it.name to it.config }

    /** Waits for a running refresh: a refresh that ends after the delete must not write the servers back. */
    suspend fun delete(id: Long) = lock.withLock {
        db { database.db.transaction { q.deleteServersOf(id); q.deleteSubscription(id) } }
    }

    /** Kept over refreshes by the server name (see [load]). */
    suspend fun setFavourite(serverId: Long, on: Boolean) = db { q.setFavourite(if (on) 1 else 0, serverId) }

    /** The subscription's settings: own name (blank = the seller's) and update interval (null = the seller's). */
    suspend fun setUserSettings(id: Long, title: String?, intervalMin: Long?) =
        db { q.setUserSettings(title?.trim()?.takeIf { it.isNotEmpty() }, intervalMin, id) }

    /** Last ping of a server: ms, [Server.PING_FAILED], null = not measured. Kept over refreshes by name. */
    suspend fun setPing(serverId: Long, ms: Int?) = db { q.setPing(ms?.toLong(), serverId) }

    private suspend fun load(url: String, existingId: Long?): RefreshResult {
        val now = clock()
        // a link kept from an older version: never asked again in the open (the link is the user's key)
        if (!url.startsWith("https://", true)) return fail(existingId, now, PLAIN_HTTP)
        var res = runCatching { fetcher.fetch(url, RequestHeaders.build(device)) }.getOrElse {
            return fail(existingId, now, "network: ${it::class.simpleName}")
        }
        // over the device limit the panel sends 200 and a stub row: never store it as the servers
        if (DeviceLimit.reached(res.headers)) {
            val claim = if (claimSeats && ServerLimits.isOurs(url)) claimSeat(url) else DeviceLimit.Claim.Kept(emptyList())
            if (claim is DeviceLimit.Claim.Kept) return fail(existingId, now, DeviceLimit.REASON, claim.devices)
            res = runCatching { fetcher.fetch(url, RequestHeaders.build(device)) }.getOrElse {
                return fail(existingId, now, "network: ${it::class.simpleName}")
            }
            if (DeviceLimit.reached(res.headers)) return fail(existingId, now, DeviceLimit.REASON) // one claim per load
        }
        if (res.code != 200) return fail(existingId, now, if (res.code == 404) GONE else "HTTP ${res.code}")
        val body = runCatching { BodyParser.parse(res.body) }.getOrElse {
            return fail(existingId, now, it.message ?: "parse error")
        }
        val meta = HeaderParser.parse(res.headers).orElse(body.meta)
        val id = db {
            database.db.transactionWithResult {
                val id = existingId ?: run { q.insertSubscription(url); q.lastInsertId().executeAsOne() }
                val favourites = q.favouritesOf(id).executeAsList().toSet()
                val pings = q.pingsOf(id).executeAsList().associate { it.name to it.pingMs }
                q.deleteServersOf(id)
                body.rows.forEachIndexed { i, r ->
                    q.insertServer(id, i.toLong(), r.name, if (r.isAuto) 1 else 0, r.kind.name, r.protocol, r.config,
                        if (r.name in favourites) 1 else 0, pings[r.name])
                }
                q.updateMeta(
                    meta.title, meta.upload ?: 0, meta.download ?: 0, meta.total ?: 0, meta.expire ?: 0,
                    meta.updateIntervalHours?.let { it * 60L }, meta.supportUrl, meta.webPageUrl, meta.announce,
                    meta.announceUrl, now, now, id,
                )
                id
            }
        }
        return RefreshResult.Ok(id, body.rows.size, body.skipped, body.format)
    }

    /**
     * Asks our site once to free a seat for this device (only our own subscriptions: the link of another seller
     * never leaves to our site). No answer or a bad one keeps the limit.
     */
    private suspend fun claimSeat(url: String): DeviceLimit.Claim {
        val res = runCatching { fetcher.postJson(DeviceLimit.endpoint, DeviceLimit.headers(device), ServerLimits.requestBody(url)) }
            .getOrElse { AppLog.w("subscription", "device limit: no answer (${it::class.simpleName})"); return DeviceLimit.Claim.Kept(emptyList()) }
        if (res.code != 200) {
            AppLog.w("subscription", "device limit: HTTP ${res.code}")
            return DeviceLimit.Claim.Kept(emptyList())
        }
        return DeviceLimit.parse(res.body).also {
            AppLog.i("subscription", "device limit: " + if (it is DeviceLimit.Claim.Kept) "not freed, ${it.devices.size} devices listed" else "a seat was freed")
        }
    }

    private suspend fun fail(id: Long?, now: Long, reason: String, devices: List<SeatDevice> = emptyList()): RefreshResult {
        if (id != null) db { q.markFailed(now, reason, id) }
        return RefreshResult.Failed(reason, devices)
    }

    private suspend fun <T> db(block: () -> T): T = withContext(Dispatchers.Default) { block() }

    companion object {
        /** The reason of a load whose link answered 404 (the link is no longer valid). */
        const val GONE = "HTTP 404"

        /**
         * The reason of a link that starts with http://: it is refused, never asked. Such a request goes in the
         * open, and the link (the user's key) and the server list could be read or replaced on the way.
         */
        const val PLAIN_HTTP = "plain http link"

        /**
         * A load that failed this way may mean the link was changed: 404, and 502 (what a host of ours may send for
         * an unknown link). Only a reason to ask the account once (it names the same link when it was not changed):
         * what the user reads goes by [GONE] alone.
         */
        fun mayBeGone(reason: String) = reason == GONE || reason == "HTTP 502"
    }
}

private fun SubscriptionRow.toDomain() = Subscription(
    id = id, url = url, title = userTitle?.takeIf { it.isNotBlank() } ?: title, upload = upload, download = download,
    total = total, expire = expire, intervalMin = UpdatePolicy.intervalMin(userIntervalMin ?: providerIntervalMin),
    supportUrl = supportUrl, webPageUrl = webPageUrl, announce = announce, announceUrl = announceUrl,
    updatedAtMs = updatedAt, lastError = lastError, userTitle = userTitle, userIntervalMin = userIntervalMin,
    providerIntervalMin = providerIntervalMin, providerTitle = title, limits = ServerLimits.decode(limits),
)

private fun ServerRow.toDomain() = Server(
    id = id, subscriptionId = subscriptionId, name = name, isAuto = isAuto == 1L, protocol = protocol,
    pingMs = pingMs?.toInt(), favourite = favourite == 1L,
    p2p = isAuto != 1L && kind == RowKind.FULL_JSON.name && !config.contains("\"bittorrent\""),
)
