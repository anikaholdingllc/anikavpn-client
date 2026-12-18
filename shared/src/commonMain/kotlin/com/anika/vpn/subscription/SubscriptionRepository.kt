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
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext

sealed interface RefreshResult {
    data class Ok(val subscriptionId: Long, val servers: Int, val skipped: Int, val format: String) : RefreshResult
    data class Failed(val reason: String) : RefreshResult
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
    private val clock: () -> Long = ::nowMs,
) {
    private val q get() = database.db.anikaQueries
    private val lock = Mutex()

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
        if (!(url.startsWith("https://", true) || url.startsWith("http://", true))) {
            return RefreshResult.Failed("not a subscription link")
        }
        return lock.withLock { load(url, existingId = db { q.subscriptionIdByUrl(url).executeAsOneOrNull() }) }
            .also { if (it is RefreshResult.Ok) refreshLimits(it.subscriptionId, force = true) }
    }

    suspend fun refresh(id: Long): RefreshResult = lock.withLock {
        val sub = db { q.subscriptionById(id).executeAsOneOrNull() } ?: return@withLock RefreshResult.Failed("no subscription")
        load(sub.url, sub.id)
    }.also { if (it is RefreshResult.Ok) refreshLimits(id, force = true) }

    /**
     * Asks the site how much is left on the limited servers, only for our own subscriptions
     * ([ServerLimits.isOurs]); at most every [ServerLimits.EVERY_MS], or [ServerLimits.FORCED_MIN_MS] when [force]
     * (after a subscription refresh). A failed ask keeps the last answer. Returns true when the site answered.
     */
    suspend fun refreshLimits(id: Long, force: Boolean = false): Boolean {
        val sub = db { q.subscriptionById(id).executeAsOneOrNull() } ?: return false
        if (!ServerLimits.isOurs(sub.url)) return false
        val now = clock()
        val gap = if (force) ServerLimits.FORCED_MIN_MS else ServerLimits.EVERY_MS
        if (sub.limitsAt != 0L && now - sub.limitsAt < gap) return false
        db { q.markLimitsAsked(now, id) }
        val headers = RequestHeaders.build(device) + ("Accept" to "application/json")
        val res = runCatching { fetcher.postJson(ServerLimits.endpoint, headers, ServerLimits.requestBody(sub.url)) }
            .getOrElse { AppLog.w("subscription", "limits: no answer (${it::class.simpleName})"); return false }
        val limits = when (res.code) {
            200 -> ServerLimits.parse(res.body) ?: run { AppLog.w("subscription", "limits: bad answer"); return false }
            404 -> emptyList() // the site does not know this link: nothing to show
            else -> { AppLog.w("subscription", "limits: HTTP ${res.code}"); return false }
        }
        AppLog.i("subscription", "limits: HTTP ${res.code}, " +
            limits.joinToString { "${it.match.joinToString("/")} ${it.used / 1_048_576} of ${it.total / 1_048_576} MB" }
                .ifEmpty { "none" })
        // the subscription may have been deleted meanwhile: the UPDATE then touches no row
        db { q.setLimits(ServerLimits.encode(limits), now, id) }
        return true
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
        val res = runCatching { fetcher.fetch(url, RequestHeaders.build(device)) }.getOrElse {
            return fail(existingId, now, "network: ${it::class.simpleName}")
        }
        if (res.code != 200) return fail(existingId, now, "HTTP ${res.code}")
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

    private suspend fun fail(id: Long?, now: Long, reason: String): RefreshResult {
        if (id != null) db { q.markFailed(now, reason, id) }
        return RefreshResult.Failed(reason)
    }

    private suspend fun <T> db(block: () -> T): T = withContext(Dispatchers.Default) { block() }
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
