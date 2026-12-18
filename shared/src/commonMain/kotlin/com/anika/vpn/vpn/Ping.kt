package com.anika.vpn.vpn

import com.anika.vpn.domain.Server
import com.anika.vpn.subscription.SubscriptionRepository
import com.anika.vpn.xray.ConfigBuilder
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

/**
 * Platform part of the server pings: every batch runs in a worker process, outside the tunnel
 * (Android: services :ping0..3 with protected sockets; Windows: anika-ping.exe bound to the physical adapter).
 */
interface PingEngine {
    /** Server hosts resolved on the physical network, also while our tunnel is up. */
    suspend fun resolve(hosts: Set<String>): Map<String, List<String>>

    /** Windows, VPN-mode tunnel up: the physical adapter the ping sockets are bound to; null = none needed. */
    suspend fun outboundInterface(): String? = null

    /**
     * One batch (ConfigBuilder.pingBatch) in a worker: all its servers measured at once in one core. Returns
     * tag -> ms (-1 = no answer); null = the worker failed (every server of the batch counts as no answer).
     */
    suspend fun pingBatch(config: String, url: String, timeoutMs: Int): Map<String, Int>?

    /** The pings are over (Android: the worker services are released). */
    fun release() {}
}

/** A platform without workers: no pings. */
object NoPingEngine : PingEngine {
    override suspend fun resolve(hosts: Set<String>) = emptyMap<String, List<String>>()
    override suspend fun pingBatch(config: String, url: String, timeoutMs: Int): Map<String, Int>? = null
}

/** "<tag> <ms> [reason]" lines of the wrapper's PingBatch -> tag -> ms. */
fun parsePingLines(text: String): Map<String, Int> = text.lines().mapNotNull { line ->
    val p = line.trim().split(' ', limit = 3)
    if (p.size < 2 || !p[0].startsWith(ConfigBuilder.PING_TAG)) null else p[1].toIntOrNull()?.let { p[0] to it }
}.toMap()

/**
 * Pings servers: the servers are split into [WORKERS] batches, one per worker process, and every
 * batch is measured all at once (one core per worker, [TIMEOUT_MS] for each server). A whole run takes about the
 * time of the slowest server. Results are stored on the rows; an Auto row gets the best number of the servers its
 * balancer picks from. Every server is measured once (an Auto row's servers are plain rows too). One run at a time.
 */
class ServerPinger(private val repo: SubscriptionRepository, private val engine: PingEngine) {
    private val _running = MutableStateFlow<Set<Long>>(emptySet())

    /** Servers whose ping is being measured now (the rows show a small wheel). */
    val running: StateFlow<Set<Long>> = _running.asStateFlow()

    private val lock = Mutex()

    /** Returns how many rows got a number. A run that is already going: nothing is done (0). */
    suspend fun ping(servers: List<Server>): Int {
        if (lock.isLocked) return 0
        return measure(servers).size
    }

    /**
     * Measures [servers] and returns server id -> ms for those that answered within [timeoutMs]. Waits for a run
     * that is going. Simple mode's short test before a connect uses it.
     */
    suspend fun measure(servers: List<Server>, timeoutMs: Int = TIMEOUT_MS): Map<Long, Int> {
        return lock.withLock {
            val rows = servers.mapNotNull { s -> repo.serverRow(s.id)?.let { s to it.second } }
            if (rows.isEmpty()) return@withLock emptyMap()
            _running.value = rows.map { it.first.id }.toSet()
            try {
                val hosts = rows.flatMap { ConfigBuilder.serverHosts(it.second) }.toSet()
                val pinned = engine.resolve(hosts)
                val iface = engine.outboundInterface()
                val targets = rows.associate { (s, row) -> s to ConfigBuilder.pingTargets(row, pinned, iface) }
                val unique = targets.values.flatten().distinctBy { it.key }
                val results = unique.associate { it.key to CompletableDeferred<Int?>() }
                // round robin: every worker gets near and far servers alike, so the batches end at about the same time
                val batches = unique.withIndex().groupBy({ it.index % WORKERS }, { it.value }).values
                coroutineScope {
                    batches.forEach { batch ->
                        launch {
                            val got = engine.pingBatch(ConfigBuilder.pingBatch(batch, pinned), TEST_URL, timeoutMs)
                            batch.forEachIndexed { i, t ->
                                results.getValue(t.key).complete(got?.get("${ConfigBuilder.PING_TAG}$i")?.takeIf { it > 0 })
                            }
                        }
                    }
                    targets.map { (s, list) ->
                        async {
                            val got = list.map { it to results.getValue(it.key).await() }
                            val ok = got.filter { it.second != null }
                            val ms = (ok.filter { it.first.preferred }.ifEmpty { ok }).minOfOrNull { it.second!! }
                            repo.setPing(s.id, ms ?: Server.PING_FAILED)
                            _running.update { it - s.id }
                            ms?.let { s.id to it }
                        }
                    }.awaitAll().filterNotNull().toMap()
                }
            } finally {
                _running.value = emptySet()
                engine.release()
            }
        }
    }

    companion object {
        const val WORKERS = 4
        const val TIMEOUT_MS = 3000
        /** Same address as the connection check (gstatic generate_204, HTTPS). */
        const val TEST_URL = "https://www.gstatic.com/generate_204"
    }
}
