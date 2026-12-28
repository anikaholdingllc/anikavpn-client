package com.anika.vpn.xray

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import java.net.InetAddress
import java.security.SecureRandom

/**
 * System resolver, all hosts in parallel, [timeoutMs] for the whole batch; hosts that fail are left out
 * (the core then resolves them itself on protected sockets). Must be called while NO tunnel is up;
 * resolving on the underlying network while a tunnel is up is the VPN layer's job.
 * [lookup] can be replaced (Android: Network.getAllByName).
 */
class SystemHostResolver(
    private val timeoutMs: Long = 3000,
    private val lookup: (String) -> List<InetAddress> = { InetAddress.getAllByName(it).toList() },
) : HostResolver {
    override suspend fun resolve(hosts: Set<String>): Map<String, List<String>> = withContext(Dispatchers.IO) {
        coroutineScope {
            hosts.map { h ->
                async {
                    h to (withTimeoutOrNull(timeoutMs) {
                        kotlinx.coroutines.runInterruptible { runCatching { lookup(h) }.getOrDefault(emptyList()) }
                    } ?: emptyList())
                }
            }.awaitAll()
        }.mapNotNull { (h, addrs) ->
            // guard: an answer from inside a tunnel range is not a real server address
            val ips = addrs.mapNotNull { it.hostAddress?.substringBefore('%') }.filterNot { it.startsWith("198.18.") }.distinct()
            if (ips.isEmpty()) null else h to ips
        }.toMap()
    }
}

/** Random login for the local proxy ports, new on every start. */
fun newProxyCredentials(): ProxyCredentials {
    val rnd = SecureRandom()
    fun token(n: Int) = buildString { repeat(n) { append("abcdefghijklmnopqrstuvwxyz0123456789"[rnd.nextInt(36)]) } }
    return ProxyCredentials(token(12), token(24))
}
