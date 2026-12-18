package com.anika.vpn.xray

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.add
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import kotlinx.serialization.json.putJsonObject

enum class Platform { ANDROID, WINDOWS }

/** How traffic reaches the core. VPN = tun inbound; PROXY = only the local SOCKS / HTTP ports. */
enum class CoreMode { VPN, PROXY }

/** Random per-session login of the local proxy ports (other apps cannot use or scan them). */
data class ProxyCredentials(val user: String, val pass: String)

/**
 * Everything the builder needs besides the subscription row. Defaults: tunnel addresses
 * 198.18.0.1 / .2, ports 10808 / 10809, MTU 1500, IPv6 on.
 */
data class BuildOptions(
    val platform: Platform,
    val mode: CoreMode = CoreMode.VPN,
    val mtu: Int = 1500,
    /**
     * false = IPv6 is refused inside the tunnel: the tun keeps its IPv6 address and routes on both platforms (so
     * IPv6 never goes around the tunnel), a rule blocks everything that enters from an IPv6 source, and the core's
     * DNS gives IPv4 addresses only (`queryStrategy`).
     */
    val ipv6: Boolean = true,
    /** User DNS preset: goes in front of the row's general DNS servers (those stay as a fallback). Empty = the row's own. */
    val dnsServers: List<String> = emptyList(),
    /** Local SOCKS + HTTP inbounds on 127.0.0.1 with [credentials]. Always on in PROXY mode. */
    val localProxy: Boolean = true,
    val credentials: ProxyCredentials? = null,
    val socksPort: Int = 10808,
    val httpPort: Int = 10809,
    /**
     * false = the HTTP port takes requests without a login. Only for the Windows system-proxy mode: Windows
     * cannot send a login to its proxy. The SOCKS port keeps its login.
     */
    val httpAuth: Boolean = true,
    /** Server host -> IPs resolved on the physical network BEFORE the tunnel starts (IP pinning). */
    val pinned: Map<String, List<String>> = emptyMap(),
    /**
     * Windows VPN mode only, required there: Windows name of the physical adapter (e.g. "Wi-Fi"). All outbound
     * sockets are bound to it from the first one. The core's "auto" mode binds only after the tun is up: UDP
     * sockets opened before that (hysteria, observatory) then loop into the tun for 30-60 s.
     */
    val outboundInterface: String? = null,
    /**
     * Windows only: the core's own leak filters (`autoSystemWfpBlockLeak`). Without "dns" Windows also asks the
     * DNS servers of the physical adapter (74 queries in 86 s). They live in a dynamic WFP session:
     * gone when the core stops or the process dies. Empty = no filters.
     */
    val wfpBlockLeak: List<String> = listOf("dns", "misconfigtun"),
    val logLevel: String = "warning",
    val logFile: String? = null,
)

class ConfigBuildException(message: String) : Exception(message)

/** One server to measure for a row's ping (ConfigBuilder.pingTargets): its outbound, tuned as at a connect. */
data class PingTarget(val key: String, val outbound: JsonObject, val preferred: Boolean)

/**
 * Full-config mode: the subscription row is a complete Xray JSON and is kept as is
 * (outbounds, balancers, observatory, dns, provider rules). We only:
 *  - replace `inbounds` with ours (tun and / or local proxy);
 *  - add our outbounds `tun-dns-out` (dns) and `tun-block` (blackhole) and put our rules first;
 *  - pin server IPs: `dns.hosts` + `sockopt.domainStrategy=UseIP` on the outbounds of pinned hosts
 *    (address, SNI and all protocol settings stay untouched);
 *  - set log, stats and policy.
 * Protocol and crypto settings of the row are never changed.
 */
object ConfigBuilder {
    const val TUN_TAG = "tun-in"
    const val SOCKS_TAG = "socks-in"
    const val HTTP_TAG = "http-in"
    const val DNS_OUT_TAG = "tun-dns-out"
    const val BLOCK_TAG = "tun-block"
    const val TUN_ADDR4 = "198.18.0.1"
    const val TUN_DNS4 = "198.18.0.2"
    const val TUN_PREFIX4 = 30
    const val TUN_ADDR6 = "fd00:616e:696b:61::1"
    const val TUN_PREFIX6 = 126

    private val json = Json { ignoreUnknownKeys = true }
    private val NOT_PROXY = setOf("freedom", "blackhole", "dns", "loopback")

    fun build(rowConfig: String, o: BuildOptions): String {
        val row = runCatching { json.parseToJsonElement(rowConfig) as JsonObject }
            .getOrElse { throw ConfigBuildException("row is not an Xray JSON") }
        val outbounds = row["outbounds"] as? JsonArray ?: throw ConfigBuildException("row has no outbounds")
        val proxy = o.localProxy || o.mode == CoreMode.PROXY
        if (proxy && o.credentials == null) throw ConfigBuildException("local proxy needs credentials")
        val vpn = o.mode == CoreMode.VPN
        if (vpn && o.platform == Platform.WINDOWS && o.outboundInterface.isNullOrBlank())
            throw ConfigBuildException("Windows VPN mode needs the adapter name")
        val pinned = o.pinned.filterValues { it.isNotEmpty() }

        val out = buildJsonObject {
            row.forEach { (k, v) -> if (k !in OURS) put(k, v) }
            put("log", buildJsonObject {
                put("loglevel", o.logLevel)
                put("access", "none")
                o.logFile?.let { put("error", it) }
            })
            put("inbounds", buildJsonArray {
                if (vpn) add(tunInbound(o))
                if (proxy) { add(socksInbound(o)); add(httpInbound(o)) }
            })
            put("outbounds", buildJsonArray {
                outbounds.forEach { add(tuneOutbound(it, o, pinned, vpn)) }
                if (vpn) add(buildJsonObject { put("tag", DNS_OUT_TAG); put("protocol", "dns") })
                add(buildJsonObject { put("tag", BLOCK_TAG); put("protocol", "blackhole") })
            })
            put("routing", routing(row["routing"] as? JsonObject, vpn, o.ipv6))
            put("dns", dns(row["dns"] as? JsonObject, pinned, o.dnsServers, o.ipv6))
            // traffic counters, read in-process by the wrapper (no API port is opened). Inbound = everything
            // that entered the tunnel (shown on Home); outbound = per server.
            put("stats", buildJsonObject {})
            put("policy", buildJsonObject {
                (row["policy"] as? JsonObject)?.forEach { (k, v) -> if (k != "system") put(k, v) }
                putJsonObject("system") {
                    put("statsInboundUplink", true)
                    put("statsInboundDownlink", true)
                    put("statsOutboundUplink", true)
                    put("statsOutboundDownlink", true)
                }
            })
        }
        if (out["outbounds"].let { it as JsonArray }.none { tagOf(it) == BLOCK_TAG }) throw ConfigBuildException("internal")
        checkTags(out)
        return out.toString()
    }

    /**
     * Config of one ping: only the row's outbounds, tuned as at a connect (pinned IPs; Windows VPN mode:
     * bound to [outboundInterface], the physical adapter), the first proxy outbound first = the default route. No
     * inbounds, no routing (no geo files, no DNS round trip before the request), log off. Protocol settings stay
     * as they are. null = a row with a balancer (Auto: it picks among its servers itself, no ping) or no proxy.
     */
    fun buildPing(rowConfig: String, pinned: Map<String, List<String>>, outboundInterface: String? = null): String? {
        val row = runCatching { json.parseToJsonElement(rowConfig) as JsonObject }.getOrNull() ?: return null
        val balancers = (row["routing"] as? JsonObject)?.get("balancers") as? JsonArray
        if (!balancers.isNullOrEmpty()) return null
        val outbounds = (row["outbounds"] as? JsonArray)?.toList() ?: return null
        val first = outbounds.indexOfFirst { (it as? JsonObject)?.let(::serverHost) != null }
        if (first < 0) return null
        val pins = pinned.filterValues { it.isNotEmpty() }
        val iface = outboundInterface?.takeIf { it.isNotBlank() }
        val o = BuildOptions(if (iface != null) Platform.WINDOWS else Platform.ANDROID, pinned = pins, outboundInterface = iface)
        val ordered = listOf(outbounds[first]) + outbounds.filterIndexed { i, _ -> i != first }
        return buildJsonObject {
            putJsonObject("log") { put("loglevel", "none"); put("access", "none") }
            put("outbounds", buildJsonArray { ordered.forEach { add(tuneOutbound(it, o, pins, vpn = iface != null)) } })
            put("dns", dns(row["dns"] as? JsonObject, pins))
        }.toString()
    }

    /**
     * What to measure for a row's ping. A plain row: its own ping config (see [buildPing]). An Auto row (balancer):
     * every outbound its balancers choose from, each as a ping config of its own; the row's ping is then the best
     * of the [PingTarget.preferred] ones (so an Auto row shows a number too). [PingTarget.key] = the outbound
     * without its tag: a server that is in an Auto row and in its own row is measured once.
     */
    fun pingTargets(rowConfig: String, pinned: Map<String, List<String>>, outboundInterface: String? = null): List<PingTarget> {
        val row = runCatching { json.parseToJsonElement(rowConfig) as JsonObject }.getOrNull() ?: return emptyList()
        val outbounds = (row["outbounds"] as? JsonArray)?.mapNotNull { it as? JsonObject } ?: return emptyList()
        val balancers = ((row["routing"] as? JsonObject)?.get("balancers") as? JsonArray)?.mapNotNull { it as? JsonObject }.orEmpty()
        val pins = pinned.filterValues { it.isNotEmpty() }
        val iface = outboundInterface?.takeIf { it.isNotBlank() }
        val o = BuildOptions(if (iface != null) Platform.WINDOWS else Platform.ANDROID, pinned = pins, outboundInterface = iface)
        fun tuned(ob: JsonObject) = tuneOutbound(ob, o, pins, vpn = iface != null) as JsonObject
        if (balancers.isEmpty()) {
            val first = outbounds.firstOrNull { serverHost(it) != null } ?: return emptyList()
            return listOf(PingTarget(keyOf(first), tuned(first), preferred = true))
        }
        val selectors = balancers.flatMap { b -> (b["selector"] as? JsonArray)?.mapNotNull { (it as? JsonPrimitive)?.contentOrNull }.orEmpty() }
        // leastLoad "costs": a tag with a cost is (almost) never picked while others answer
        val costly = balancers.flatMap { b ->
            val settings = ((b["strategy"] as? JsonObject)?.get("settings") as? JsonObject)
            (settings?.get("costs") as? JsonArray)?.mapNotNull { it as? JsonObject }.orEmpty()
        }.mapNotNull { c ->
            val match = (c["match"] as? JsonPrimitive)?.contentOrNull ?: return@mapNotNull null
            val value = (c["value"] as? JsonPrimitive)?.contentOrNull?.toDoubleOrNull() ?: return@mapNotNull null
            if (value <= 1.0) return@mapNotNull null
            val regexp = (c["regexp"] as? JsonPrimitive)?.contentOrNull == "true"
            if (regexp) runCatching { Regex(match) }.getOrNull()?.let { r -> { tag: String -> r.containsMatchIn(tag) } }
            else { tag: String -> tag == match }
        }
        return outbounds.filter { ob ->
            val tag = tagOf(ob) ?: return@filter false
            serverHost(ob) != null && selectors.any { tag.startsWith(it) }
        }.map { ob ->
            val tag = tagOf(ob)!!
            PingTarget(keyOf(ob), tuned(ob), preferred = costly.none { it(tag) })
        }
    }

    /**
     * One worker's batch: the servers' outbounds tagged "ping-0", "ping-1", ... in this
     * order, measured at once in one core (wrapper PingBatch, which adds a routing rule per tag). DNS: the pinned
     * server IPs only (a host that could not be pinned is resolved by the system resolver of the worker).
     */
    fun pingBatch(targets: List<PingTarget>, pinned: Map<String, List<String>>): String {
        val pins = pinned.filterValues { it.isNotEmpty() }
        return buildJsonObject {
            putJsonObject("log") { put("loglevel", "none"); put("access", "none") }
            put("outbounds", buildJsonArray {
                targets.forEachIndexed { i, t ->
                    add(buildJsonObject { t.outbound.forEach { (k, v) -> if (k != "tag") put(k, v) }; put("tag", "$PING_TAG$i") })
                }
            })
            put("dns", dns(null, pins))
        }.toString()
    }

    const val PING_TAG = "ping-"

    /** The outbound without its tag: the same server in two rows gives the same key. */
    private fun keyOf(ob: JsonObject): String = JsonObject(ob.filterKeys { it != "tag" }).toString()

    /** Domain names of the proxy servers of a row (IP literals are skipped): what must be resolved before start. */
    fun serverHosts(rowConfig: String): Set<String> {
        val row = runCatching { json.parseToJsonElement(rowConfig) as JsonObject }.getOrNull() ?: return emptySet()
        val outbounds = row["outbounds"] as? JsonArray ?: return emptySet()
        return outbounds.mapNotNull { serverHost(it as? JsonObject ?: return@mapNotNull null) }
            .filterNot(::isIpLiteral).toSet()
    }

    private val OURS = setOf("log", "inbounds", "outbounds", "routing", "dns", "stats", "policy", "api", "remarks", "meta")

    private fun tunInbound(o: BuildOptions) = buildJsonObject {
        put("tag", TUN_TAG)
        put("protocol", "tun")
        putJsonObject("settings") {
            put("name", "anika0")
            put("mtu", o.mtu)
            if (o.platform == Platform.WINDOWS) {
                // Windows: the core creates the adapter (wintun), sets address, routes and DNS itself and keeps
                // its own sockets on the physical adapter.
                // IPv6 address and routes always (also with the IPv6 setting off): without them Windows sends
                // IPv6 through the physical adapter, outside the tunnel. "Off" is a block rule in routing().
                putJsonArray("gateway") { add("$TUN_ADDR4/$TUN_PREFIX4"); add("$TUN_ADDR6/$TUN_PREFIX6") }
                putJsonArray("dns") { add(TUN_DNS4) }
                putJsonArray("autoSystemRoutingTable") { add("0.0.0.0/1"); add("128.0.0.0/1"); add("::/1"); add("8000::/1") }
                put("autoOutboundsInterface", o.outboundInterface!!)
                if (o.wfpBlockLeak.isNotEmpty()) putJsonArray("autoSystemWfpBlockLeak") { o.wfpBlockLeak.forEach { add(it) } }
            }
            // Android: address, routes and DNS are set by VpnService.Builder (same constants); sockets by protect().
        }
        putJsonObject("sniffing") {
            put("enabled", true)
            putJsonArray("destOverride") { add("http"); add("tls"); add("quic") }
        }
    }

    private fun account(o: BuildOptions) = buildJsonObject {
        put("user", o.credentials!!.user); put("pass", o.credentials.pass)
    }

    private fun socksInbound(o: BuildOptions) = buildJsonObject {
        put("tag", SOCKS_TAG); put("protocol", "socks"); put("listen", "127.0.0.1"); put("port", o.socksPort)
        putJsonObject("settings") {
            put("auth", "password"); putJsonArray("accounts") { add(account(o)) }; put("udp", true)
        }
        putJsonObject("sniffing") { put("enabled", true); putJsonArray("destOverride") { add("http"); add("tls"); add("quic") } }
    }

    private fun httpInbound(o: BuildOptions) = buildJsonObject {
        put("tag", HTTP_TAG); put("protocol", "http"); put("listen", "127.0.0.1"); put("port", o.httpPort)
        putJsonObject("settings") { if (o.httpAuth) putJsonArray("accounts") { add(account(o)) } }
        putJsonObject("sniffing") { put("enabled", true); putJsonArray("destOverride") { add("http"); add("tls") } }
    }

    /** Only `streamSettings.sockopt` is touched, and only for pinning / the Windows interface. */
    private fun tuneOutbound(el: JsonElement, o: BuildOptions, pinned: Map<String, List<String>>, vpn: Boolean): JsonElement {
        val ob = el as? JsonObject ?: return el
        val protocol = (ob["protocol"] as? JsonPrimitive)?.contentOrNull
        if (protocol == "blackhole" || protocol == "dns") return ob
        val pin = serverHost(ob)?.let { it in pinned } == true
        val iface = o.outboundInterface?.takeIf { vpn && o.platform == Platform.WINDOWS }
        if (!pin && iface == null) return ob
        val stream = ob["streamSettings"] as? JsonObject
        val sock = stream?.get("sockopt") as? JsonObject
        val newSock = buildJsonObject {
            sock?.forEach { (k, v) -> put(k, v) }
            if (pin && sock?.containsKey("domainStrategy") != true) put("domainStrategy", "UseIP")
            if (iface != null) put("interface", iface)
        }
        return buildJsonObject {
            ob.forEach { (k, v) -> if (k != "streamSettings") put(k, v) }
            put("streamSettings", buildJsonObject {
                stream?.forEach { (k, v) -> if (k != "sockopt") put(k, v) }
                put("sockopt", newSock)
            })
        }
    }

    private fun routing(row: JsonObject?, vpn: Boolean, ipv6: Boolean = true) = buildJsonObject {
        row?.forEach { (k, v) -> if (k != "rules") put(k, v) }
        putJsonArray("rules") {
            if (vpn) {
                // IPv6 setting off: refuse whatever enters the tunnel from an IPv6 address. By SOURCE, not by
                // destination: sniffing turns the destination into a name, the source stays what the app used.
                if (!ipv6) add(rule { putJsonArray("source") { add("::/0") }; put("outboundTag", BLOCK_TAG) })
                // Android "Private DNS: automatic" tries DNS-over-TLS on the tunnel DNS address: refuse at once.
                add(rule { putJsonArray("ip") { add("$TUN_DNS4/32") }; put("port", "853"); put("outboundTag", BLOCK_TAG) })
                // DNS of the system goes to the core's DNS (which follows the row's dns + routing, i.e. the proxy).
                add(rule { put("port", "53"); put("outboundTag", DNS_OUT_TAG) })
                // multicast / broadcast never leave through a server
                add(rule {
                    putJsonArray("ip") { add("224.0.0.0/4"); add("255.255.255.255/32"); add("ff00::/8") }
                    put("outboundTag", BLOCK_TAG)
                })
            }
            (row?.get("rules") as? JsonArray)?.forEach { add(it) }
        }
    }

    private fun rule(body: kotlinx.serialization.json.JsonObjectBuilder.() -> Unit) = buildJsonObject {
        put("type", "field")
        putJsonArray("inboundTag") { add(TUN_TAG) }
        body()
    }

    private fun dns(
        row: JsonObject?, pinned: Map<String, List<String>>, preset: List<String> = emptyList(), ipv6: Boolean = true,
    ) = buildJsonObject {
        row?.forEach { (k, v) -> if (k != "hosts" && !(k == "servers" && preset.isNotEmpty())) put(k, v) }
        if (preset.isNotEmpty()) putJsonArray("servers") {
            // the row's servers for named domains stay in front (a provider's split DNS); then the preset; the
            // row's general servers go last: asked only when the preset fails or refuses
            val (scoped, general) = (row?.get("servers") as? JsonArray).orEmpty()
                .partition { s -> !((s as? JsonObject)?.get("domains") as? JsonArray).isNullOrEmpty() }
            scoped.forEach { add(it) }
            preset.forEach { add(it) }
            general.forEach { add(it) }
        } else if (row?.containsKey("servers") != true) putJsonArray("servers") { add("1.1.1.1"); add("8.8.8.8") }
        if (!ipv6) put("queryStrategy", "UseIPv4")
        val hosts = row?.get("hosts") as? JsonObject
        if (hosts != null || pinned.isNotEmpty()) putJsonObject("hosts") {
            hosts?.forEach { (k, v) -> put(k, v) }
            pinned.forEach { (host, ips) -> putJsonArray(host) { ips.forEach { add(it) } } }
        }
    }

    private fun serverHost(ob: JsonObject): String? {
        val protocol = (ob["protocol"] as? JsonPrimitive)?.contentOrNull ?: return null
        if (protocol in NOT_PROXY) return null
        val s = ob["settings"] as? JsonObject ?: return null
        fun addr(o: JsonObject?) = (o?.get("address") as? JsonPrimitive)?.contentOrNull?.takeIf { it.isNotBlank() }
        return addr(s)
            ?: addr((s["vnext"] as? JsonArray)?.firstOrNull() as? JsonObject)
            ?: addr((s["servers"] as? JsonArray)?.firstOrNull() as? JsonObject)
    }

    private fun tagOf(el: JsonElement) = ((el as? JsonObject)?.get("tag") as? JsonPrimitive)?.contentOrNull

    private fun checkTags(cfg: JsonObject) {
        val tags = (cfg["outbounds"] as JsonArray).mapNotNull(::tagOf)
        val dup = tags.groupingBy { it }.eachCount().filterValues { it > 1 }.keys
        if (dup.isNotEmpty()) throw ConfigBuildException("duplicate outbound tag: ${dup.first()}")
    }

    fun isIpLiteral(s: String): Boolean {
        if (':' in s) return true
        val p = s.split('.')
        return p.size == 4 && p.all { it.toIntOrNull()?.let { n -> n in 0..255 } == true }
    }
}

/** Resolves server hosts on the physical network before the tunnel starts. */
fun interface HostResolver {
    suspend fun resolve(hosts: Set<String>): Map<String, List<String>>
}
