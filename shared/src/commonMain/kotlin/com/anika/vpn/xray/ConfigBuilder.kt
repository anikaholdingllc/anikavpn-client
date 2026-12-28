package com.anika.vpn.xray

import com.anika.vpn.domain.LocalRoute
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
 * Addresses of the tunnel itself: [v4] (a /30), [dns4] = the other host of that /30, where the system sends its DNS
 * questions, and [v6] (a /126). By chance (newTunnelAddresses): every app can read them, so they must name nobody.
 */
data class TunnelAddresses(val v4: String, val dns4: String, val v6: String) {
    companion object {
        const val PREFIX4 = 30
        const val PREFIX6 = 126
    }
}

/**
 * Everything the builder needs besides the subscription row. Defaults: ports 10808 / 10809, MTU 1500, IPv6 on.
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
    /**
     * Windows VPN mode through the tunnel service: this core gets no tunnel adapter. The service's own core holds
     * the adapter and hands everything that enters it to our SOCKS port; so the SOCKS / HTTP ports are always
     * there, and our rules for tunnel traffic apply to the SOCKS port. Outbound sockets are bound to
     * [outboundInterface] as in VPN mode. The "IPv6 off" rule (by source address) is the service's part.
     */
    val relay: Boolean = false,
    /**
     * Countries (domain.LocalRoute) whose sites and services go straight to the network, around the server, except
     * the sites blocked there (LocalRoute.blocked). Empty = none.
     */
    val direct: List<String> = emptyList(),
    /**
     * The person wants Russian sites through the VPN too: the row's own rules that send names or addresses straight to
     * the network are taken out (private addresses stay direct).
     */
    val russiaThroughVpn: Boolean = false,
    /** The tunnel's own addresses: required where this core gets the tunnel (VPN mode without [relay]). */
    val addresses: TunnelAddresses? = null,
    /**
     * DNS servers of the physical network: they answer the names of the [direct] countries, asked outside the
     * tunnel; every other name stays with the row's DNS. Empty = the resolver of the country (LocalRoute.doh), if
     * there is one, else the row's DNS (Windows: the leak filters let no plain DNS out).
     */
    val localDns: List<String> = emptyList(),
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
 *  - set log, stats and policy;
 *  - drop every other top-level section that is not on the allow-list (ROW_SECTIONS) and the `reverse` option
 *    of an outbound (safeOutbound): a subscription cannot open ports or reach into the local network.
 * Protocol and crypto settings of the row are never changed.
 */
object ConfigBuilder {
    const val TUN_TAG = "tun-in"
    const val SOCKS_TAG = "socks-in"
    const val HTTP_TAG = "http-in"
    const val DNS_OUT_TAG = "tun-dns-out"
    const val BLOCK_TAG = "tun-block"
    /** Sites and services of the [BuildOptions.direct] countries leave here, around the server. */
    const val LOCAL_TAG = "local-direct"
    /** The core's own questions to the DNS servers for those names. */
    const val LOCAL_DNS_TAG = "local-dns"
    /**
     * Windows: the tunnel adapter's name, as the user sees it in the network connections. The one place for it on
     * this side; the tunnel service must say the same (core-wrapper\service_config.go, svcTunName).
     * It names no program: every program can read it.
     */
    const val TUN_NAME_WINDOWS = "Local Link"
    /** Android: only a label inside the config (VpnService makes and names the interface). */
    private const val TUN_LABEL_ANDROID = "anika0"

    private val json = Json { ignoreUnknownKeys = true }
    private val NOT_PROXY = setOf("freedom", "blackhole", "dns", "loopback")

    fun build(rowConfig: String, o: BuildOptions): String {
        val row = runCatching { json.parseToJsonElement(rowConfig) as JsonObject }
            .getOrElse { throw ConfigBuildException("row is not an Xray JSON") }
        val outbounds = row["outbounds"] as? JsonArray ?: throw ConfigBuildException("row has no outbounds")
        val proxy = o.localProxy || o.mode == CoreMode.PROXY || o.relay
        if (proxy && o.credentials == null) throw ConfigBuildException("local proxy needs credentials")
        val vpn = o.mode == CoreMode.VPN
        if (vpn && o.platform == Platform.WINDOWS && o.outboundInterface.isNullOrBlank())
            throw ConfigBuildException("Windows VPN mode needs the adapter name")
        if (vpn && !o.relay && o.addresses == null) throw ConfigBuildException("VPN mode needs the tunnel's addresses")
        val pinned = o.pinned.filterValues { it.isNotEmpty() }

        val out = buildJsonObject {
            row.forEach { (k, v) -> if (k in ROW_SECTIONS) put(k, v) }
            put("log", buildJsonObject {
                put("loglevel", o.logLevel)
                put("access", "none")
                o.logFile?.let { put("error", it) }
            })
            put("inbounds", buildJsonArray {
                if (vpn && !o.relay) add(tunInbound(o))
                if (proxy) { add(socksInbound(o)); add(httpInbound(o)) }
            })
            put("outbounds", buildJsonArray {
                outbounds.forEach { add(tuneOutbound(it, o, pinned, vpn)) }
                if (vpn) add(buildJsonObject { put("tag", DNS_OUT_TAG); put("protocol", "dns") })
                add(buildJsonObject { put("tag", BLOCK_TAG); put("protocol", "blackhole") })
                if (o.direct.isNotEmpty()) add(localOutbound(o, vpn))
            })
            val local = localServers(o)
            val server = outbounds.firstOrNull { (it as? JsonObject)?.let(::serverHost) != null }?.let(::tagOf)
            put("routing", localRouting(routing(rowRouting(row, o), vpn, o.ipv6, o.relay, o.addresses?.dns4), o, vpn, proxy, local.isNotEmpty(), server))
            put("dns", localDns(dns(row["dns"] as? JsonObject, pinned, o.dnsServers, o.ipv6), o, local))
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
    internal fun keyOf(ob: JsonObject): String = JsonObject(ob.filterKeys { it != "tag" }).toString()

    /** Domain names of the proxy servers of a row (IP literals are skipped): what must be resolved before start. */
    fun serverHosts(rowConfig: String): Set<String> {
        val row = runCatching { json.parseToJsonElement(rowConfig) as JsonObject }.getOrNull() ?: return emptySet()
        val outbounds = row["outbounds"] as? JsonArray ?: return emptySet()
        return outbounds.mapNotNull { serverHost(it as? JsonObject ?: return@mapNotNull null) }
            .filterNot(::isIpLiteral).toSet()
    }

    /** Every proxy server of the row is given by name: without one resolved name none can be reached. */
    fun needsNames(rowConfig: String): Boolean {
        val row = runCatching { json.parseToJsonElement(rowConfig) as JsonObject }.getOrNull() ?: return false
        val servers = (row["outbounds"] as? JsonArray)?.mapNotNull { (it as? JsonObject)?.let(::serverHost) }.orEmpty()
        return servers.isNotEmpty() && servers.none(::isIpLiteral)
    }

    /**
     * Outbound tag -> server address for every proxy outbound of a row (a plain row: one; an Auto row: all its
     * servers). For the per-server traffic count: the core counts by tag, a server is known by its address.
     */
    fun proxyTagHosts(rowConfig: String): Map<String, String> {
        val row = runCatching { json.parseToJsonElement(rowConfig) as JsonObject }.getOrNull() ?: return emptyMap()
        val outbounds = row["outbounds"] as? JsonArray ?: return emptyMap()
        return outbounds.mapNotNull { el ->
            val ob = el as? JsonObject ?: return@mapNotNull null
            val tag = tagOf(ob) ?: return@mapNotNull null
            serverHost(ob)?.let { tag to it.lowercase() }
        }.toMap()
    }

    /**
     * The only top-level sections of a row that go to the core as they are (besides the ones [build] writes
     * itself from the row: outbounds, routing, dns, policy). An allow-list, matched by the exact name: the core
     * reads names without regard to case, so "Inbounds" or "API" in a row would pass a deny-list and open a port
     * of its own. Everything else (api, metrics, reverse, env, version, geodata, any second spelling of our own
     * sections, future sections) is dropped: a subscription must not open a listening port, turn this device
     * into a way into its network, or set the core's environment.
     */
    private val ROW_SECTIONS = setOf("observatory", "burstObservatory", "fakeDns", "fakedns")

    /**
     * A proxy outbound of a row, safe to hand to the core: without `settings.reverse` (any spelling). That option
     * makes the server able to open connections through this device into its local network; a subscription is
     * never allowed to ask for it. Nothing else of the outbound is touched.
     */
    internal fun safeOutbound(el: JsonElement): JsonElement {
        val ob = el as? JsonObject ?: return el
        fun isReverse(k: String) = k.equals("reverse", ignoreCase = true)
        // every spelling of "settings": the core takes "Settings" too, and the last one wins
        val hit = ob.any { (k, v) -> k.equals("settings", ignoreCase = true) && (v as? JsonObject)?.keys?.any(::isReverse) == true }
        if (!hit) return ob
        return buildJsonObject {
            ob.forEach { (k, v) ->
                if (k.equals("settings", ignoreCase = true) && v is JsonObject) put(k, JsonObject(v.filterKeys { !isReverse(it) }))
                else put(k, v)
            }
        }
    }

    private fun tunInbound(o: BuildOptions) = buildJsonObject {
        put("tag", TUN_TAG)
        put("protocol", "tun")
        putJsonObject("settings") {
            put("name", if (o.platform == Platform.WINDOWS) TUN_NAME_WINDOWS else TUN_LABEL_ANDROID)
            put("mtu", o.mtu)
            if (o.platform == Platform.WINDOWS) {
                // Windows: the core creates the adapter (wintun), sets address, routes and DNS itself and keeps
                // its own sockets on the physical adapter.
                // IPv6 address and routes always (also with the IPv6 setting off): without them Windows sends
                // IPv6 through the physical adapter, outside the tunnel. "Off" is a block rule in routing().
                val at = o.addresses!!
                putJsonArray("gateway") { add("${at.v4}/${TunnelAddresses.PREFIX4}"); add("${at.v6}/${TunnelAddresses.PREFIX6}") }
                putJsonArray("dns") { add(at.dns4) }
                putJsonArray("autoSystemRoutingTable") { add("0.0.0.0/1"); add("128.0.0.0/1"); add("::/1"); add("8000::/1") }
                put("autoOutboundsInterface", o.outboundInterface!!)
                if (o.wfpBlockLeak.isNotEmpty()) putJsonArray("autoSystemWfpBlockLeak") { o.wfpBlockLeak.forEach { add(it) } }
            }
            // Android: address, routes and DNS are set by VpnService.Builder (same [TunnelAddresses]); sockets by protect().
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
        val ob = safeOutbound(el) as? JsonObject ?: return el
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

    /**
     * The row's routing; with [BuildOptions.russiaThroughVpn] without its own "direct" names and addresses (the panel's
     * Auto rows send ".ru" and Russian addresses around the server). Its rules by protocol (torrents) and for private
     * addresses stay.
     */
    private fun rowRouting(row: JsonObject, o: BuildOptions): JsonObject? {
        val routing = row["routing"] as? JsonObject
        val rules = routing?.get("rules") as? JsonArray
        if (!o.russiaThroughVpn || rules == null) return routing
        val direct = (row["outbounds"] as? JsonArray).orEmpty()
            .filter { ((it as? JsonObject)?.get("protocol") as? JsonPrimitive)?.contentOrNull == "freedom" }.mapNotNull(::tagOf).toSet()
        fun privateOnly(rule: JsonElement): JsonElement? {
            val r = rule as? JsonObject ?: return rule
            if ((r["outboundTag"] as? JsonPrimitive)?.contentOrNull !in direct) return r
            val kept = listOf("domain" to "geosite:private", "ip" to "geoip:private").filter { it.first in r }.map { (key, private) ->
                key to ((r[key] as? JsonArray)?.filter { (it as? JsonPrimitive)?.contentOrNull == private } ?: emptyList())
            }
            if (kept.isEmpty()) return r
            // a rule left without one of its conditions would take far more than before: drop it
            if (kept.any { it.second.isEmpty() }) return null
            return JsonObject(r + kept.map { (key, list) -> key to JsonArray(list) })
        }
        return JsonObject(routing + ("rules" to JsonArray(rules.mapNotNull(::privateOnly))))
    }

    private fun routing(row: JsonObject?, vpn: Boolean, ipv6: Boolean, relay: Boolean, dns4: String?) = buildJsonObject {
        row?.forEach { (k, v) -> if (k != "rules") put(k, v) }
        // where tunnel traffic enters this core
        val entry = if (relay) SOCKS_TAG else TUN_TAG
        fun rule(body: kotlinx.serialization.json.JsonObjectBuilder.() -> Unit) = buildJsonObject {
            put("type", "field")
            putJsonArray("inboundTag") { add(entry) }
            body()
        }
        putJsonArray("rules") {
            if (vpn) {
                // IPv6 setting off: refuse whatever enters the tunnel from an IPv6 address. By SOURCE, not by
                // destination: sniffing turns the destination into a name, the source stays what the app used.
                // (through the tunnel service the source is lost on the way: the service refuses it itself)
                if (!ipv6 && !relay) add(rule { putJsonArray("source") { add("::/0") }; put("outboundTag", BLOCK_TAG) })
                // Android "Private DNS: automatic" tries DNS-over-TLS on the tunnel DNS address: refuse at once.
                // (through the tunnel service: its own rule, only it knows the address)
                if (!relay) add(rule { putJsonArray("ip") { add("$dns4/32") }; put("port", "853"); put("outboundTag", BLOCK_TAG) })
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

    /**
     * IPv4 first: the tunnel gives every app IPv6, the network under it often has none, and a direct connection to
     * an IPv6 address would then fail after the app already believes it is connected.
     */
    private fun localOutbound(o: BuildOptions, vpn: Boolean) = buildJsonObject {
        put("tag", LOCAL_TAG); put("protocol", "freedom")
        putJsonObject("streamSettings") {
            putJsonObject("sockopt") {
                put("domainStrategy", "UseIPv4v6")
                if (vpn && o.platform == Platform.WINDOWS) put("interface", o.outboundInterface!!)
            }
        }
    }

    /** Server address -> the countries whose names it answers, outside the tunnel. */
    private fun localServers(o: BuildOptions): List<Pair<String, List<String>>> = when {
        o.direct.isEmpty() -> emptyList()
        o.localDns.isNotEmpty() -> o.localDns.take(2).map { it to o.direct }
        else -> o.direct.mapNotNull { c -> LocalRoute.doh(c)?.let { it to listOf(c) } }
    }

    private fun protocolsOf(rule: JsonElement) =
        ((rule as? JsonObject)?.get("protocol") as? JsonArray)?.mapNotNull { (it as? JsonPrimitive)?.contentOrNull }.orEmpty()

    /**
     * Puts the rules of the [BuildOptions.direct] countries behind our tunnel rules and the row's "bittorrent" rule
     * and before the rest of the row's rules. A row without a "bittorrent" rule lets torrents through the server: there
     * an address alone sends nothing around it, only a connection known as web traffic, so that no peer in such a
     * country gets a direct connection.
     *
     * The sites blocked in one of those countries come before that country's rule, but after the names of the other
     * one (what Russia blocks can be a local service in China: [byBlocked]), and go where the row sends "everything else": the target of its
     * rule for everything (Auto: the balancer), else its first server ([server] = that outbound's tag). The row's own
     * rules cannot do it: Auto sends all of ".ru" direct itself.
     */
    private fun localRouting(r: JsonObject, o: BuildOptions, vpn: Boolean, proxy: Boolean, ownDns: Boolean, server: String?): JsonObject {
        if (o.direct.isEmpty()) return r
        val all = r["rules"] as JsonArray
        val ours = all.take(all.indexOfLast { (it as? JsonObject)?.get("outboundTag").let { t -> (t as? JsonPrimitive)?.contentOrNull in OUR_TAGS } } + 1)
        val (torrent, rest) = all.drop(ours.size).partition { "bittorrent" in protocolsOf(it) }
        val entries = listOfNotNull(TUN_TAG.takeIf { vpn && !o.relay }, SOCKS_TAG.takeIf { proxy }, HTTP_TAG.takeIf { proxy })
        fun rule(
            tags: List<String>, target: Pair<String, String> = "outboundTag" to LOCAL_TAG,
            body: kotlinx.serialization.json.JsonObjectBuilder.() -> Unit,
        ) = buildJsonObject {
            put("type", "field")
            putJsonArray("inboundTag") { tags.forEach { add(it) } }
            body()
            put(target.first, target.second)
        }
        val (open, limited) = byBlocked(o.direct)
        val blocked = limited.flatMap(LocalRoute::blocked)
        fun names(countries: List<String>) = rule(entries) {
            putJsonArray("domain") { countries.flatMap { LocalRoute.match(it).domains }.forEach { add(it) } }
        }
        val everything = rest.firstOrNull(::takesEverything) as? JsonObject
        val through = listOf("balancerTag", "outboundTag")
            .firstNotNullOfOrNull { k -> (everything?.get(k) as? JsonPrimitive)?.contentOrNull?.let { k to it } }
            ?: server?.let { "outboundTag" to it }
        val matches = o.direct.map(LocalRoute::match)
        return buildJsonObject {
            r.forEach { (k, v) -> if (k != "rules") put(k, v) }
            // A name in no list is looked up by its address too. "IPIfNonMatch" does that only when no rule fits the
            // name, and a row that ends with a rule for everything (Auto: the balancer) always has one that fits.
            val strategy = (r["domainStrategy"] as? JsonPrimitive)?.contentOrNull
            if (rest.any(::takesEverything)) put("domainStrategy", "IPOnDemand")
            else if (strategy == null || strategy.equals("AsIs", ignoreCase = true)) put("domainStrategy", "IPIfNonMatch")
            putJsonArray("rules") {
                if (ownDns) add(rule(listOf(LOCAL_DNS_TAG)) {})
                ours.forEach { add(it) }
                torrent.forEach { add(it) }
                if (open.isNotEmpty()) add(names(open))
                if (blocked.isNotEmpty() && through != null)
                    add(rule(entries, through) { putJsonArray("domain") { blocked.forEach { add(it) } } })
                if (limited.isNotEmpty()) add(names(limited))
                add(rule(entries) {
                    putJsonArray("ip") { matches.forEach { add(it.geoip) } }
                    if (torrent.isEmpty()) putJsonArray("protocol") { add("http"); add("tls"); add("quic") }
                })
                rest.forEach { add(it) }
            }
        }
    }

    /** [countries] without a list of blocked sites, then those with one: in this order their names are matched. */
    private fun byBlocked(countries: List<String>) = countries.partition { LocalRoute.blocked(it).isEmpty() }

    private fun takesEverything(rule: JsonElement) =
        (rule as? JsonObject)?.keys?.all { it in setOf("type", "network", "outboundTag", "balancerTag", "ruleTag") } == true

    private val OUR_TAGS = setOf(DNS_OUT_TAG, BLOCK_TAG)

    /**
     * Names of the [BuildOptions.direct] countries: IPv4 addresses only (see [localOutbound]), first from [local],
     * then from the row's own first server, which is the last one asked (another would give the IPv6 address after all).
     * Names blocked in those countries are asked at the row's server only: the network's own DNS gives a false address.
     */
    private fun localDns(d: JsonObject, o: BuildOptions, local: List<Pair<String, List<String>>>): JsonObject {
        if (o.direct.isEmpty()) return d
        val servers = d["servers"] as? JsonArray ?: JsonArray(emptyList())
        val general = servers.firstOrNull { s ->
            val address = (s as? JsonPrimitive ?: (s as? JsonObject)?.get("address") as? JsonPrimitive)?.contentOrNull
            address != null && !address.equals("fakedns", ignoreCase = true) && ((s as? JsonObject)?.get("domains") as? JsonArray).isNullOrEmpty()
        } ?: JsonPrimitive("1.1.1.1")
        // a row that wants IPv6 only cannot be narrowed to IPv4: the core refuses such a pair
        val v4 = (d["queryStrategy"] as? JsonPrimitive)?.contentOrNull?.equals("UseIPv6", ignoreCase = true) != true
        fun scoped(names: List<String>, onlyV4: Boolean = v4, body: kotlinx.serialization.json.JsonObjectBuilder.() -> Unit) = buildJsonObject {
            body()
            putJsonArray("domains") { names.forEach { add(it) } }
            if (onlyV4) put("queryStrategy", "UseIPv4")
            put("skipFallback", true)
        }
        fun of(countries: List<String>) = countries.flatMap { LocalRoute.match(it).domains }
        val last: kotlinx.serialization.json.JsonObjectBuilder.() -> Unit = {
            if (general is JsonObject) general.forEach { (k, v) -> put(k, v) } else put("address", general)
            put("finalQuery", true)
        }
        val (open, limited) = byBlocked(o.direct)
        val blocked = limited.flatMap(LocalRoute::blocked)
        return buildJsonObject {
            d.forEach { (k, v) -> if (k != "servers") put(k, v) }
            putJsonArray("servers") {
                fun direct(group: List<String>) {
                    if (group.isEmpty()) return
                    local.forEach { (address, countries) ->
                        val mine = countries.filter { it in group }
                        if (mine.isNotEmpty()) add(scoped(of(mine)) { put("address", address); put("tag", LOCAL_DNS_TAG); put("timeoutMs", 2000) })
                    }
                    add(scoped(of(group), body = last))
                }
                direct(open)
                // through the server: IPv6 stays as the row and the settings have it
                if (blocked.isNotEmpty()) add(scoped(blocked, onlyV4 = false, body = last))
                direct(limited)
                servers.forEach { add(it) }
            }
        }
    }

    internal fun serverHost(ob: JsonObject): String? {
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
