package com.anika.vpn.domain

/** Domain models. */
data class Subscription(
    val id: Long,
    val url: String,
    /** Shown name: the user's own one ([userTitle]) or the seller's. */
    val title: String?,
    val upload: Long,
    val download: Long,
    /** 0 = unlimited. */
    val total: Long,
    /** Epoch seconds, 0 = never. */
    val expire: Long,
    val intervalMin: Long,
    val supportUrl: String?,
    val webPageUrl: String?,
    val announce: String?,
    val announceUrl: String?,
    val updatedAtMs: Long,
    val lastError: String?,
    /** The subscription's settings: own name and update interval; null = as the seller sends. */
    val userTitle: String? = null,
    val userIntervalMin: Long? = null,
    /** The seller's interval (profile-update-interval), null = not sent (then 120 min). */
    val providerIntervalMin: Long? = null,
    val providerTitle: String? = null,
    /** Traffic limits of some servers, as the site last sent them; empty = none known. */
    val limits: List<TrafficLimit> = emptyList(),
) {
    val usedBytes: Long get() = upload + download

    /** Whole days left, null when the subscription never expires; 0 when expired. */
    fun daysLeft(nowMs: Long): Long? {
        if (expire <= 0) return null
        val left = expire * 1000 - nowMs
        return if (left <= 0) 0 else (left + 86_399_999) / 86_400_000
    }
}

data class Server(
    val id: Long,
    val subscriptionId: Long,
    val name: String,
    val isAuto: Boolean,
    val protocol: String,
    /** Last ping: ms; [PING_FAILED] = no answer in time; null = not measured. Auto = best of its servers. */
    val pingMs: Int?,
    val favourite: Boolean,
    /** The traffic limit this server is under (from the site), null = unlimited / not known. */
    val limit: TrafficLimit? = null,
    /** The row lets P2P through: its config has no "bittorrent" rule (the provider's template for the P2P servers). */
    val p2p: Boolean = false,
) {
    companion object {
        const val PING_FAILED = -1
    }
}

/**
 * VPN = all traffic of the device (default). SYSTEM_PROXY = Windows only: the core is a local proxy and
 * Windows points browsers and other apps at it; no administrator rights. PROXY = local ports only (not in the UI).
 */
enum class TunnelMode { VPN, SYSTEM_PROXY, PROXY }

/**
 * Windows, VPN mode: nothing leaves the PC outside the tunnel, also while the tunnel restarts. SOFT = the block
 * lives only while the app runs (the app fails: the internet is back, without VPN). STRICT = the block stays after
 * a failure of the app (no internet until Connect or Reset).
 */
enum class KillSwitch { OFF, SOFT, STRICT }

/**
 * Who answers the names inside the tunnel (presets). PROVIDER = the `dns` block of the subscription row
 * as it is (default). A preset replaces the row's general DNS servers; the queries still leave through the row's
 * routing (= through the VPN server), never direct.
 * DNS over HTTPS by address (https://1.1.1.1/dns-query). Never "https+local://": that one goes direct.
 * The row's own servers stay behind the preset as a fallback (ConfigBuilder.dns).
 */
enum class TunnelDns(val servers: List<String>) {
    PROVIDER(emptyList()),
    CLOUDFLARE(listOf("https://1.1.1.1/dns-query", "https://1.0.0.1/dns-query")),
    GOOGLE(listOf("https://8.8.8.8/dns-query", "https://8.8.4.4/dns-query"));

    val key: String get() = if (this == PROVIDER) "" else name.lowercase()

    companion object {
        fun of(key: String?): TunnelDns = entries.firstOrNull { it.key == key } ?: PROVIDER
    }
}

/** Tunnel MTU choices (1420, then 1380, then 1280). 1500 = Auto. */
val MTU_CHOICES = listOf(1500, 1420, 1380, 1280)

/** User settings that shape the core config (xray.BuildOptions) and the VPN layer. */
data class VpnSettings(
    val mode: TunnelMode = TunnelMode.VPN,
    val autostart: Boolean = false,
    /** OFF by default. */
    val killSwitch: KillSwitch = KillSwitch.OFF,
    val language: String = "",
    /** One of [MTU_CHOICES]; 1500 = Auto. */
    val mtu: Int = 1500,
    /** false = IPv6 is refused INSIDE the tunnel (never left outside it) and names give IPv4 addresses only. */
    val ipv6: Boolean = true,
    val dns: TunnelDns = TunnelDns.PROVIDER,
    /** Local SOCKS 10808 / HTTP 10809 next to the tunnel. Always on in PROXY mode. */
    val localProxy: Boolean = true,
    val logLevel: String = "warning",
    /** Per-app list (Android: off by default, mode bypass by default). */
    val perAppEnabled: Boolean = false,
    val perAppMode: PerAppMode = PerAppMode.BYPASS,
    val perAppApps: Set<String> = emptySet(),
)

/** App colours: follow the device (default) or fixed. */
enum class ThemeMode { SYSTEM, LIGHT, DARK }

/** PROXY = only the chosen apps go through the tunnel; BYPASS = all apps except the chosen ones. */
enum class PerAppMode { PROXY, BYPASS }

/** An app on the device for the per-app list. */
data class InstalledApp(val packageName: String, val label: String, val system: Boolean)

sealed interface ConnectionState {
    data object Disconnected : ConnectionState
    data object Connecting : ConnectionState
    data class Connected(val serverName: String, val sinceEpochMs: Long) : ConnectionState
    data object Disconnecting : ConnectionState
    data class Error(val message: String) : ConnectionState
}
