package com.anika.vpn.vpn

import com.anika.vpn.data.AppPreferences
import com.anika.vpn.domain.ConnectionState
import com.anika.vpn.subscription.SubscriptionRepository
import com.anika.vpn.subscription.TrialKeeper
import kotlinx.coroutines.flow.first
import com.anika.vpn.domain.InstalledApp
import com.anika.vpn.domain.KillSwitch
import com.anika.vpn.domain.PerAppMode
import com.anika.vpn.domain.Server
import com.anika.vpn.domain.ServerLimits
import com.anika.vpn.domain.SimpleMode
import com.anika.vpn.domain.SimplePick
import com.anika.vpn.logs.AppLog
import com.anika.vpn.xray.ProtocolFilter
import com.anika.vpn.domain.TunnelDns
import com.anika.vpn.domain.TunnelMode
import com.anika.vpn.domain.VpnSettings
import com.anika.vpn.xray.BuildOptions
import com.anika.vpn.xray.Platform
import com.anika.vpn.xray.ProxyCredentials
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json

/**
 * What the VPN layer needs to (re)start a tunnel: the subscription row as is + the settings that shape the
 * config. The VPN layer resolves the server hosts and builds the final config itself on every start, so a
 * restart never uses stale pinned IPs. Holds keys: kept only in the app's private files.
 */
@Serializable
data class TunnelSession(
    val serverName: String,
    val rowConfig: String,
    val mtu: Int = 1500,
    val ipv6: Boolean = true,
    val localProxy: Boolean = true,
    val logLevel: String = "warning",
    /** Per-app list: "" = off, "proxy" = only [apps] use the tunnel, "bypass" = all apps except [apps]. */
    val perApp: String = "",
    val apps: List<String> = emptyList(),
    /** Windows: no tunnel adapter; the core is a local proxy and Windows is pointed at it (TunnelMode.SYSTEM_PROXY). */
    val systemProxy: Boolean = false,
    /** Windows, VPN mode: "" = off, "soft", "strict" (domain.KillSwitch). */
    val killSwitch: String = "",
    /** DNS preset (domain.TunnelDns key): "" = the row's own `dns` block. */
    val dns: String = "",
    /**
     * Our own subscription: the key its trial traffic is counted under (domain.Trial.account); "" = another
     * seller's subscription. The VPN layer counts and stops by it only while the site says "on the trial".
     */
    val account: String = "",
) {
    fun encode(): String = Json.encodeToString(serializer(), this)

    fun buildOptions(
        platform: Platform, pinned: Map<String, List<String>>, credentials: ProxyCredentials, logFile: String?,
    ) = BuildOptions(
        platform = platform, mtu = mtu, ipv6 = ipv6, localProxy = localProxy, credentials = credentials,
        pinned = pinned, logLevel = logLevel, logFile = logFile, dnsServers = TunnelDns.of(dns).servers,
    )

    companion object {
        private val json = Json { ignoreUnknownKeys = true }

        fun decode(text: String): TunnelSession? = runCatching { json.decodeFromString(serializer(), text) }.getOrNull()

        fun of(serverName: String, rowConfig: String, s: VpnSettings, account: String = "") =
            TunnelSession(
                serverName, rowConfig, s.mtu, s.ipv6, s.localProxy, s.logLevel,
                perApp = when {
                    !s.perAppEnabled -> ""
                    s.perAppMode == PerAppMode.PROXY -> "proxy"
                    else -> "bypass"
                },
                apps = if (s.perAppEnabled) s.perAppApps.sorted() else emptyList(),
                systemProxy = s.mode == TunnelMode.SYSTEM_PROXY,
                killSwitch = if (s.mode == TunnelMode.VPN && s.killSwitch != KillSwitch.OFF) s.killSwitch.name.lowercase() else "",
                dns = s.dns.key,
                account = account,
            )
    }
}

/** The platform VPN layer as the shared UI sees it (Android: VpnService in the `:vpn` process). */
interface VpnController {
    val state: StateFlow<ConnectionState>

    /** Speed and bytes of the tunnel that is up; null = no tunnel or no numbers yet. */
    val traffic: StateFlow<Traffic?> get() = NO_TRAFFIC

    /** The platform can connect by itself at device start (shows the setting). */
    val canAutostart: Boolean get() = false

    /** The platform's own part of switching the setting (Windows: the logon task). false = not done, keep the old value. */
    suspend fun setAutostart(on: Boolean): Boolean = true

    /** The platform has the system-proxy mode (Windows). Shows the mode choice in Settings. */
    val canSystemProxy: Boolean get() = false

    /** The platform has our kill switch (Windows). Shows the choice and the Reset button in Settings. */
    val canKillSwitch: Boolean get() = false

    /** true = a failure of the app left the strict kill switch on: no internet. The UI offers to remove it. */
    val killSwitchLeft: StateFlow<Boolean> get() = NEVER_BLOCKED

    fun dismissKillSwitchLeft() {}

    /** Removes every kill switch filter now (Windows asks for administrator rights when needed). true = gone. */
    suspend fun resetKillSwitch(): Boolean = true

    /** The platform can tunnel chosen apps only (Android). Shows the per-app screen. */
    val canPerApp: Boolean get() = false

    /** Apps for the per-app list (without our own app). */
    suspend fun installedApps(): List<InstalledApp> = emptyList()

    /** The launcher icon of an app of the per-app list, [sizePx] square; null = none (the UI draws a letter). */
    suspend fun appIcon(packageName: String, sizePx: Int): androidx.compose.ui.graphics.ImageBitmap? = null

    /**
     * true = the system did not show its "allow VPN" dialog (Xiaomi / HyperOS): the UI explains what to do.
     */
    val permissionBlocked: StateFlow<Boolean> get() = NEVER_BLOCKED

    fun dismissPermissionBlocked() {}

    /** Opens the system page of our app, where the user can allow what the phone blocks. */
    fun openAppSettings() {}

    /**
     * true = the tunnel needs administrator rights (Windows) and the app runs without them: the UI offers a
     * restart as administrator. [confirmElevation] restarts the app, which then connects by itself.
     */
    val elevationNeeded: StateFlow<Boolean> get() = NEVER_BLOCKED

    /**
     * false = this account cannot get administrator rights itself (Windows standard account): instead of the
     * restart the UI offers the mode that needs none (system proxy).
     */
    val canElevate: Boolean get() = true

    /** The platform may stop the app to save battery (Android). Shows the question and the Settings row. */
    val canBattery: Boolean get() = false

    /** true = battery optimisation is on for the app: the system may stop the VPN in the background. */
    val batteryLimited: StateFlow<Boolean> get() = NEVER_BLOCKED

    /** Opens the system question "let the app work without battery limits" (or the list, when already allowed). */
    fun openBatterySettings() {}

    fun confirmElevation() {}

    fun dismissElevation() {}

    /** Home "Check" button: tests the live tunnel (ConnectionCheck). Call only while connected. */
    suspend fun checkConnection(): CheckResult = CheckResult.ServerUnreachable

    /** Starts the tunnel; when one is already up it is replaced (server switch). */
    fun connect(session: TunnelSession)

    fun disconnect()
}

private val NEVER_BLOCKED: StateFlow<Boolean> = MutableStateFlow(false)
private val NO_TRAFFIC: StateFlow<Traffic?> = MutableStateFlow(null)

/**
 * The session for a start without the window (boot, tile, tray, link): the remembered server, else the first row.
 * Simple mode: the row its last short test picked (no test here: these starts must not wait).
 * null also when the subscription's trial is known to be over (the site is asked behind, no wait).
 */
suspend fun autoSession(repo: SubscriptionRepository, prefs: AppPreferences, trial: TrialKeeper): TunnelSession? {
    val server = chooseServer(repo, prefs, pinger = null) ?: return null
    if (trial.blocked(server.subscriptionId, waitMs = 0)) {
        AppLog.i("trial", "no start: the trial is over")
        return null
    }
    val (name, config) = tunnelRow(repo, prefs, server) ?: return null
    return TunnelSession.of(name, config, prefs.vpnSettings(), trial.accountOf(server.subscriptionId))
}

/** Simple mode applies to this subscription: the setting is on, it is our own and its rows read as places. */
fun isSimple(sub: com.anika.vpn.domain.Subscription?, rows: List<Server>, simpleMode: Boolean): Boolean =
    simpleMode && sub != null && ServerLimits.isOurs(sub.url) && SimpleMode.locations(rows).isNotEmpty()

/**
 * The server to connect now: the remembered one (else the first row). When its subscription is in simple mode:
 * the row that fits the simple choice; several fit (protocol "automatic", or "the fastest" among the
 * P2P servers) = a short test through [pinger], outside the tunnel, picks the fastest that answers. [pinger] null
 * = no test: the row picked last. The pick is remembered as the selected server.
 */
suspend fun chooseServer(repo: SubscriptionRepository, prefs: AppPreferences, pinger: ServerPinger?): Server? {
    val list = repo.servers.first()
    val sel = prefs.selectedServer.first()
    val current = list.firstOrNull { sel != null && it.subscriptionId == sel.first && it.name == sel.second }
        ?: list.firstOrNull() ?: return null
    val rows = list.filter { it.subscriptionId == current.subscriptionId }
    val sub = repo.subscriptions.first().firstOrNull { it.id == current.subscriptionId }
    if (!isSimple(sub, rows, prefs.simpleMode.first())) return current
    val choice = prefs.simpleChoice()
    val picked = when (val pick = SimpleMode.pick(rows, choice) ?: return current) {
        is SimplePick.Row -> pick.server
        is SimplePick.Test -> {
            val pings = if (pinger != null) pinger.measure(pick.servers, SHORT_TEST_MS) else emptyMap()
            SimpleMode.fastest(pick.servers, pings, current).also { s ->
                if (pinger != null) AppLog.i("simple", "short test: " + pick.servers.joinToString {
                    "${SimpleMode.protoOf(it)?.name} ${pings[it.id] ?: "-"}"
                } + " -> ${SimpleMode.protoOf(s)?.name}")
            }
        }
    }
    if (picked.id != current.id) prefs.setSelectedServer(picked.subscriptionId, picked.name)
    return picked
}

/** How long one server may take in simple mode's short test before a connect. */
const val SHORT_TEST_MS = 2000

/**
 * Name and config of [s] for a tunnel. Simple mode with a protocol chosen by hand: an Auto row keeps only its
 * servers of that protocol (ProtocolFilter).
 */
suspend fun tunnelRow(repo: SubscriptionRepository, prefs: AppPreferences, s: Server): Pair<String, String>? {
    val (name, config) = repo.serverRow(s.id) ?: return null
    val proto = prefs.simpleChoice().protocol
    if (!s.isAuto || proto == null) return name to config
    val rows = repo.servers.first().filter { it.subscriptionId == s.subscriptionId }
    val sub = repo.subscriptions.first().firstOrNull { it.id == s.subscriptionId }
    if (!isSimple(sub, rows, prefs.simpleMode.first())) return name to config
    return name to ProtocolFilter.apply(config, proto)
}

/** Placeholder for a platform without a VPN layer yet. */
class NoVpnController : VpnController {
    private val _state = MutableStateFlow<ConnectionState>(ConnectionState.Disconnected)
    override val state: StateFlow<ConnectionState> = _state

    override fun connect(session: TunnelSession) {
        _state.value = ConnectionState.Error("not implemented yet")
    }

    override fun disconnect() {
        _state.value = ConnectionState.Disconnected
    }
}
