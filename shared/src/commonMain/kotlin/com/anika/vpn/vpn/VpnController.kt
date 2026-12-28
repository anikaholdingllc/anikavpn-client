package com.anika.vpn.vpn

import com.anika.vpn.data.AppPreferences
import com.anika.vpn.domain.Allowance
import com.anika.vpn.domain.ConnectionErrors
import com.anika.vpn.domain.ConnectionState
import com.anika.vpn.domain.Trial
import com.anika.vpn.subscription.SubscriptionRepository
import com.anika.vpn.subscription.TrialKeeper
import kotlinx.coroutines.flow.first
import com.anika.vpn.domain.HomeCountry
import com.anika.vpn.domain.LocalRoute
import com.anika.vpn.domain.InstalledApp
import com.anika.vpn.domain.KillSwitch
import com.anika.vpn.domain.PerAppMode
import com.anika.vpn.domain.Server
import com.anika.vpn.domain.ServerLimits
import com.anika.vpn.domain.SimpleMode
import com.anika.vpn.domain.SimplePick
import com.anika.vpn.logs.AppLog
import com.anika.vpn.ui.splitFlag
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

/** One traffic allowance ([key] = domain.TrafficLimit.key) and the outbound tags of the row that count against it. */
@Serializable
data class SessionLimit(val key: String, val tags: List<String>)

/** A row prepared for the VPN layer to move to: name, config, and the allowances it uses itself. */
@Serializable
data class SessionRow(val serverName: String, val rowConfig: String, val limits: List<SessionLimit> = emptyList())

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
    /**
     * Traffic allowances this row uses (our own subscription; empty = none): the VPN layer counts their servers'
     * traffic ([AllowanceMeter]) and leaves the row when one runs out.
     */
    val limits: List<SessionLimit> = emptyList(),
    /** Where the VPN layer goes then, by itself (nobody may be at the window); null = nowhere: it stops. */
    val fallback: SessionRow? = null,
    /**
     * A torrent row: nothing may go outside the tunnel while the app itself restarts it or moves to another torrent row,
     * and when it stops or does not start the internet stays closed until the user turns the VPN off
     * (ConnectionState.Error.held).
     */
    val torrents: Boolean = false,
    /** Countries whose sites and services go around the server (domain.LocalRoute); also in a session of an older version. */
    val direct: List<String> = listOf(LocalRoute.RUSSIA),
) {
    fun encode(): String = Json.encodeToString(serializer(), this)

    /** The session after an allowance of this row ran out: the same settings on the [fallback] row; null = none. */
    fun moved(): TunnelSession? =
        fallback?.let { copy(serverName = it.serverName, rowConfig = it.rowConfig, limits = it.limits, fallback = null) }

    fun buildOptions(
        platform: Platform, pinned: Map<String, List<String>>, credentials: ProxyCredentials?, logFile: String?,
        localDns: List<String> = emptyList(),
    ) = BuildOptions(
        platform = platform, mtu = mtu, ipv6 = ipv6, localProxy = localProxy, credentials = credentials,
        pinned = pinned, logLevel = logLevel, logFile = logFile, dnsServers = TunnelDns.of(dns).servers,
        direct = direct, russiaThroughVpn = LocalRoute.RUSSIA !in direct, localDns = localDns,
    )

    companion object {
        private val json = Json { ignoreUnknownKeys = true }

        fun decode(text: String): TunnelSession? = runCatching { json.decodeFromString(serializer(), text) }.getOrNull()

        /** [here] = the country the device is in (DeviceInfo.country). */
        fun of(serverName: String, rowConfig: String, s: VpnSettings, account: String = "", here: String? = null) =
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
                direct = LocalRoute.direct(s.localCountry, s.localChanged, here),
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

    /** The platform's own part of switching the setting (Windows: the Run entry). false = not done, keep the old value. */
    suspend fun setAutostart(on: Boolean): Boolean = true

    /**
     * POSTs [json] to the https [url] through the running core only, so it cannot leave outside the
     * tunnel: the HTTP status, 0 = no answer, null = there is no such tunnel, nothing was sent.
     */
    suspend fun postThroughTunnel(url: String, headers: Map<String, String>, json: String): Int? = null

    /** The platform has the system-proxy mode (Windows). Shows the mode choice in Settings. */
    val canSystemProxy: Boolean get() = false

    /** The platform has our kill switch (Windows). Shows the choice and the Reset button in Settings. */
    val canKillSwitch: Boolean get() = false

    /** true = a failure of the app left the strict kill switch on: no internet. The UI offers to remove it. */
    val killSwitchLeft: StateFlow<Boolean> get() = NEVER_BLOCKED

    fun dismissKillSwitchLeft() {}

    /**
     * true = another user of this PC left a strict kill switch on (no internet for anybody) and this user may remove
     * it (Windows: an administrator). The UI offers to remove it ([resetKillSwitch]).
     */
    val killSwitchOther: StateFlow<Boolean> get() = NEVER_BLOCKED

    fun dismissKillSwitchOther() {}

    /**
     * Removes every kill switch filter now, also a strict one of another user when this user may ([killSwitchOther]);
     * Windows asks for administrator rights when needed. true = gone.
     */
    suspend fun resetKillSwitch(): Boolean = true

    /** The kill switch setting is no longer strict and no tunnel is up: a strict block that stayed on is removed. */
    suspend fun leaveStrict() {}

    /** The platform can tunnel chosen apps only. Shows the per-app screen. */
    val canPerApp: Boolean get() = false

    /** Apps for the per-app list (without our own app). */
    suspend fun installedApps(): List<InstalledApp> = emptyList()

    /** Any program file can be added to the per-app list (Windows). */
    val canPickApp: Boolean get() = false

    /** The entry of an app that [installedApps] does not name; null = it cannot be one (or is our own). */
    suspend fun appOf(id: String): InstalledApp? = null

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

    /** Android: the user picks the notification shown while the VPN is on (domain.NotifyMode). */
    val canNotifyMode: Boolean get() = false

    /** Hands the saved choice to the tunnel side; a running tunnel changes its notification at once. */
    fun setNotifyMode(mode: com.anika.vpn.domain.NotifyMode) {}

    /** true = battery optimisation is on for the app: the system may stop the VPN in the background. */
    val batteryLimited: StateFlow<Boolean> get() = NEVER_BLOCKED

    /** Opens the system question "let the app work without battery limits" (or the list, when already allowed). */
    fun openBatterySettings() {}

    /**
     * The platform has the system's own "Always-on VPN" + "Block connections without VPN" (Android): the app has no
     * kill switch there, so Settings shows a row that leads to the system page.
     */
    val canSystemBlock: Boolean get() = false

    /** What the system last said about Always-on / the block for our app. */
    val systemBlock: StateFlow<SystemBlock> get() = NO_SYSTEM_BLOCK

    /** Opens the system VPN page (the gear next to our VPN has both switches). */
    fun openVpnSettings() {}

    fun confirmElevation() {}

    fun dismissElevation() {}

    /** Home "Check" button: tests the live tunnel (ConnectionCheck). Call only while connected. */
    suspend fun checkConnection(): CheckResult = CheckResult.ServerUnreachable

    /** The country code the live tunnel comes out in ([ExitCountry]); null = not known. Call only while connected. */
    suspend fun exitCountry(): String? = null

    /** Starts the tunnel; when one is already up it is replaced (server switch). */
    fun connect(session: TunnelSession)

    fun disconnect()

    /**
     * The live tunnel can stop with the internet kept closed for every other program ([disconnectHeld]): Windows, VPN
     * mode. Android cannot: the app's own requests would be closed too.
     */
    val canHold: Boolean get() = false

    /** As [disconnect], but nothing gets out until the next [connect] is up or [disconnect] is called. */
    fun disconnectHeld() = disconnect()

    /**
     * No tunnel (the one that is up stops), and the internet stays closed for everything but this app until [disconnect]
     * or the next tunnel: the state is Error([reason], held = true). For a torrent [session] that must not run (trial or
     * traffic over, its server is gone). Where the platform cannot close it: the same stop with held = false.
     */
    fun hold(session: TunnelSession, reason: String) = disconnect()

    /**
     * The subscription [account] (TunnelSession.account) left the app: a saved session of it must not start again by
     * itself (Android's Always-on starts the last session without the window).
     */
    fun forgetSession(account: String) {}
}

private val NEVER_BLOCKED: StateFlow<Boolean> = MutableStateFlow(false)

private val NO_SYSTEM_BLOCK: StateFlow<SystemBlock> = MutableStateFlow(SystemBlock.UNKNOWN)

/**
 * The system's Always-on VPN for our app. LOCKDOWN = also "Block connections without VPN": when our tunnel fails or
 * is off, the system lets nothing out. UNKNOWN = the system cannot say (Android 9 and older) or the tunnel never ran.
 */
enum class SystemBlock { UNKNOWN, OFF, ALWAYS_ON, LOCKDOWN }
private val NO_TRAFFIC: StateFlow<Traffic?> = MutableStateFlow(null)

/** What a start without the window does ([autoStart]). */
sealed interface AutoStart {
    class Go(val session: TunnelSession) : AutoStart

    /** A torrent server that must not run now: no tunnel, the internet stays closed ([VpnController.hold]). */
    class Hold(val session: TunnelSession, val reason: String) : AutoStart

    data object Nothing : AutoStart
}

/**
 * A start without the window (boot, tile, tray, link): the remembered server, else the first row.
 * Simple mode: the row its last short test picked (no test here: these starts must not wait).
 * Nothing also when the subscription's trial is known to be over (the site is asked behind, no wait). A row whose
 * traffic allowance has run out: its way out ([sessionFor]), and the choice follows; Nothing when there is none.
 * A torrent server gives Hold instead of Nothing: its torrents must not go outside the VPN.
 */
suspend fun autoStart(
    repo: SubscriptionRepository, prefs: AppPreferences, trial: TrialKeeper, allowance: com.anika.vpn.subscription.AllowanceKeeper,
): AutoStart {
    val server = chooseServer(repo, prefs, pinger = null)
        ?: return if (lostTorrent(repo, prefs) != null) AutoStart.Hold(goneSession(prefs), ConnectionErrors.SERVER_GONE_ERROR) else AutoStart.Nothing
    fun refused(session: TunnelSession?, reason: String) = if (session != null) AutoStart.Hold(session, reason) else AutoStart.Nothing
    if (trial.blocked(server.subscriptionId, waitMs = 0)) {
        AppLog.i("trial", "no start: the trial is over")
        return refused(heldSession(repo, prefs, trial, allowance, server), Trial.ENDED_ERROR)
    }
    return when (val r = sessionFor(repo, prefs, trial, allowance, server)) {
        is Routed.Ok -> {
            if (r.left != null && r.server.id != server.id) followMove(repo, prefs, r.server)
            AutoStart.Go(r.session)
        }
        is Routed.Closed -> refused(r.session.takeIf { it.torrents }, Allowance.ENDED_ERROR)
        null -> AutoStart.Nothing
    }
}

/** Simple mode applies to this subscription: the setting is on, it is our own and its rows read as places. */
fun isSimple(sub: com.anika.vpn.domain.Subscription?, rows: List<Server>, simpleMode: Boolean): Boolean =
    simpleMode && sub != null && ServerLimits.isOurs(sub.url) && SimpleMode.locations(rows).isNotEmpty()

/**
 * The server to connect now: the remembered one (else the first row). When its subscription is in simple mode:
 * the row that fits the simple choice; several fit (protocol "automatic", or "the fastest" among the
 * P2P servers) = a short test through [pinger], outside the tunnel, picks the fastest that answers. [pinger] null
 * = no test: the row picked last. The pick is remembered as the selected server. [closed] = rows whose traffic
 * allowance is used up: the test leaves them out while others fit. A torrent server that is gone from the
 * subscription gives way only to another torrent server; null when there is none.
 */
suspend fun chooseServer(
    repo: SubscriptionRepository, prefs: AppPreferences, pinger: ServerPinger?, closed: (Server) -> Boolean = { false },
): Server? {
    val list = repo.servers.first()
    val sel = prefs.selectedServer.first()
    lostTorrent(repo, prefs)?.let { left ->
        val fit = left.filterNot(closed).ifEmpty { left }
        if (fit.isEmpty()) {
            AppLog.i("simple", "the chosen torrent server is gone and there is no other: the user chooses")
            return null
        }
        val pings = pinger?.measure(fit, SHORT_TEST_MS) ?: fit.mapNotNull { s -> s.pingMs?.let { s.id to it } }.toMap()
        val next = SimpleMode.fastest(fit, pings, null, repo.homeCountry)
        AppLog.i("simple", "the chosen torrent server is gone: another torrent server")
        followMove(repo, prefs, next)
        return next
    }
    val current = list.firstOrNull { sel != null && it.subscriptionId == sel.first && it.name == sel.second }
        ?: list.firstOrNull() ?: return null
    val rows = list.filter { it.subscriptionId == current.subscriptionId }
    val sub = repo.subscriptions.first().firstOrNull { it.id == current.subscriptionId }
    if (!isSimple(sub, rows, prefs.simpleMode.first())) return current.also { rememberTorrent(prefs, rows, it) }
    val choice = prefs.simpleChoice()
    val picked = when (val pick = SimpleMode.pick(rows, choice) ?: return current) {
        is SimplePick.Row -> pick.server
        is SimplePick.Test -> {
            val fit = pick.servers.filterNot(closed).ifEmpty { pick.servers }
            val pings = if (pinger != null) pinger.measure(fit, SHORT_TEST_MS) else emptyMap()
            SimpleMode.fastest(fit, pings, current, repo.homeCountry).also { s ->
                if (pinger != null) AppLog.i("simple", "short test: " + fit.joinToString {
                    "${SimpleMode.protoOf(it)?.name} ${pings[it.id] ?: "-"}"
                } + " -> ${SimpleMode.protoOf(s)?.name}")
            }
        }
    }
    if (picked.id != current.id) prefs.setSelectedServer(picked.subscriptionId, picked.name)
    rememberTorrent(prefs, rows, picked)
    return picked
}

/** Keeps whether the tunnel's row [s] is a torrent one (of [rows], its subscription): known also after the row is gone. */
suspend fun rememberTorrent(prefs: AppPreferences, rows: List<Server>, s: Server) =
    prefs.setTorrentRow(if (SimpleMode.staysOnTorrents(rows, s)) s.name else "")

/** The chosen torrent server is gone from its subscription: the torrent rows left; null = nothing is lost. */
suspend fun lostTorrent(repo: SubscriptionRepository, prefs: AppPreferences): List<Server>? {
    val list = repo.servers.first()
    val sel = prefs.selectedServer.first() ?: return null
    val sub = repo.subscriptions.first().firstOrNull { it.id == sel.first }
    val simple = isSimple(sub, list.filter { it.subscriptionId == sel.first }, prefs.simpleMode.first())
    return SimpleMode.lostTorrent(list, sel, prefs.simpleChoice().location, simple, prefs.torrentRow.first())
}

/** How long one server may take in simple mode's short test before a connect. */
const val SHORT_TEST_MS = 2000

/**
 * Name and config of [s] for a tunnel. Simple mode with a protocol chosen by hand: an Auto row keeps only its
 * servers of that protocol (ProtocolFilter). Every Auto row: see [abroadOnly].
 */
suspend fun tunnelRow(repo: SubscriptionRepository, prefs: AppPreferences, s: Server): Pair<String, String>? {
    val (name, full) = repo.serverRow(s.id) ?: return null
    val config = abroadOnly(repo, s, full)
    val proto = prefs.simpleChoice().protocol
    if (!s.isAuto || proto == null) return name to config
    val rows = repo.servers.first().filter { it.subscriptionId == s.subscriptionId }
    val sub = repo.subscriptions.first().firstOrNull { it.id == s.subscriptionId }
    if (!isSimple(sub, rows, prefs.simpleMode.first())) return name to config
    return name to ProtocolFilter.apply(config, proto)
}

/**
 * The config of an Auto row for a person in a country of HomeCountry's list: without the servers of that country, so
 * the balancer picks the fastest one abroad. They are taken out, not only put last: right after the start the
 * nearest server answers the balancer's check first and would get the first connections. Unchanged: any other row or
 * country, a list without servers abroad, and when the last check says that only the own country answers.
 */
suspend fun abroadOnly(repo: SubscriptionRepository, s: Server, config: String): String {
    val home = repo.homeCountry
    if (home == null || !s.isAuto) return config
    val rows = repo.servers.first().filter { it.subscriptionId == s.subscriptionId && !it.isAuto }
    val (own, abroad) = rows.partition { splitFlag(it.name).first == home }
    if (own.isEmpty() || HomeCountry.onlyHomeAnswers(abroad.map { it.pingMs }, own.map { it.pingMs })) return config
    suspend fun configs(list: List<Server>) = list.mapNotNull { repo.serverRow(it.id)?.second }
    return ProtocolFilter.without(config, configs(own), configs(abroad))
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
