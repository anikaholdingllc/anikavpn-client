package com.anika.vpn.vpn

import com.anika.vpn.AppInfo
import com.anika.vpn.data.DirTrialFiles
import com.anika.vpn.domain.Allowance
import com.anika.vpn.domain.ConnectionErrors
import com.anika.vpn.domain.ConnectionState
import com.anika.vpn.domain.keepsClosed
import com.anika.vpn.logs.AppLog
import com.anika.vpn.logs.CoreLogWriter
import com.anika.vpn.logs.LogFile
import com.anika.vpn.xray.ProxyCredentials
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.NetworkInterface
import java.net.Socket
import kotlinx.coroutines.withContext
import com.anika.vpn.xray.ConfigBuilder
import com.anika.vpn.xray.CoreMode
import com.anika.vpn.xray.LocalNet
import com.anika.vpn.xray.Platform
import com.anika.vpn.xray.TunnelAddresses
import com.anika.vpn.xray.newProxyCredentials
import com.anika.vpn.xray.newTunnelAddresses
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withTimeoutOrNull
import java.io.File
import java.net.HttpURLConnection
import java.net.URI
import java.util.concurrent.atomic.AtomicReference
import kotlin.system.exitProcess

/**
 * Windows VPN layer (the core runs inside the app process, JNA). The core creates the wintun adapter,
 * routes, DNS and leak filters itself (ConfigBuilder); all of it dies with the process.
 * Creating the adapter needs administrator rights: without them [connect] only raises [elevationNeeded].
 *
 * With the tunnel service ([WindowsService], set up by the installer) no administrator rights are needed: the
 * service holds the adapter, routes, DNS, leak filters and the kill switch; the core in this process keeps the
 * connections to the servers and takes the tunnel's traffic on its SOCKS port ([BuildOptions.relay]). The
 * service's part lives as long as our pipe to it ([link]) is open. No service (portable copy, old install, folder
 * outside Program Files) = the old way. A registered service that does not answer is an error, never the old way
 * ([withoutService]).
 *
 * System-proxy mode ([TunnelSession.systemProxy]): no adapter and no administrator rights; the core is a
 * local proxy and [WindowsSystemProxy] points Windows at its HTTP port (old settings back at stop, exit, next start).
 *
 * The tunnel is bound to the physical adapter by name, so [watch] restarts it when the network changes and
 * checks it after sleep. While the network is away the tunnel stays up: nothing leaves the PC. The tunnel adapter
 * switched off or restarted under a running tunnel ([TunnelGuard]) is a restart too.
 */
class DesktopVpnController(dataDir: String) : VpnController {
    private val vpnDir = File(dataDir, "vpn").apply { mkdirs(); LogFile.attach(File(this, "app.log")) }
    private val _state = MutableStateFlow<ConnectionState>(ConnectionState.Disconnected)
    override val state: StateFlow<ConnectionState> = _state
    private val _elevation = MutableStateFlow(false)
    override val elevationNeeded: StateFlow<Boolean> = _elevation
    override val canElevate: Boolean by lazy { WindowsNative.canElevate() }

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    /** Core calls run one at a time, in the order they were asked. */
    private val lock = Mutex()
    private var core: AnikaCore? = null
    /** The open pipe to the tunnel service: from a start (or a kill switch call) through it until the app lets go. */
    @Volatile private var link: ServiceLink? = null

    private fun openLink(): ServiceLink? {
        link?.let { if (it.alive) return it }
        link = null
        if (!WindowsService.installed()) return null
        return WindowsService.open()?.also { link = it } ?: null.also { note("tunnel service: not available") }
    }

    /** The user wants no tunnel and no kill switch: the service is free again (and ends by itself). */
    private fun closeLink() {
        link?.close()
        link = null
    }
    /** What the user wants now; a start that is no longer wanted is skipped. */
    private val wantedNow = AtomicReference<TunnelSession?>(null)
    private var wanted: TunnelSession?
        get() = wantedNow.get()
        set(s) = wantedNow.set(s)
    /**
     * The torrent session whose tunnel ended or did not start: the kill switch filters stay on without a tunnel
     * ([closeFor], state Error.held) until [disconnect], [connect] or [resetKillSwitch]. They are the soft ones unless
     * the user has chosen strict: soft filters die with this process, so a crash or a restart of the PC never leaves
     * it without internet. [watch] puts them back when the service that holds them was restarted.
     */
    @Volatile private var held: TunnelSession? = null
    /** The network the running tunnel was started on (adapter + gateway). */
    @Volatile private var network: Uplink? = null

    /** Addresses of the server names; the pings ([DesktopPingEngine]) fill and use it too. */
    internal val names = HostMemory()

    /** Extra arguments for the restart as administrator (test switch of the launcher). */
    var relaunchArgs: List<String> = emptyList()

    /** Test runs: every state change is written to vpn\state.txt as "<pid> <admin 0|1> <STATE> <details>". */
    var writeStateFile = false
        set(on) { field = on; if (on) set(_state.value) }

    /** The app's log (Logs screen); test runs also get one line per automatic action of [watch] in vpn\watch.log. */
    private fun note(text: String) {
        AppLog.i("vpn", text)
        if (writeStateFile) runCatching { File(vpnDir, "watch.log").appendText("${System.currentTimeMillis()} $text\n") }
    }

    /** The core's log of the tunnel that is up (older part: core.1.log), masked as it is written; the Logs screen reads both. */
    private val coreLog = File(vpnDir, "core.log").also { CoreLogPipe.writer = CoreLogWriter(it) }

    /** The local HTTP port of the running core ([login] null = no login: system-proxy mode); null = no such port. */
    private class LocalProxy(val port: Int, val login: ProxyCredentials?)
    @Volatile private var localProxy: LocalProxy? = null

    /** Test runs: the next starts pin every server host to an address nobody answers on ("the server is dead"). */
    @Volatile var testDeadServer = false

    /**
     * Home "Check" button. The request goes through the core's local HTTP port; when it fails, plain TCP connects
     * bound to the physical adapter's address tell whether the PC has internet at all (they leave outside the
     * tunnel; the kill switch lets our own program through).
     */
    override suspend fun postThroughTunnel(url: String, headers: Map<String, String>, json: String): Int? = withContext(Dispatchers.IO) {
        val proxy = localProxy ?: return@withContext null
        CheckProbes.post(proxy.port, proxy.login, url, headers, json)
    }

    override suspend fun exitCountry(): String? = withContext(Dispatchers.IO) {
        val proxy = localProxy
        CheckProbes.exitCountry(proxy?.port, proxy?.login)
    }

    override suspend fun checkConnection(): CheckResult = withContext(Dispatchers.IO) {
        val proxy = localProxy
        val probe = if (proxy != null) CheckProbes.tunnel(proxy.port, proxy.login) else CheckProbes.plain()
        val result = ConnectionCheck.classify(probe) {
            // VPN mode and no adapter with a default route = no network at all. Do not probe then: a socket that
            // is not bound to an adapter "connects" inside the tunnel itself (with the
            // adapter off it would report "server not answering")
            if (wanted?.systemProxy == false && WindowsNative.uplink(TUN_NAME) == null) return@classify DirectNet.OFFLINE
            val from = physicalAddress()
            CheckProbes.direct({ Socket().apply { if (from != null) bind(InetSocketAddress(from, 0)) } })
        }
        note("check: ${ConnectionCheck.encode(result)}" + if (probe is TunnelProbe.Failed) " (${probe.reason})" else "")
        result
    }

    /** VPN-mode tunnel up: the IPv4 address of the adapter with the real default route (the one in its gateway's subnet). */
    private fun physicalAddress(): InetAddress? {
        if (network == null) return null
        val gateway = WindowsNative.uplink(TUN_NAME)?.gateway?.let { runCatching { InetAddress.getByName(it).address }.getOrNull() } ?: return null
        fun bits(a: ByteArray) = a.fold(0) { acc, b -> (acc shl 8) or (b.toInt() and 0xff) }
        for (ni in NetworkInterface.getNetworkInterfaces()) {
            if (runCatching { !ni.isUp || ni.isLoopback }.getOrDefault(true)) continue
            for (ia in ni.interfaceAddresses) {
                val a = ia.address as? Inet4Address ?: continue
                val prefix = ia.networkPrefixLength.toInt()
                if (prefix !in 1..31) continue
                val mask = -1 shl (32 - prefix)
                if (bits(a.address) and mask == bits(gateway) and mask) return a
            }
        }
        return null
    }

    /** System-proxy mode: the Windows proxy settings of before; exists only while ours are set (or after a crash). */
    private val proxyFile = File(vpnDir, "proxy-snapshot.json")
    override val canSystemProxy = true

    /**
     * Kill switch (filters in core-wrapper\killswitch_windows.go). On while the user wants a VPN-mode
     * tunnel with the setting on: engaged before the core starts, kept over restarts and server switches, removed
     * at Disconnect, Quit and when the app gives up (state Error; strict ones stay then: [giveUp]). Soft filters die
     * with the process; strict ones stay after a failure of the app. [killFile]
     * exists while strict filters may be in Windows.
     */
    private val killFile = File(vpnDir, KILL_FILE)
    private val _killLeft = MutableStateFlow(false)
    override val killSwitchLeft: StateFlow<Boolean> = _killLeft
    override val canKillSwitch = true

    /** The service does the splitting; without it (portable copy) every program uses the tunnel. */
    override val canPerApp: Boolean by lazy { WindowsService.installed() }
    override val canPickApp = true
    override suspend fun installedApps() = withContext(Dispatchers.IO) { WindowsApps.list() }
    override suspend fun appOf(id: String) = withContext(Dispatchers.IO) { WindowsApps.of(id) }
    override suspend fun appIcon(packageName: String, sizePx: Int) = withContext(Dispatchers.IO) { WindowsApps.icon(packageName, sizePx) }

    override fun dismissKillSwitchLeft() {
        _killLeft.value = false
    }

    /**
     * Strict filters that another user of this PC left on, and the service lets this user (an administrator) remove
     * them. Asked once at app start (when there is no [killFile] of our own); the dialog and Settings' Reset remove them.
     */
    private val _killOther = MutableStateFlow(false)
    override val killSwitchOther: StateFlow<Boolean> = _killOther

    override fun dismissKillSwitchOther() {
        _killOther.value = false
    }

    /** "ks-other" of the service (call under [lock]); -1 = unknown. Lets the service go again when no tunnel is wanted. */
    private fun otherStrict(): Int {
        if (!WindowsService.installed()) return -1
        val state = openLink()?.killSwitchOther() ?: -1
        if (wanted == null && held == null) closeLink()
        return state
    }

    /**
     * The tunnel's own addresses where this process makes the adapter (no tunnel service). One choice for the life of the
     * process: soft kill switch filters are not renewed while they are on, and they must name the adapter's addresses.
     */
    private val addresses by lazy {
        newTunnelAddresses(runCatching {
            NetworkInterface.getNetworkInterfaces().asSequence().flatMap { it.interfaceAddresses }
                .map { LocalNet(it.address, it.networkPrefixLength.toInt()) }.toList()
        }.getOrDefault(emptyList()))
    }

    /** Sets the filters the session asks for (call under [lock]); throws with the error text. */
    private fun applyKillSwitch(c: AnikaCore, session: TunnelSession) {
        val mode = if (session.systemProxy) "" else session.killSwitch
        if (mode.isEmpty()) {
            // not fatal: a left-over strict block lets this app through, and the user has Reset
            releaseKillSwitch()?.let { note("kill switch not removed: $it") }
            return
        }
        val strict = mode == "strict"
        if (strict) killFile.writeText(mode)
        val service = link?.takeIf { it.alive }
        val error = if (service != null) service.killSwitchOn(strict)
        else c.take(c.AnikaKillSwitchOn(if (strict) 1 else 0, utf8z("${addresses.v4}/${TunnelAddresses.PREFIX4}"), utf8z("${addresses.v6}/${TunnelAddresses.PREFIX6}")))
        if (error != null) {
            if ((service?.killSwitchState() ?: c.AnikaKillSwitchState()).let { it >= 0 && it and 2 == 0 }) killFile.delete()
            throw IllegalStateException(error)
        }
        if (!strict) killFile.delete()
        _killLeft.value = false
        note("kill switch $mode")
    }

    /**
     * Removes the filters of both modes (call under [lock]). null = gone, else the error text. [others]: also strict
     * filters another user left (Reset button; the service decides whether this user may).
     */
    private fun releaseKillSwitch(others: Boolean = false): String? {
        // through the service when we hold its pipe, or when strict filters may be left and the service is there
        val service = link?.takeIf { it.alive } ?: if (killFile.exists() || others) openLink() else null
        val error = if (service != null) service.killSwitchOff() else {
            if (WindowsService.installed() && !WindowsNative.isAdmin()) {
                // nothing of ours is on: no pipe = no soft filters, no marker = no strict ones
                if (!killFile.exists() && !others) return null
                return "the tunnel service is not available"
            }
            val c = core ?: if (!killFile.exists() && !others) return null else
                runCatching { WindowsNative.loadCore().also { core = it } }.getOrElse { return it.message ?: it.toString() }
            c.take(c.AnikaKillSwitchOff())
        }
        if (error == null) {
            if (killFile.delete()) note("kill switch off")
            _killLeft.value = false
            if (others && _killOther.value) {
                _killOther.value = false
                note("kill switch strict of another user removed")
            }
        }
        return error
    }

    /**
     * The app gave up on a wanted tunnel (call under [lock]): the kill switch goes, so the PC does not stay without
     * internet, and the service is let go. A strict one stays, also when the first Connect failed:
     * strict means nothing goes outside the tunnel, so its filters block until this user (the dialog's button, Reset,
     * the setting, Connect, Disconnect) or an administrator removes them. The dialog "Internet is blocked"
     * ([killSwitchLeft]) says so.
     */
    private fun giveUp(session: TunnelSession) {
        val otherUser = link?.otherUser == true
        if (ServiceProtocol.keepStrict(session.killSwitch, session.systemProxy, killFile.exists())) {
            _killLeft.value = true
            note(if (otherUser) "kill switch strict kept: another user is logged on at this PC" else "kill switch strict kept: no tunnel")
        } else releaseKillSwitch()?.let { note("kill switch not removed: $it") }
        closeLink()
    }

    /** The torrent [session] has no tunnel: closes the internet for everything but this app (call under [lock]). false = it cannot. */
    private fun closeFor(session: TunnelSession): Boolean {
        if (!session.torrents || session.systemProxy) return false
        if (openLink() == null && !WindowsNative.isAdmin()) return false
        return runCatching {
            val c = core ?: WindowsNative.loadCore().also { core = it }
            applyKillSwitch(c, if (session.killSwitch.isEmpty()) session.copy(killSwitch = "soft") else session)
        }.onFailure { note("torrents: the internet could not be closed: ${it.message}") }.isSuccess
    }

    /**
     * The strict filters of [session] are on (call under [lock]). A start can fail before it sets them (no network, the
     * server's name not found): they come now. When they cannot, [giveUp] sees no marker and says nothing.
     */
    private fun closeStrict(session: TunnelSession) {
        if (session.killSwitch != "strict" || session.systemProxy) return
        val service = openLink()
        if (service == null && !WindowsNative.isAdmin()) return
        runCatching {
            val c = core ?: WindowsNative.loadCore().also { core = it }
            val state = service?.killSwitchState() ?: c.AnikaKillSwitchState()
            if (state >= 0 && state and 2 != 0 && killFile.exists()) return // on already
            applyKillSwitch(c, session)
        }.onFailure { note("strict kill switch: the internet could not be closed: ${it.message}") }
    }

    /**
     * The end of a wanted tunnel with an error (call under [lock], [wanted] already null). A torrent session: the
     * internet stays closed until the user turns the VPN off. Any other: [giveUp].
     */
    private fun fail(session: TunnelSession, error: String) {
        if (closeFor(session)) {
            held = session
            note("torrents: no tunnel, the internet stays closed until the VPN is turned off")
            set(ConnectionState.Error(error, held = true))
        } else {
            held = null
            closeStrict(session)
            giveUp(session)
            set(ConnectionState.Error(error))
        }
    }

    /** The filters of [held] are really on (from [watch]); they went with a stopped service: on again, else say the truth. */
    private suspend fun keepHeld(session: TunnelSession) = lock.withLock {
        if (held !== session) return@withLock
        val service = link?.takeIf { it.alive }
        val state = service?.killSwitchState() ?: if (WindowsService.installed()) -1 else core?.AnikaKillSwitchState() ?: -1
        if (state > 0) return@withLock
        note("torrents: the internet block is gone, closing again")
        repeat(HOLD_TRIES) {
            if (held !== session || closeFor(session)) return@withLock
            delay(RETRY_MS)
        }
        val message = (_state.value as? ConnectionState.Error)?.message ?: return@withLock
        held = null
        giveUp(session)
        set(ConnectionState.Error(message))
    }

    /** The Reset button. Without administrator rights Windows asks once (the app runs itself elevated for it). */
    override suspend fun resetKillSwitch(): Boolean = removeKillSwitch(others = true)

    /** The user left the strict setting with no tunnel up: a block that stayed goes too, but not another user's. */
    override suspend fun leaveStrict() {
        removeKillSwitch(others = false)
    }

    private suspend fun removeKillSwitch(others: Boolean): Boolean = withContext(Dispatchers.IO) {
        if (!others) {
            val stays = lock.withLock {
                // a closed torrent session stays closed until the VPN is turned off, now with soft filters
                held?.copy(killSwitch = "")?.let { held = it; closeFor(it) }
                held != null || wanted != null // a new connect sets its own filters
            }
            if (stays) return@withContext true
        }
        // the Reset in Settings also takes strict filters another user left, when the service lets this user
        if (WindowsNative.isAdmin() || WindowsService.installed()) {
            val done = lock.withLock {
                (releaseKillSwitch(others) == null).also {
                    if (it && held != null) { // the user opens the internet
                        held = null
                        if (wanted == null) set(ConnectionState.Disconnected)
                    }
                    if (wanted == null && held == null) closeLink()
                }
            }
            if (done || WindowsNative.isAdmin()) return@withContext done
        }
        // Windows' question only when there is something to remove: our marker, or strict filters of another user
        val theirs = others && WindowsService.installed() && ServiceProtocol.otherStrictThere(lock.withLock { otherStrict() })
        if (!killFile.exists() && !theirs) return@withContext false
        if (!WindowsNative.relaunchElevated(listOf(ARG_KILL_RESET, killFile.absolutePath), vpnDir)) return@withContext false
        withTimeoutOrNull(20_000) {
            while (killFile.exists() || (theirs && ServiceProtocol.otherStrictThere(lock.withLock { otherStrict() }))) delay(1000)
        }
        val gone = !killFile.exists() && !(theirs && ServiceProtocol.otherStrictThere(lock.withLock { otherStrict() }))
        gone.also { if (it) { _killLeft.value = false; _killOther.value = false } }
    }

    init {
        // a failure of the app left the strict kill switch on: tell the user (unless a connect is on its way)
        if (killFile.exists()) scope.launch {
            delay(1500)
            lock.withLock {
                val service = openLink()
                val state = service?.killSwitchState()
                    ?: runCatching { (core ?: WindowsNative.loadCore().also { core = it }).AnikaKillSwitchState() }.getOrDefault(-1)
                if (wanted == null && held == null) closeLink()
                if (state >= 0 && state and 2 == 0) killFile.delete() else if (wanted == null && held == null) {
                    _killLeft.value = true
                    note("kill switch left by a failed run")
                }
            }
        } else if (WindowsService.installed()) scope.launch {
            // no strict filters of ours: another user of this PC may have left theirs (no internet for anybody)
            delay(1500)
            lock.withLock {
                if (wanted == null && held == null && ServiceProtocol.otherStrictRemovable(otherStrict())) {
                    _killOther.value = true
                    note("kill switch strict of another user found")
                }
            }
        }
        // a crash in system-proxy mode left Windows pointing at a dead port: put the old settings back
        runCatching { WindowsSystemProxy.restore(proxyFile) }
        // every exit path (Quit, restart as administrator, exitProcess anywhere)
        Runtime.getRuntime().addShutdownHook(Thread { runCatching { WindowsSystemProxy.restore(proxyFile) } })
        scope.launch { watch() }
        scope.launch { measure() }
    }

    private val _traffic = MutableStateFlow<Traffic?>(null)
    override val traffic: StateFlow<Traffic?> = _traffic

    /** Reads the core's counters once a second while a tunnel is up (the wrapper call never waits for a start / stop). */
    private suspend fun measure() {
        val meter = TrafficMeter()
        var since = 0L
        while (true) {
            delay(TRAFFIC_MS)
            val s = _state.value as? ConnectionState.Connected
            val c = core
            if (s == null || c == null) {
                if (_traffic.value != null && writeStateFile) File(vpnDir, TRAFFIC_FILE).delete()
                _traffic.value = null
                continue
            }
            if (s.sinceEpochMs != since) { // another tunnel: its numbers start from 0
                since = s.sinceEpochMs
                meter.reset()
            }
            countAllowances(c)
            val text = runCatching { c.take(c.AnikaTraffic()) }.getOrNull() ?: continue
            val t = meter.sample(text, System.nanoTime() / 1_000_000) ?: continue
            _traffic.value = t
            // test runs: what Home shows, as "<up> <down> <up speed> <down speed>"
            if (writeStateFile) runCatching { File(vpnDir, TRAFFIC_FILE).writeText("${t.up} ${t.down} ${t.upSpeed} ${t.downSpeed}") }
        }
    }

    /** The allowance records: the same folder the app's own part reads and writes (its files, one writer each). */
    private val allowanceFiles = DirTrialFiles(vpnDir)
    /** Guards [allowance]: a meter never reads the counters of the next core, nor writes after the next meter began. */
    private val allowanceLock = Any()
    /** Counts the traffic allowances of the running core; null = no core, or nothing to count in its row. */
    private var allowance: AllowanceMeter? = null

    /** Once a second while connected (from [measure]). An allowance ran out: the tunnel leaves its row ([leaveRow]). */
    private fun countAllowances(c: AnikaCore) {
        synchronized(allowanceLock) {
            val m = allowance ?: return
            val key = runCatching { m.sample(c.outboundLines()) }.getOrNull() ?: return
            // asked again every second until the row is left; [leaveRow] does it once
            scope.launch { leaveRow(m, key) }
        }
    }

    private fun AnikaCore.outboundLines(): String = runCatching { take(AnikaTrafficByOutbound()) }.getOrNull().orEmpty()

    /** The core is about to stop: its last bytes are counted and the count is written. */
    private fun endAllowances(c: AnikaCore) = synchronized(allowanceLock) {
        val m = allowance ?: return@synchronized
        allowance = null
        runCatching { m.sample(c.outboundLines()) } // a key now means nothing: the next start sees the block itself
        m.flush()
    }

    /**
     * The allowance [key] of the running row is used up. A way out is prepared ([TunnelSession.moved]): a switch to it
     * with the kill switch kept on; it is done as an automatic restart, because nobody may be at the window (no network:
     * it waits; all tries fail: a strict kill switch stays). None: a stop with the reason as the state ([fail]: a
     * strict kill switch stays here too, and a torrent session keeps the internet closed).
     */
    private suspend fun leaveRow(m: AllowanceMeter, key: String) {
        val next = lock.withLock {
            val session = wanted ?: return
            // left already, or the user chose something else meanwhile
            if (_state.value !is ConnectionState.Connected || synchronized(allowanceLock) { allowance !== m }) return
            val next = session.moved()
            if (!wantedNow.compareAndSet(session, next)) return
            m.moved(key, session.serverName, next?.serverName.orEmpty())
            if (next != null) {
                note("traffic allowance used up: moving to another row")
                set(ConnectionState.Connecting)
                return@withLock next
            }
            note("traffic allowance used up: no open row, stopping")
            set(ConnectionState.Disconnecting)
            closeFor(session) // before the tunnel goes: no gap
            stopCore()
            // not the user's stop: a strict kill switch stays (nothing goes outside the tunnel), a soft one goes
            // unless it is a torrent session
            if (wanted == null && !leaving) fail(session, Allowance.ENDED_ERROR)
            null
        } ?: return
        restart(next, "traffic allowance used up")
    }

    private fun set(s: ConnectionState) {
        val changed = _state.value != s
        _state.value = s
        val text = when (s) {
            is ConnectionState.Connected -> "CONNECTED ${s.serverName}"
            is ConnectionState.Error -> "ERROR ${s.message}"
            ConnectionState.Connecting -> "CONNECTING"
            ConnectionState.Disconnecting -> "DISCONNECTING"
            ConnectionState.Disconnected -> if (_elevation.value) "ELEVATION_NEEDED" else "DISCONNECTED"
        }
        if (changed) if (s is ConnectionState.Error) AppLog.e("vpn", text) else AppLog.i("vpn", "$text mode=${if (wanted?.systemProxy == true) "proxy" else "vpn"}")
        if (!writeStateFile) return
        runCatching {
            File(vpnDir, "state.txt").writeText("${ProcessHandle.current().pid()} ${if (WindowsNative.isAdmin()) 1 else 0} $text")
        }
    }

    override fun connect(session: TunnelSession) {
        if (!session.systemProxy && !WindowsNative.isAdmin() && !WindowsService.installed()) {
            // a system-proxy tunnel may be up (the user switched the mode to VPN): it goes first
            wanted = null
            scope.launch { lock.withLock { stopCore() } }
            _elevation.value = true
            set(ConnectionState.Disconnected)
            return
        }
        _elevation.value = false // a question left open by an earlier Connect in VPN mode
        _killLeft.value = false
        _killOther.value = false
        held = null // its filters stay until the new tunnel is up or has none
        leaving = false
        val live = wanted
        if (live != null && live != session && _state.value is ConnectionState.Connected && live.copy(killSwitch = session.killSwitch) == session) {
            // only the kill switch setting changed: no restart of the tunnel
            wanted = session
            scope.launch {
                lock.withLock {
                    if (wanted !== session) return@withLock
                    val error = runCatching { core?.let { applyKillSwitch(it, session) } }.exceptionOrNull() ?: return@withLock
                    wanted = null
                    stopCore()
                    fail(session, error.message ?: error.toString())
                }
            }
            return
        }
        wanted = session
        set(ConnectionState.Connecting)
        scope.launch {
            lock.withLock {
                if (wanted !== session) return@withLock
                val error = start(session) ?: return@withLock
                if (wanted === session) {
                    wanted = null
                    if (error == NEEDS_ADMIN) {
                        // no tunnel service on this PC: the old way (Windows' question)
                        giveUp(session)
                        _elevation.value = true
                        set(ConnectionState.Disconnected)
                    } else fail(session, error) // the PC must not stay without internet (strict or torrents may: see there)
                }
            }
        }
    }

    /** A start nobody watches (autostart at logon): waits for a network instead of failing. */
    fun autoConnect(session: TunnelSession) {
        if (!session.systemProxy && !WindowsNative.isAdmin() && !WindowsService.installed()) return connect(session)
        held = null
        leaving = false
        wanted = session
        set(ConnectionState.Connecting)
        scope.launch { restart(session, "autostart") }
    }

    /** The setting is on when this user's Run entry or a logon task of an older version exists (packaged app only). */
    override val canAutostart = WindowsNative.launcher() != null
    private val task = WindowsNative.taskName(AppInfo.NAME, WindowsNative.userId())

    fun autostartOn(): Boolean = WindowsNative.runEntryExists(AppInfo.NAME) || WindowsNative.taskExists(task)

    /**
     * The app starts at logon as any program does (this user's "Run" list): no rights needed, never elevated (without
     * the service, Connect then asks as usual). Older versions made a logon task with the highest rights, which ran
     * the app as administrator without a question; the installer turns such tasks to normal rights, and switching
     * off removes one (needs administrator rights: Windows asks).
     */
    override suspend fun setAutostart(on: Boolean): Boolean = withContext(Dispatchers.IO) {
        val exe = WindowsNative.launcher() ?: return@withContext false
        WindowsNative.setRunEntry(AppInfo.NAME, if (on) "\"$exe\" $ARG_AUTOSTART" else null)
        if (!on && WindowsNative.taskExists(task)) {
            if (WindowsNative.isAdmin()) WindowsNative.removeTask(task)
            else if (WindowsNative.relaunchElevated(listOf(ARG_AUTOSTART_SETUP, "remove", WindowsNative.userId()), vpnDir))
                withTimeoutOrNull(20_000) { while (WindowsNative.taskExists(task)) delay(300) }
        }
        autostartOn() == on
    }

    /** The user's stop came while a stop of our own was on its way ([leaveRow], [hold]): theirs wins. */
    @Volatile private var leaving = false

    override fun hold(session: TunnelSession, reason: String) {
        wanted = null
        leaving = false
        set(ConnectionState.Disconnecting)
        scope.launch {
            lock.withLock {
                if (wanted != null || leaving) return@withLock
                closeFor(session) // before the tunnel goes: no gap
                stopCore()
                if (wanted == null && !leaving) fail(session, reason)
            }
        }
    }

    override fun disconnect() {
        wanted = null
        held = null
        leaving = true
        set(ConnectionState.Disconnecting)
        scope.launch {
            lock.withLock {
                stopCore()
                if (wanted == null) {
                    held = null
                    releaseKillSwitch()?.let { note("kill switch not removed: $it") }
                    closeLink()
                    set(ConnectionState.Disconnected)
                }
            }
        }
    }

    override val canHold: Boolean
        get() = wanted?.systemProxy == false && (link?.alive == true || WindowsNative.isAdmin())

    override fun disconnectHeld() {
        val session = wanted
        wanted = null
        held = null
        leaving = false
        set(ConnectionState.Disconnecting)
        scope.launch {
            lock.withLock {
                val c = core
                // the user's own kill switch is on already and simply stays
                if (c != null && session != null && session.killSwitch.isEmpty()) {
                    runCatching { applyKillSwitch(c, session.copy(killSwitch = "soft")) }.onFailure { note("torrents: ${it.message}") }
                }
                stopCore()
                if (wanted == null) set(ConnectionState.Disconnected)
            }
        }
    }

    /** Clean stop before the app exits. A killed process needs none: the core's objects die with it. */
    fun shutdown() {
        wanted = null
        held = null
        leaving = true
        runBlocking { withTimeoutOrNull(8000) { lock.withLock { stopCore(); releaseKillSwitch(); closeLink() } } }
    }

    /** A tunnel is up or on its way (the user wants one), or a torrent server keeps the internet closed without one. */
    fun tunnelWanted(): Boolean = wanted != null || held != null

    /**
     * Stop for a one-click update with the tunnel on: the next start connects again (update.UpdateHandover). A strict
     * kill switch stays on meanwhile (its filters live in Windows, [killFile] stays), so nothing leaves outside the
     * tunnel while Setup runs; when Setup fails, the next start of the app connects or shows "Internet is blocked".
     * A soft one goes with the tunnel, as at any stop.
     */
    fun shutdownForUpdate() {
        val strict = (wanted ?: held)?.let { !it.systemProxy && it.killSwitch == "strict" } == true && killFile.exists()
        wanted = null
        held = null
        leaving = true
        runBlocking {
            withTimeoutOrNull(8000) {
                lock.withLock {
                    stopCore()
                    if (strict) note("kill switch strict kept: update") else releaseKillSwitch()
                    closeLink()
                }
            }
        }
    }

    override fun dismissElevation() {
        _elevation.value = false
        set(_state.value)
    }

    override fun confirmElevation() {
        _elevation.value = false
        if (WindowsService.installed()) {
            // a question left from before the service came: with the service never as administrator
            set(ConnectionState.Error(SERVICE_DOWN))
            return
        }
        scope.launch {
            // returns when the user has answered the Windows prompt
            if (WindowsNative.relaunchElevated(listOf(ARG_CONNECT) + relaunchArgs, vpnDir)) exitProcess(0)
            set(ConnectionState.Error("administrator rights were not given"))
        }
    }

    /** The person's choice of programs; null = every program uses the tunnel. */
    private fun programs(session: TunnelSession) =
        if (session.systemProxy || session.perApp.isEmpty() || session.apps.isEmpty()) null
        else ServiceProtocol.Programs(session.perApp, session.apps)

    /**
     * "Only the chosen": from here until the service is let go ([closeLink]) the chosen programs reach the internet only
     * through the tunnel, also while it starts or restarts. Throws when that cannot be had: then no tunnel either.
     */
    private fun closePrograms(session: TunnelSession) {
        val chosen = programs(session)?.takeIf { it.mode == "proxy" }
        if (chosen == null) {
            // no start of the service follows here, which would take an earlier barrier away
            if (session.systemProxy) link?.takeIf { it.alive && it.canPrograms }?.barrier(null)
            return
        }
        val service = openLink()?.takeIf { it.canPrograms } ?: return // everything goes through the tunnel then
        service.barrier(chosen)?.let { throw IllegalStateException("tunnel service: $it") }
    }

    /**
     * The network itself has IPv6. The tunnel gives every program an IPv6 address; one that goes around the tunnel would
     * then prefer addresses it cannot reach. Asks only the routing table, nothing is sent. Call with no tunnel up.
     */
    private fun networkIpv6(): Boolean = runCatching {
        java.net.DatagramSocket().use { s ->
            s.connect(InetSocketAddress(InetAddress.getByName("2001:4860:4860::8888"), 53))
            (s.localAddress as? java.net.Inet6Address)?.address?.let { it[0].toInt() and 0xe0 == 0x20 } == true
        }
    }.getOrDefault(false)

    /**
     * The addresses of the row's server names (call with no tunnel up). VPN mode never starts without one: the core
     * would ask Windows for the server's name, Windows asks through the tunnel, and the tunnel needs that very name.
     * It would look connected and carry nothing. One found name is enough: the others then resolve through its server.
     */
    private suspend fun serverAddresses(session: TunnelSession, hosts: Set<String>): Map<String, List<String>> {
        val needed = !session.systemProxy && ConfigBuilder.needsNames(session.rowConfig)
        val t0 = System.nanoTime()
        val found = if (needed) names.forStart(hosts) { wanted === session } else names.resolve(hosts, tunnelUp = false)
        val ms = (System.nanoTime() - t0) / 1_000_000
        if (found.size < hosts.size || ms > SLOW_NAMES_MS) note("server names: ${found.size} of ${hosts.size} found, $ms ms")
        if (needed && found.isEmpty() && wanted === session) throw IllegalStateException(NO_ADDRESS)
        return found
    }

    /** Starts the tunnel (call under [lock]). null = up and the state says so; else the error text, core stopped. */
    private suspend fun start(session: TunnelSession): String? {
        try {
            val c = core ?: WindowsNative.loadCore().also { core = it }
            // a torrent row without the user's kill switch: a soft one of our own closes the gap between two tunnels,
            // and stays when this start fails ([fail])
            val gap = session.torrents && !session.systemProxy && session.killSwitch.isEmpty()
            val guarded = if (gap) session.copy(killSwitch = "soft") else session
            closeFor(session)
            closePrograms(session)
            stopCore() // server switch: the old tunnel goes first, so the names below resolve on the real network
            val adapter = physicalAdapter() ?: throw IllegalStateException(NO_NETWORK)
            if (!session.systemProxy && adapter.vpn) throw IllegalStateException("another VPN is on (${adapter.name}): turn it off first")
            val service = if (session.systemProxy) null else openLink()
            if (!session.systemProxy && service == null) withoutService(WindowsService.installed(), WindowsNative.isAdmin())?.let { throw IllegalStateException(it) }
            val hosts = ConfigBuilder.serverHosts(session.rowConfig)
            val pinned = if (testDeadServer) hosts.associateWith { listOf(DEAD_ADDRESS) } else serverAddresses(session, hosts)
            if (wanted !== session) return "cancelled"
            if (testDeadServer) note("dead test: ${hosts.size} server names pinned (a row with plain addresses stays alive)")
            CoreLogPipe.writer?.rotate() // the log of the tunnel before stays as core.1.log
            val programs = programs(session)?.takeIf { service?.canPrograms == true }
            val base = session.buildOptions(Platform.WINDOWS, pinned, newProxyCredentials(), logFile = null) // the core logs to our pipe (CoreLogPipe)
                .let { if (programs != null && it.ipv6 && !networkIpv6()) it.copy(ipv6 = false) else it }
            // system proxy: no adapter, so nothing to bind to; ports that are free now (another client may hold ours).
            // VPN mode: any free ports, the usual ones of a proxy would name us
            val options = if (session.systemProxy) base.copy(
                mode = CoreMode.PROXY, httpAuth = false,
                httpPort = WindowsSystemProxy.freePort(base.httpPort), socksPort = WindowsSystemProxy.freePort(base.socksPort),
            ) else WindowsSystemProxy.anyPorts().let { (socks, http) ->
                base.copy(outboundInterface = adapter.name, relay = service != null, addresses = addresses, socksPort = socks, httpPort = http)
            }
            val config = ConfigBuilder.build(session.rowConfig, options)
            if (wanted !== session) return "cancelled"
            // before the core; already on at a restart or server switch
            if (gap) runCatching { applyKillSwitch(c, guarded) }.onFailure { note("torrents: ${it.message}") } else applyKillSwitch(c, session)
            c.take(c.AnikaStart(utf8z(config)))?.let { throw IllegalStateException(it) }
            val counting = AllowanceMeter.of(allowanceFiles, session) { System.currentTimeMillis() / 1000 }
            synchronized(allowanceLock) { allowance = counting }
            // our core listens: now the service puts the tunnel adapter in front of it
            service?.start(options.socksPort, options.credentials!!, options.mtu, adapter.name, options.ipv6, options.wfpBlockLeak, programs)
                ?.let { throw IllegalStateException("tunnel service: $it") }
            if (service != null) note("tunnel through the service" + (programs?.let { ", programs: ${it.mode} ${it.list.size}" } ?: ""))
            if (session.systemProxy) {
                WindowsSystemProxy.apply("127.0.0.1:${options.httpPort}", proxyFile)?.let { throw IllegalStateException(it) }
            }
            network = if (session.systemProxy) null else WindowsNative.uplink(TUN_NAME)
            localProxy = if (session.localProxy || session.systemProxy || service != null) LocalProxy(options.httpPort, options.credentials.takeIf { options.httpAuth }) else null
            if (gap) releaseKillSwitch()?.let { note("kill switch not removed: $it") } // the tunnel is up
            if (wanted === session) set(ConnectionState.Connected(session.serverName, System.currentTimeMillis()))
            return null
        } catch (e: Throwable) {
            stopCore()
            return e.message ?: e.toString()
        }
    }

    private fun stopCore() {
        // first: Windows must not point at a port nobody listens on
        runCatching { WindowsSystemProxy.restore(proxyFile) }
        localProxy = null
        // the adapter first: nothing may enter a tunnel whose other end is going away
        link?.takeIf { it.alive }?.let { runCatching { it.stop() } }
        val c = core ?: return
        endAllowances(c)
        runCatching { if (c.AnikaIsRunning() != 0) c.take(c.AnikaStop()) }
    }

    /**
     * Pings: with a VPN-mode tunnel up, the physical adapter the ping worker binds its sockets to (so they
     * leave outside the tunnel, as the core's own); null = no tunnel adapter now (nothing to avoid).
     */
    fun pingInterface(): String? = if (network != null && core?.AnikaIsRunning() == 1) WindowsNative.uplink(TUN_NAME)?.name else null

    /** The adapter with the route to the internet. Right after a stop our own adapter can still be the answer: wait. */
    private suspend fun physicalAdapter(): Uplink? {
        repeat(20) {
            val best = WindowsNative.bestAdapter()
            if (!ownTunnel(best?.name)) return best
            delay(100)
        }
        return null
    }

    /**
     * Keeps a wanted tunnel alive. Another adapter got the default route -> restart with its name. The same
     * adapter came back (other gateway, network was away) or the PC woke up -> the core usually recovers by
     * itself: check a request through the tunnel, restart only when it fails. The core stopped by itself -> restart.
     * The tunnel adapter lost its routes (switched off in "Network connections", Restart-NetAdapter) -> restart: the
     * stop removes the adapter, the start makes a new one; when that fails [RESTART_TRIES] times the state is Error.
     */
    private suspend fun watch() {
        var away = false
        val guard = TunnelGuard()
        var since = 0L
        var tick = System.currentTimeMillis()
        var heldTicks = 0
        while (true) {
            watchLink()
            val woke = System.currentTimeMillis() - tick > WAKE_GAP_MS // the loop stood still: the PC slept
            val session = wanted
            val connected = _state.value as? ConnectionState.Connected
            if (session == null || connected == null) {
                // a dead link to the service = its filters are gone: at once, else a look now and then
                held?.let { s ->
                    if (_state.value.keepsClosed && (link?.alive == false || ++heldTicks % HOLD_CHECK_TICKS == 0)) runCatching { keepHeld(s) }
                    runCatching { heldNetwork(s) }
                }
                away = false
                guard.reset()
                tick = System.currentTimeMillis()
                continue
            }
            if (connected.sinceEpochMs != since) { // another tunnel: another adapter
                since = connected.sinceEpochMs
                guard.reset()
            }
            runCatching {
                val was = network
                val up = WindowsNative.uplink(TUN_NAME)
                val adapterOff = !session.systemProxy && guard.gone(WindowsNative.tunnelRoutes { ownTunnel(it) })
                when {
                    core?.AnikaIsRunning() == 0 -> restart(session, "the core stopped")
                    !session.systemProxy && link?.running() == false -> restart(session, "the tunnel service stopped")
                    session.systemProxy -> {} // not bound to an adapter: the core follows the network by itself
                    adapterOff -> restart(session, "the tunnel adapter is off")
                    up == null -> if (!away) {
                        away = true
                        note("network away")
                    }
                    was != null && up.name != was.name -> restart(session, "adapter ${was.name} -> ${up.name}")
                    up != was || away || woke -> {
                        val why = if (woke) "wake" else if (away) "network back" else "gateway changed"
                        note("$why: checking")
                        if (works()) {
                            network = up
                            note("$why: tunnel works")
                        } else {
                            restart(session, "$why: tunnel dead")
                        }
                    }
                }
                if (up != null) away = false
            }
            tick = System.currentTimeMillis() // a check or restart took time: that is not a sleep
        }
    }

    /**
     * The pause between two looks of [watch]. While a torrent session is up or keeps the internet closed, the service
     * is asked all the time and the pause ends as soon as it is gone: its filters and its tunnel went with it, and
     * until it runs again and closes them, programs go out directly.
     */
    private suspend fun watchLink() {
        val service = link
        if (service == null || (held ?: wanted)?.torrents != true) return delay(WATCH_MS)
        waitWhile(WATCH_MS, LINK_MS) { service.ping() || link !== service }
    }

    /** The reason of a closed internet follows the network: no "no network" when there is one. */
    private suspend fun heldNetwork(session: TunnelSession) = lock.withLock {
        if (held !== session) return@withLock
        set(ConnectionErrors.onNetwork(_state.value, WindowsNative.uplink(TUN_NAME) != null) ?: return@withLock)
    }

    /** Automatic restart: waits for a network as long as the user wants the tunnel; gives up when the core refuses. */
    private suspend fun restart(session: TunnelSession, why: String) {
        if (wanted !== session) return
        note("restart: $why")
        set(ConnectionState.Connecting)
        var refused = 0
        while (wanted === session) {
            val error = lock.withLock { if (wanted === session) start(session) else null }
            if (error == null) {
                note("restart done")
                return
            }
            note("restart failed: $error")
            if (error != NO_NETWORK && WindowsNative.uplink(TUN_NAME) != null && ++refused >= RESTART_TRIES) {
                lock.withLock { if (wantedNow.compareAndSet(session, null)) fail(session, error) }
                return
            }
            delay(RETRY_MS)
        }
    }

    /** One small request from this process: it goes through the tunnel like any other app's traffic. */
    private suspend fun works(): Boolean {
        repeat(4) {
            val failure = runCatching {
                val c = URI(PROBE_URL).toURL().openConnection() as HttpURLConnection
                c.connectTimeout = 4000
                c.readTimeout = 4000
                c.useCaches = false
                c.instanceFollowRedirects = false
                try {
                    c.responseCode // any answer came back through a node
                } finally {
                    c.disconnect()
                }
            }.exceptionOrNull() ?: return true
            note("probe failed: $failure")
            delay(1000)
        }
        return false
    }

    companion object {
        /** Launcher argument after the restart as administrator: connect to the remembered server at once. */
        const val ARG_CONNECT = "--elevated-connect"

        /**
         * Call first in main. false = the app is already running and now shows its window: exit. true = this is
         * the only instance; [onSecondStart] runs on every later start of the app.
         */
        fun singleInstance(name: String, args: Array<String>, onSecondStart: (List<String>) -> Unit): Boolean =
            WindowsNative.singleInstance(name, waitForOld = ARG_CONNECT in args, args.toList(), onSecondStart)

        /** Launcher argument of the autostart at logon (Run entry): start hidden in the tray and connect. */
        const val ARG_AUTOSTART = "--autostart"

        /** Launcher arguments "<this> remove <DOMAIN\user>": the elevated helper run of [setAutostart] (old task). */
        const val ARG_AUTOSTART_SETUP = "--configure-autostart"

        /** Call before [singleInstance]. null = a normal start; else the helper run is done: exit with this code. */
        fun autostartSetup(args: Array<String>): Int? {
            val i = args.indexOf(ARG_AUTOSTART_SETUP)
            if (i < 0) return null
            if (args.getOrNull(i + 1) != "remove") return 2
            val user = args.getOrNull(i + 2) ?: return 2
            return if (WindowsNative.removeTask(WindowsNative.taskName(AppInfo.NAME, user)) == null) 0 else 1
        }

        /** Launcher arguments "<this> <marker file>": the elevated helper run of [resetKillSwitch]. */
        const val ARG_KILL_RESET = "--reset-killswitch"
        private const val KILL_FILE = "killswitch"

        /** Call before [singleInstance]. null = a normal start; else the helper run is done: exit with this code. */
        fun killSwitchReset(args: Array<String>): Int? {
            val i = args.indexOf(ARG_KILL_RESET)
            if (i < 0) return null
            val error = runCatching { WindowsNative.loadCore().let { it.take(it.AnikaKillSwitchOff()) } }.getOrElse { it.toString() }
            if (error != null) return 1
            args.getOrNull(i + 1)?.let(::File)?.takeIf { it.name == KILL_FILE }?.delete()
            return 0
        }

        /** Launcher argument of the installer: the running app quits cleanly (as Quit in the tray menu). */
        const val ARG_QUIT = "--quit"

        /**
         * Launcher argument of the uninstaller (runs elevated through anika-admin.exe, AnikaVPN.iss): removes what the app leaves in Windows:
         * kill switch filters (both modes) and the block of WSL that goes with them, the logon tasks of every user, this
         * account's system proxy (only when it is still ours) and the marker files. This account is the administrator
         * whose password was given; the person at the PC gets [UninstallUser]. Call before [singleInstance]. null = a normal start; else exit code
         * (0 = all done, 1 = something stayed; the uninstaller goes on anyway).
         */
        const val ARG_UNINSTALL = "--uninstall-cleanup"

        fun uninstallCleanup(args: Array<String>): Int? {
            if (ARG_UNINSTALL !in args) return null
            var failed = false
            val filters = runCatching { WindowsNative.loadCore().let { it.take(it.AnikaUninstallCleanup(utf8z(AppInfo.NAME))) } }.getOrElse { it.toString() }
            if (filters != null) failed = true
            for (task in WindowsNative.tasks("${AppInfo.NAME} Autostart-")) if (WindowsNative.removeTask(task) != null) failed = true
            val vpnDir = File(System.getenv("APPDATA") ?: System.getProperty("user.home"), "${AppInfo.NAME}\\vpn")
            runCatching { WindowsSystemProxy.restore(File(vpnDir, "proxy-snapshot.json")) }.onFailure { failed = true }
            runCatching { WindowsNative.setRunEntry(AppInfo.NAME, null) }
            if (filters == null) File(vpnDir, KILL_FILE).delete()
            return if (failed) 1 else 0
        }

        /** Waits [total] ms, looking every [step] ms; false = [alive] said no and the wait ended early. */
        internal suspend fun waitWhile(total: Long, step: Long, alive: () -> Boolean): Boolean {
            var left = total
            while (left > 0) {
                delay(minOf(step, left))
                left -= step
                if (!alive()) return false
            }
            return true
        }

        /** Links <scheme>:// open this app (packaged app only). */
        fun registerScheme() {
            WindowsNative.launcher()?.let { runCatching { WindowsNative.registerScheme(AppInfo.SCHEME, AppInfo.NAME, it) } }
        }

        private const val TUN_NAME = ConfigBuilder.TUN_NAME_WINDOWS
        /** The tunnel adapter's names in earlier versions: nothing makes them any more, see [ownTunnel]. */
        private val TUN_NAMES_OLD = listOf("AnikaVPN", "anika0")
        /**
         * true = the adapter is our tunnel's, never the physical one: also one that a tunnel service of an earlier
         * version (still running after an update that could not stop it) holds under its old name.
         */
        internal fun ownTunnel(adapter: String?): Boolean =
            adapter != null && (TUN_NAMES_OLD + TUN_NAME).any { adapter.equals(it, ignoreCase = true) }
        /** TEST-NET-3 (RFC 5737): never routed. */
        private const val DEAD_ADDRESS = "203.0.113.1"
        /**
         * A VPN-mode start got no pipe to the tunnel service: the error to show; null = this process makes the adapter
         * itself (it already runs as administrator). With the service registered the app never asks for administrator
         * rights: the service may be down because a program took its pipe on purpose, and an elevated core would run
         * a config that any program of this user can change.
         */
        internal fun withoutService(installed: Boolean, admin: Boolean): String? = when {
            admin -> null
            installed -> SERVICE_DOWN
            else -> NEEDS_ADMIN
        }

        /** ConnectionErrors.kind: SERVICE_DOWN ("tunnel service does not answer"). */
        internal const val SERVICE_DOWN = "the tunnel service does not answer: restart the PC; if it stays, install the app again"
        private const val NEEDS_ADMIN = "administrator rights are needed"
        private const val NO_NETWORK = "no network: check the connection and try again"
        private const val NO_ADDRESS = "the server's address was not found: check the connection and try again"
        private const val SLOW_NAMES_MS = 2000L
        /** By address: right after a wake Windows resolves names slowly, and a slow name is not a dead tunnel. */
        private const val PROBE_URL = "http://1.1.1.1/"
        private const val WATCH_MS = 1000L
        /** How often the service is asked while its end would open the internet ([watchLink]). */
        private const val LINK_MS = 100L
        private const val TRAFFIC_MS = 1000L
        private const val TRAFFIC_FILE = "traffic.txt"
        private const val WAKE_GAP_MS = 15_000L
        private const val RETRY_MS = 3000L
        /** The filters of a closed internet are asked after every this many [WATCH_MS]; tries to put them back. */
        private const val HOLD_CHECK_TICKS = 3
        private const val HOLD_TRIES = 5
        private const val RESTART_TRIES = 5
    }
}
