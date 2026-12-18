package com.anika.vpn.vpn

import com.anika.vpn.AppInfo
import com.anika.vpn.domain.ConnectionState
import com.anika.vpn.logs.AppLog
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
import com.anika.vpn.xray.Platform
import com.anika.vpn.xray.SystemHostResolver
import com.anika.vpn.xray.newProxyCredentials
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
import kotlin.system.exitProcess

/**
 * Windows VPN layer (the core runs inside the app process, JNA). The core creates the wintun adapter,
 * routes, DNS and leak filters itself (ConfigBuilder); all of it dies with the process.
 * Creating the adapter needs administrator rights: without them [connect] only raises [elevationNeeded].
 *
 * System-proxy mode ([TunnelSession.systemProxy]): no adapter and no administrator rights; the core is a
 * local proxy and [WindowsSystemProxy] points Windows at its HTTP port (old settings back at stop, exit, next start).
 *
 * The tunnel is bound to the physical adapter by name, so [watch] restarts it when the network changes and
 * checks it after sleep. While the network is away the tunnel stays up: nothing leaves the PC.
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
    /** What the user wants now; a start that is no longer wanted is skipped. */
    @Volatile private var wanted: TunnelSession? = null
    /** The network the running tunnel was started on (adapter + gateway). */
    @Volatile private var network: Uplink? = null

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

    /** The core's log of the tunnel that is up (older part: core.1.log); the Logs screen reads both. */
    private val coreLog = File(vpnDir, "core.log")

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
     * at Disconnect, Quit and when the app gives up (state Error). Soft filters die with the process; strict ones
     * stay after a failure of the app. [killFile] exists while strict filters may be in Windows.
     */
    private val killFile = File(vpnDir, KILL_FILE)
    private val _killLeft = MutableStateFlow(false)
    override val killSwitchLeft: StateFlow<Boolean> = _killLeft
    override val canKillSwitch = true

    override fun dismissKillSwitchLeft() {
        _killLeft.value = false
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
        val tun6 = "${ConfigBuilder.TUN_ADDR6}/${ConfigBuilder.TUN_PREFIX6}" // the tun always has it (IPv6 "off" = a core rule)
        val error = c.take(c.AnikaKillSwitchOn(if (strict) 1 else 0, utf8z("${ConfigBuilder.TUN_ADDR4}/${ConfigBuilder.TUN_PREFIX4}"), utf8z(tun6)))
        if (error != null) {
            if (c.AnikaKillSwitchState().let { it >= 0 && it and 2 == 0 }) killFile.delete()
            throw IllegalStateException(error)
        }
        if (!strict) killFile.delete()
        _killLeft.value = false
        note("kill switch $mode")
    }

    /** Removes the filters of both modes (call under [lock]). null = gone, else the error text. */
    private fun releaseKillSwitch(): String? {
        val c = core ?: if (!killFile.exists()) return null else
            runCatching { WindowsNative.loadCore().also { core = it } }.getOrElse { return it.message ?: it.toString() }
        val error = c.take(c.AnikaKillSwitchOff())
        if (error == null) {
            if (killFile.delete()) note("kill switch off")
            _killLeft.value = false
        }
        return error
    }

    /** The Reset button. Without administrator rights Windows asks once (the app runs itself elevated for it). */
    override suspend fun resetKillSwitch(): Boolean = withContext(Dispatchers.IO) {
        if (WindowsNative.isAdmin()) return@withContext lock.withLock { releaseKillSwitch() } == null
        if (!WindowsNative.relaunchElevated(listOf(ARG_KILL_RESET, killFile.absolutePath), vpnDir)) return@withContext false
        withTimeoutOrNull(20_000) { while (killFile.exists()) delay(300) }
        (!killFile.exists()).also { if (it) _killLeft.value = false }
    }

    init {
        // a failure of the app left the strict kill switch on: tell the user (unless a connect is on its way)
        if (killFile.exists()) scope.launch {
            delay(1500)
            lock.withLock {
                val state = runCatching { (core ?: WindowsNative.loadCore().also { core = it }).AnikaKillSwitchState() }.getOrDefault(-1)
                if (state >= 0 && state and 2 == 0) killFile.delete() else if (wanted == null) {
                    _killLeft.value = true
                    note("kill switch left by a failed run")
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
        var ticks = 0
        while (true) {
            delay(TRAFFIC_MS)
            if (++ticks % 60 == 0 && core?.AnikaIsRunning() == 1) LogFile.trim(coreLog) // the detailed log grows fast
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
            val text = runCatching { c.take(c.AnikaTraffic()) }.getOrNull() ?: continue
            val t = meter.sample(text, System.nanoTime() / 1_000_000) ?: continue
            _traffic.value = t
            // test runs: what Home shows, as "<up> <down> <up speed> <down speed>"
            if (writeStateFile) runCatching { File(vpnDir, TRAFFIC_FILE).writeText("${t.up} ${t.down} ${t.upSpeed} ${t.downSpeed}") }
        }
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
        if (!session.systemProxy && !WindowsNative.isAdmin()) {
            // a system-proxy tunnel may be up (the user switched the mode to VPN): it goes first
            wanted = null
            scope.launch { lock.withLock { stopCore() } }
            _elevation.value = true
            set(ConnectionState.Disconnected)
            return
        }
        _elevation.value = false // a question left open by an earlier Connect in VPN mode
        _killLeft.value = false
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
                    releaseKillSwitch()
                    set(ConnectionState.Error(error.message ?: error.toString()))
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
                    releaseKillSwitch() // the app gave up: the PC must not stay without internet
                    set(ConnectionState.Error(error))
                }
            }
        }
    }

    /** A start nobody watches (autostart at logon): waits for a network instead of failing. */
    fun autoConnect(session: TunnelSession) {
        if (!session.systemProxy && !WindowsNative.isAdmin()) return connect(session)
        wanted = session
        set(ConnectionState.Connecting)
        scope.launch { restart(session, "autostart") }
    }

    /** The setting is on when the logon task exists (packaged app only). */
    override val canAutostart = WindowsNative.launcher() != null
    private val task = WindowsNative.taskName(AppInfo.NAME, WindowsNative.userId())

    fun autostartOn(): Boolean = WindowsNative.taskExists(task)

    /** Creates / removes the logon task. Without administrator rights Windows asks once (the app runs itself elevated for it). */
    override suspend fun setAutostart(on: Boolean): Boolean = withContext(Dispatchers.IO) {
        val exe = WindowsNative.launcher() ?: return@withContext false
        if (WindowsNative.isAdmin()) {
            if (on) WindowsNative.installTask(task, exe, ARG_AUTOSTART, WindowsNative.userId()) else WindowsNative.removeTask(task)
        } else {
            val args = listOf(ARG_AUTOSTART_SETUP, if (on) "install" else "remove", WindowsNative.userId())
            if (!WindowsNative.relaunchElevated(args, vpnDir)) return@withContext false
            withTimeoutOrNull(20_000) { while (WindowsNative.taskExists(task) != on) delay(300) }
        }
        WindowsNative.taskExists(task) == on
    }

    override fun disconnect() {
        wanted = null
        set(ConnectionState.Disconnecting)
        scope.launch {
            lock.withLock {
                stopCore()
                if (wanted == null) {
                    releaseKillSwitch()?.let { note("kill switch not removed: $it") }
                    set(ConnectionState.Disconnected)
                }
            }
        }
    }

    /** Clean stop before the app exits. A killed process needs none: the core's objects die with it. */
    fun shutdown() {
        wanted = null
        runBlocking { withTimeoutOrNull(8000) { lock.withLock { stopCore(); releaseKillSwitch() } } }
    }

    override fun dismissElevation() {
        _elevation.value = false
        set(_state.value)
    }

    override fun confirmElevation() {
        _elevation.value = false
        scope.launch {
            // returns when the user has answered the Windows prompt
            if (WindowsNative.relaunchElevated(listOf(ARG_CONNECT) + relaunchArgs, vpnDir)) exitProcess(0)
            set(ConnectionState.Error("administrator rights were not given"))
        }
    }

    /** Starts the tunnel (call under [lock]). null = up and the state says so; else the error text, core stopped. */
    private suspend fun start(session: TunnelSession): String? {
        try {
            val c = core ?: WindowsNative.loadCore().also { core = it }
            stopCore() // server switch: the old tunnel goes first, so the names below resolve on the real network
            val adapter = physicalAdapter() ?: throw IllegalStateException(NO_NETWORK)
            if (!session.systemProxy && adapter.vpn) throw IllegalStateException("another VPN is on (${adapter.name}): turn it off first")
            val hosts = ConfigBuilder.serverHosts(session.rowConfig)
            val pinned = if (testDeadServer) hosts.associateWith { listOf(DEAD_ADDRESS) } else SystemHostResolver().resolve(hosts)
            if (testDeadServer) note("dead test: ${hosts.size} server names pinned (a row with plain addresses stays alive)")
            LogFile.rotate(coreLog) // the log of the tunnel before stays as core.1.log
            val base = session.buildOptions(Platform.WINDOWS, pinned, newProxyCredentials(), coreLog.absolutePath)
            // system proxy: no adapter, so nothing to bind to; ports that are free now (another client may hold ours)
            val options = if (session.systemProxy) base.copy(
                mode = CoreMode.PROXY, httpAuth = false,
                httpPort = WindowsSystemProxy.freePort(base.httpPort), socksPort = WindowsSystemProxy.freePort(base.socksPort),
            ) else base.copy(outboundInterface = adapter.name)
            val config = ConfigBuilder.build(session.rowConfig, options)
            if (wanted !== session) return "cancelled"
            applyKillSwitch(c, session) // before the core; already on at a restart or server switch
            c.take(c.AnikaStart(utf8z(config)))?.let { throw IllegalStateException(it) }
            if (session.systemProxy) {
                WindowsSystemProxy.apply("127.0.0.1:${options.httpPort}", proxyFile)?.let { throw IllegalStateException(it) }
            }
            network = if (session.systemProxy) null else WindowsNative.uplink(TUN_NAME)
            localProxy = if (session.localProxy || session.systemProxy) LocalProxy(options.httpPort, options.credentials.takeIf { options.httpAuth }) else null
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
        val c = core ?: return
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
            if (best?.name != TUN_NAME) return best
            delay(100)
        }
        return null
    }

    /**
     * Keeps a wanted tunnel alive. Another adapter got the default route -> restart with its name. The same
     * adapter came back (other gateway, network was away) or the PC woke up -> the core usually recovers by
     * itself: check a request through the tunnel, restart only when it fails. The core stopped by itself -> restart.
     */
    private suspend fun watch() {
        var away = false
        var tick = System.currentTimeMillis()
        while (true) {
            delay(WATCH_MS)
            val woke = System.currentTimeMillis() - tick > WAKE_GAP_MS // the loop stood still: the PC slept
            val session = wanted
            if (session == null || _state.value !is ConnectionState.Connected) {
                away = false
                tick = System.currentTimeMillis()
                continue
            }
            runCatching {
                val was = network
                val up = WindowsNative.uplink(TUN_NAME)
                when {
                    core?.AnikaIsRunning() == 0 -> restart(session, "the core stopped")
                    session.systemProxy -> {} // not bound to an adapter: the core follows the network by itself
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
                if (wanted === session) {
                    wanted = null
                    lock.withLock { releaseKillSwitch() }
                    set(ConnectionState.Error(error))
                }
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

        /** Launcher argument of the logon task: start hidden in the tray and connect. */
        const val ARG_AUTOSTART = "--autostart"

        /** Launcher arguments "<this> install|remove <DOMAIN\user>": the elevated helper run of [setAutostart]. */
        const val ARG_AUTOSTART_SETUP = "--configure-autostart"

        /** Call before [singleInstance]. null = a normal start; else the helper run is done: exit with this code. */
        fun autostartSetup(args: Array<String>): Int? {
            val i = args.indexOf(ARG_AUTOSTART_SETUP)
            if (i < 0) return null
            val user = args.getOrNull(i + 2) ?: return 2
            val exe = WindowsNative.launcher() ?: return 2
            val task = WindowsNative.taskName(AppInfo.NAME, user)
            val error = when (args[i + 1]) {
                "install" -> WindowsNative.installTask(task, exe, ARG_AUTOSTART, user)
                "remove" -> WindowsNative.removeTask(task)
                else -> return 2
            }
            return if (error == null) 0 else 1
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
         * Launcher argument of the uninstaller (runs elevated, AnikaVPN.iss): removes what the app leaves in Windows:
         * kill switch filters (both modes), the logon tasks of every user, this user's system proxy (only when it is
         * still ours) and the marker files. Call before [singleInstance]. null = a normal start; else exit code
         * (0 = all done, 1 = something stayed; the uninstaller goes on anyway).
         */
        const val ARG_UNINSTALL = "--uninstall-cleanup"

        fun uninstallCleanup(args: Array<String>): Int? {
            if (ARG_UNINSTALL !in args) return null
            var failed = false
            val filters = runCatching { WindowsNative.loadCore().let { it.take(it.AnikaKillSwitchOff()) } }.getOrElse { it.toString() }
            if (filters != null) failed = true
            for (task in WindowsNative.tasks("${AppInfo.NAME} Autostart-")) if (WindowsNative.removeTask(task) != null) failed = true
            val vpnDir = File(System.getenv("APPDATA") ?: System.getProperty("user.home"), "${AppInfo.NAME}\\vpn")
            runCatching { WindowsSystemProxy.restore(File(vpnDir, "proxy-snapshot.json")) }.onFailure { failed = true }
            if (filters == null) File(vpnDir, KILL_FILE).delete()
            return if (failed) 1 else 0
        }

        /** Links <scheme>:// open this app (packaged app only). */
        fun registerScheme() {
            WindowsNative.launcher()?.let { runCatching { WindowsNative.registerScheme(AppInfo.SCHEME, AppInfo.NAME, it) } }
        }

        private const val TUN_NAME = "anika0"
        /** TEST-NET-3 (RFC 5737): never routed. */
        private const val DEAD_ADDRESS = "203.0.113.1"
        private const val NO_NETWORK = "no network: check the connection and try again"
        /** By address: right after a wake Windows resolves names slowly, and a slow name is not a dead tunnel. */
        private const val PROBE_URL = "http://1.1.1.1/"
        private const val WATCH_MS = 1000L
        private const val TRAFFIC_MS = 1000L
        private const val TRAFFIC_FILE = "traffic.txt"
        private const val WAKE_GAP_MS = 15_000L
        private const val RETRY_MS = 3000L
        private const val RESTART_TRIES = 5
    }
}
