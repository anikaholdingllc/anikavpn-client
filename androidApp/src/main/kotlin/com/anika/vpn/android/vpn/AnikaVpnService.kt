package com.anika.vpn.android.vpn

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.ServiceConnection
import android.content.pm.ApplicationInfo
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Binder
import android.os.Build
import android.os.FileObserver
import android.os.IBinder
import android.os.Parcel
import android.os.ParcelFileDescriptor
import android.os.PowerManager
import android.os.Process
import android.os.SystemClock
import android.util.Log
import androidx.core.app.NotificationCompat
import androidx.core.content.ContextCompat
import anikacore.Anikacore
import anikacore.Protector
import com.anika.vpn.AppInfo
import com.anika.vpn.android.MainActivity
import com.anika.vpn.android.R
import com.anika.vpn.data.DirTrialFiles
import com.anika.vpn.domain.ConnectionState
import com.anika.vpn.domain.Trial
import com.anika.vpn.domain.TrialMeter
import com.anika.vpn.logs.LogFile
import com.anika.vpn.vpn.CheckProbes
import com.anika.vpn.vpn.CheckResult
import com.anika.vpn.vpn.ConnectionCheck
import com.anika.vpn.vpn.DirectNet
import com.anika.vpn.vpn.TunnelProbe
import com.anika.vpn.vpn.TunnelSession
import com.anika.vpn.xray.ProxyCredentials
import com.anika.vpn.xray.ConfigBuilder
import com.anika.vpn.xray.Platform
import com.anika.vpn.xray.SystemHostResolver
import com.anika.vpn.xray.newProxyCredentials
import kotlinx.coroutines.runBlocking
import java.io.File
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

/**
 * Runs in the `:vpn` process. Reads the session written by the UI, resolves the server hosts on the
 * physical network, builds the config (shared ConfigBuilder) and hands the tun fd to the stock Xray `tun`
 * inbound.
 *
 * Staying alive: the "active" mark says the user wants the tunnel; while it is set GuardService
 * (process `:guard`) restarts this service when the process dies, and a null-intent restart restores the session.
 */
class AnikaVpnService : VpnService() {
    /** One thread: connect / disconnect / network events never overlap. Fields below are touched only on it. */
    private val worker = Executors.newSingleThreadExecutor()
    private var tun: ParcelFileDescriptor? = null

    /** Session text of the tunnel that is up (an automatic start with the same session is ignored). */
    private var running: String? = null

    /** An automatic start found no network: the tunnel starts when one appears. */
    private var waiting = false

    /** Physical network now (from the callback) and the one the tunnel was started on. */
    @Volatile private var current: Network? = null
    private var startedNet: Network? = null
    private var startedSig = ""

    @Volatile private var state: ConnectionState = ConnectionState.Disconnected
    @Volatile private var guardBound = false
    private var dieObserver: FileObserver? = null

    /** Local HTTP port and its login of the core that is up (the connection check goes through it). */
    @Volatile private var proxy: Pair<Int, ProxyCredentials>? = null

    private val syncReceiver = object : BroadcastReceiver() {
        override fun onReceive(c: Context, i: Intent) {
            if (i.action == VpnIpc.checkAction(c)) Thread(::check, "check").start() else publish()
        }
    }

    /**
     * Home "Check" button (own thread: a connect or disconnect is never held up). The request goes through the
     * core's local HTTP port; when it fails, the physical network is asked: the system's captive portal mark,
     * then plain TCP connects on that network (they leave outside the tunnel).
     */
    private fun check() {
        val result = try {
            val p = proxy
            val probe = if (p != null) CheckProbes.tunnel(p.first, p.second) else CheckProbes.plain()
            if (probe is TunnelProbe.Failed) VLog.i(TAG, "check: ${probe.reason}")
            ConnectionCheck.classify(probe) {
                val cm = getSystemService(ConnectivityManager::class.java)
                val net = physicalNetwork()
                when {
                    net == null -> DirectNet.OFFLINE
                    cm.getNetworkCapabilities(net)?.hasCapability(NetworkCapabilities.NET_CAPABILITY_CAPTIVE_PORTAL) == true -> DirectNet.CAPTIVE
                    else -> CheckProbes.direct({ net.socketFactory.createSocket() })
                }
            }
        } catch (e: Throwable) {
            VLog.e(TAG, "check: $e")
            CheckResult.ServerUnreachable
        }
        VLog.i(TAG, "check: ${ConnectionCheck.encode(result)}")
        sendBroadcast(VpnIpc.checkResultIntent(this, ConnectionCheck.encode(result)), VpnIpc.permission(this))
    }

    private val networkCallback = object : ConnectivityManager.NetworkCallback() {
        override fun onLinkPropertiesChanged(network: Network, lp: LinkProperties) {
            val sig = signature(lp)
            worker.execute { onNetwork(network, sig) }
        }

        override fun onLost(network: Network) {
            worker.execute { if (current == network) { current = null; VLog.i(TAG,"network lost") } }
        }
    }

    private val guardConnection = object : ServiceConnection {
        override fun onServiceConnected(name: ComponentName, binder: IBinder) {
            val data = Parcel.obtain()
            try {
                data.writeStrongBinder(life)
                binder.transact(GuardService.WATCH, data, null, IBinder.FLAG_ONEWAY)
            } catch (e: Throwable) {
                VLog.e(TAG,"guard: ${e.message}")
            } finally {
                data.recycle()
            }
        }

        override fun onServiceDisconnected(name: ComponentName) {} // the system re-creates the guard and calls us again
    }

    private val trafficTimer = Executors.newSingleThreadScheduledExecutor()

    /**
     * Our own subscription's tunnel: the app's count of the free trial traffic (domain.Trial). It counts only
     * while the site's last answer (written by the UI process) says the account is on the trial.
     */
    @Volatile private var trial: TrialMeter? = null
    private var quietTicks = 0
    private val trialFiles by lazy { DirTrialFiles(VpnIpc.sessionFile(this).parentFile!!) }

    override fun onCreate() {
        super.onCreate()
        trafficTimer.scheduleWithFixedDelay(::publishTraffic, 1, 1, TimeUnit.SECONDS)
        // the detailed core log grows fast: cut it now and then
        trafficTimer.scheduleWithFixedDelay({ if (state is ConnectionState.Connected) LogFile.trim(VpnIpc.logFile(this)) }, 1, 1, TimeUnit.MINUTES)
        ContextCompat.registerReceiver(
            this, syncReceiver, IntentFilter(VpnIpc.syncAction(this)).apply { addAction(VpnIpc.checkAction(this@AnikaVpnService)) },
            VpnIpc.permission(this), null,
            ContextCompat.RECEIVER_NOT_EXPORTED,
        )
        val cm = getSystemService(ConnectivityManager::class.java)
        // default request = a network with internet that is not a VPN: the network under our tunnel
        val request = NetworkRequest.Builder().addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET).build()
        try {
            if (Build.VERSION.SDK_INT >= 31) {
                cm.registerBestMatchingNetworkCallback(request, networkCallback, android.os.Handler(mainLooper))
            } else {
                cm.requestNetwork(request, networkCallback)
            }
        } catch (e: Throwable) {
            VLog.e(TAG,"network callback: ${e.message}")
        }
        // test switch (debug builds only): `touch files/vpn/die` kills this process like a native crash
        if (applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE != 0) {
            val dir = VpnIpc.sessionFile(this).parentFile!!
            @Suppress("DEPRECATION")
            dieObserver = object : FileObserver(dir.path, CREATE) {
                override fun onEvent(event: Int, path: String?) {
                    if (path == "die") { File(dir, "die").delete(); Process.killProcess(Process.myPid()) }
                }
            }.also { it.startWatching() }
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val action = intent?.action
        if (action == VpnIpc.ACTION_DISCONNECT) {
            worker.execute { disconnect(startId) }
            return START_NOT_STICKY
        }
        // ACTION_CONNECT = the user; ACTION_AUTOSTART = boot; android.net.VpnService = Always-on;
        // null intent (system restart) and ACTION_RESTORE (guard, app update) = bring the active session back.
        VLog.i(TAG,"start requested, action=$action")
        foreground(AppInfo.TITLE, getString(R.string.vpn_connecting))
        val restore = action == null || action == VpnIpc.ACTION_RESTORE
        worker.execute { connect(startId, auto = action != VpnIpc.ACTION_CONNECT, restore = restore, force = false) }
        return START_STICKY
    }

    /**
     * @param auto no user is waiting: with no network wait for one instead of failing; same session = no restart
     * @param restore only when the tunnel was on in this boot (after a reboot the boot rule decides)
     * @param force restart even when the same session is up (network change)
     */
    private fun connect(startId: Int, auto: Boolean, restore: Boolean, force: Boolean) {
        try {
            if (restore && !VpnIpc.activeThisBoot(this)) {
                VLog.i(TAG,"nothing to restore")
                if (tun == null && !waiting) { set(ConnectionState.Disconnected); finish(startId) }
                return
            }
            val text = VpnIpc.sessionFile(this).takeIf { it.exists() }?.readText()
            val session = text?.let { TunnelSession.decode(it) } ?: throw IllegalStateException("no saved session")
            if (auto && !force && tun != null && text == running) {
                VLog.i(TAG,"already running this session")
                return
            }
            // every start comes through here (user, tile, boot, restore, Always-on): a trial that is over gets no tunnel
            val meter = session.account.takeIf { it.isNotEmpty() }?.let { TrialMeter(trialFiles, it, SystemClock::elapsedRealtime) }
            if (meter?.state()?.blocked == true) throw IllegalStateException(Trial.ENDED_ERROR)
            VpnIpc.markActive(this)
            bindGuard()
            // a tunnel is already up = server switch / network change. Core stuck: the guard starts a clean process
            if (!teardown()) return hardExit()
            set(ConnectionState.Connecting)

            val t0 = SystemClock.elapsedRealtime()
            val net = physicalNetwork()
            if (net == null) {
                if (!auto) throw IllegalStateException(getString(R.string.vpn_no_network))
                waiting = true
                foreground(session.serverName, getString(R.string.vpn_waiting))
                VLog.i(TAG,"no network, waiting")
                return
            }
            waiting = false
            foreground(session.serverName, getString(R.string.vpn_connecting))
            val cm = getSystemService(ConnectivityManager::class.java)
            startedNet = net
            startedSig = signature(cm.getLinkProperties(net))

            val hosts = ConfigBuilder.serverHosts(session.rowConfig)
            val resolver = SystemHostResolver(lookup = { h -> net.getAllByName(h).toList() })
            // test switch (debug builds only): a file files/vpn/dead pins every server host to an address nobody
            // answers on: a tunnel whose server is dead, to test the connection check
            val dead = applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE != 0 && File(VpnIpc.sessionFile(this).parentFile, "dead").exists()
            val pinned = if (dead) hosts.associateWith { listOf("203.0.113.1") } else runBlocking { resolver.resolve(hosts) }
            val t1 = SystemClock.elapsedRealtime()

            Anikacore.setProtector(object : Protector {
                override fun protect(fd: Long): Boolean = this@AnikaVpnService.protect(fd.toInt())
            })
            // hosts that could not be pinned are resolved by the core on protected sockets, outside the tunnel
            Anikacore.setSystemDNS(physicalDns(net).joinToString(","))
            val g0 = SystemClock.elapsedRealtime()
            Anikacore.setAssetDir(VpnIpc.geoDir(this).absolutePath)
            val geoMs = SystemClock.elapsedRealtime() - g0
            if (geoMs > 50) VLog.i(TAG,"geo files checked / unpacked in ${geoMs}ms")

            val b = Builder().setSession(AppInfo.TITLE).setMtu(session.mtu)
                .addAddress(ConfigBuilder.TUN_ADDR4, ConfigBuilder.TUN_PREFIX4).addRoute("0.0.0.0", 0)
                .addDnsServer(ConfigBuilder.TUN_DNS4)
                .setConfigureIntent(openApp())
                .setUnderlyingNetworks(arrayOf(net))
            // IPv6 address and route always: the IPv6 setting "off" is a block rule inside the core (ConfigBuilder),
            // so IPv6 is refused in the tunnel and never left outside it
            b.addAddress(ConfigBuilder.TUN_ADDR6, ConfigBuilder.TUN_PREFIX6).addRoute("::", 0)
            if (Build.VERSION.SDK_INT >= 29) b.setMetered(false)
            val perApp = perApp(b, session)
            val pfd = b.establish() ?: throw IllegalStateException("no VPN permission")
            tun = pfd // set at once: a failure below must close the interface, not leave a dead tunnel
            val t2 = SystemClock.elapsedRealtime()

            val log = VpnIpc.logFile(this).also { LogFile.rotate(it) } // the log of the tunnel before stays as core.1.log
            // test switch: an empty file files/vpn/debug turns the core log to info (put there over adb only)
            val level = if (File(log.parentFile, "debug").exists()) "info" else session.logLevel
            val (socks, http) = localPorts()
            val login = newProxyCredentials()
            val config = ConfigBuilder.build(
                session.rowConfig,
                session.copy(logLevel = level).buildOptions(Platform.ANDROID, pinned, login, log.absolutePath)
                    .copy(socksPort = socks, httpPort = http),
            )
            Anikacore.startWithTunFd(config, pfd.fd.toLong())
            proxy = if (session.localProxy) http to login else null
            trial = meter
            val t3 = SystemClock.elapsedRealtime()

            running = text
            set(ConnectionState.Connected(session.serverName, System.currentTimeMillis()))
            foreground(session.serverName, getString(R.string.vpn_connected))
            VLog.i(TAG,"CONNECTED core=${Anikacore.version()} pinned=${pinned.size}/${hosts.size} resolve=${t1 - t0}ms " +
                "establish=${t2 - t1}ms coreStart=${t3 - t2}ms total=${t3 - t0}ms ports=$socks/$http auto=$auto perApp=$perApp")
        } catch (e: Throwable) {
            VLog.e(TAG,"START FAILED: ${e.message}")
            waiting = false
            VpnIpc.clearActive(this)
            unbindGuard()
            val clean = teardown()
            set(ConnectionState.Error(e.message ?: e.javaClass.simpleName))
            if (!clean) return hardExit()
            finish(startId)
        }
    }

    private fun disconnect(startId: Int) {
        val t0 = SystemClock.elapsedRealtime()
        set(ConnectionState.Disconnecting)
        waiting = false
        VpnIpc.clearActive(this) // the user switched it off: nothing to restore (the session file stays for Always-on)
        unbindGuard()
        val clean = teardown()
        set(ConnectionState.Disconnected)
        VLog.i(TAG,"STOPPED in ${SystemClock.elapsedRealtime() - t0}ms")
        if (!clean) return hardExit()
        finish(startId)
    }

    /** Physical network event (worker thread). */
    private fun onNetwork(network: Network, sig: String) {
        current = network
        if (waiting) {
            VLog.i(TAG,"network is here, starting")
            return connect(-1, auto = true, restore = false, force = true)
        }
        if (tun == null || network == startedNet) return
        if (sig == startedSig) { // the same network came back (Wi-Fi off / on): the core reconnects by itself
            startedNet = network
            setUnderlyingNetworks(arrayOf(network))
            VLog.i(TAG,"same network back")
            return
        }
        // really another network: server IPs and DNS may differ there, so resolve again and restart
        VLog.i(TAG,"network changed, restarting the tunnel")
        connect(-1, auto = true, restore = false, force = true)
    }

    /** Stops the core and closes the interface. false = the core did not stop in time (process must be replaced). */
    private fun teardown(): Boolean {
        running = null
        proxy = null
        // the trial count takes the core's last numbers before the core goes
        trial?.let { m ->
            trial = null
            runCatching { m.sample(Anikacore.traffic()) }
            m.flush()
        }
        // test switch (debug builds only): a file files/vpn/stuck makes the next core stop hang (once), to test the stop guard
        val stuck = applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE != 0 &&
            File(VpnIpc.sessionFile(this).parentFile, "stuck").delete()
        val stop = Thread {
            try {
                if (stuck) Thread.sleep(60_000)
                Anikacore.stop()
            } catch (e: Throwable) {
                VLog.e(TAG,"core stop: ${e.message}")
            }
        }
        stop.start()
        stop.join(STOP_GUARD_MS)
        try { tun?.close() } catch (_: Throwable) {}
        tun = null
        return !stop.isAlive
    }

    /** The core is stuck: leave the process. With the active mark set the guard starts a clean one. */
    private fun hardExit() {
        VLog.e(TAG,"core did not stop in ${STOP_GUARD_MS}ms, leaving the process")
        stopForeground(STOP_FOREGROUND_REMOVE)
        Process.killProcess(Process.myPid())
    }

    private fun bindGuard() {
        if (guardBound) return
        guardBound = bindService(Intent(this, GuardService::class.java), guardConnection, Context.BIND_AUTO_CREATE)
    }

    private fun unbindGuard() {
        if (!guardBound) return
        guardBound = false
        try { unbindService(guardConnection) } catch (_: Throwable) {}
    }

    /** Stops the service unless a newer command has arrived meanwhile (startId < 0: stop anyway). */
    private fun finish(startId: Int) {
        stopForeground(STOP_FOREGROUND_REMOVE)
        if (startId < 0) stopSelf() else stopSelf(startId)
    }

    /** Another VPN app took over, or the user switched us off in the system settings. */
    override fun onRevoke() {
        VLog.i(TAG,"onRevoke")
        worker.execute { disconnect(-1) }
    }

    override fun onDestroy() {
        VLog.i(TAG,"onDestroy")
        trafficTimer.shutdownNow()
        unregisterReceiver(syncReceiver)
        try { getSystemService(ConnectivityManager::class.java).unregisterNetworkCallback(networkCallback) } catch (_: Throwable) {}
        dieObserver?.stopWatching()
        worker.execute { if (tun != null) { teardown(); set(ConnectionState.Disconnected) } }
        worker.shutdown()
        super.onDestroy()
    }

    private fun set(s: ConnectionState) {
        state = s
        publish()
        VpnTileService.refresh(this) // also when the UI process is gone (Disconnect from the notification)
    }

    private fun publish() = sendBroadcast(VpnIpc.stateIntent(this, state), VpnIpc.permission(this))

    /**
     * Once a second while connected: the core's counters go to the UI (which turns them into speed). Not with
     * the screen off (nobody looks; saves battery). Own thread: the wrapper call never waits for a start / stop.
     */
    private fun publishTraffic() {
        try {
            if (state !is ConnectionState.Connected) return
            val meter = trial
            val screenOn = getSystemService(PowerManager::class.java).isInteractive
            if (meter == null && !screenOn) return
            // screen off and not a trial account: only a look now and then (the site may say "trial" later)
            if (!screenOn && meter?.state() == null && ++quietTicks % 10 != 0) return
            val counters = Anikacore.traffic()
            if (counters.isEmpty()) return
            if (screenOn) sendBroadcast(VpnIpc.trafficIntent(this, counters), VpnIpc.permission(this))
            // the trial count runs with the screen off too: the limit must hold when nobody looks
            if (meter != null && meter.sample(counters)?.blocked == true) worker.execute(::trialEnded)
        } catch (e: Throwable) {
            VLog.e(TAG,"traffic: ${e.message}")
        }
    }

    /**
     * The free trial is over (traffic used up by the app's count, or the site said so): the tunnel stops and stays off
     * (worker thread). The UI shows its screen by the error text; with the window closed a notification tells.
     */
    private fun trialEnded() {
        if (trial?.state()?.blocked != true) return // already stopped, or another tunnel by now
        VLog.i(TAG,"trial over: stopping the tunnel")
        waiting = false
        VpnIpc.clearActive(this)
        unbindGuard()
        val clean = teardown()
        set(ConnectionState.Error(Trial.ENDED_ERROR))
        try {
            val n = NotificationCompat.Builder(this, CHANNEL)
                .setSmallIcon(R.drawable.ic_vpn).setContentTitle(getString(R.string.vpn_trial_ended))
                .setContentText(getString(R.string.vpn_trial_ended_text)).setAutoCancel(true).setContentIntent(openApp())
                .build()
            getSystemService(NotificationManager::class.java).notify(TRIAL_NOTIFICATION_ID, n)
        } catch (e: Throwable) {
            VLog.e(TAG,"trial notification: ${e.message}")
        }
        if (!clean) return hardExit()
        finish(-1)
    }

    /** The network under the tunnel (Wi-Fi / mobile): host names of the servers are resolved on it. */
    private fun physicalNetwork(): Network? {
        val cm = getSystemService(ConnectivityManager::class.java)
        fun ok(n: Network?): Boolean {
            val caps = cm.getNetworkCapabilities(n ?: return false) ?: return false
            return caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN) &&
                caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
        }
        current?.takeIf(::ok)?.let { return it }
        cm.activeNetwork?.takeIf(::ok)?.let { return it }
        @Suppress("DEPRECATION")
        return cm.allNetworks.firstOrNull(::ok)
    }

    private fun physicalDns(net: Network): List<String> {
        val cm = getSystemService(ConnectivityManager::class.java)
        val list = cm.getLinkProperties(net)?.dnsServers?.mapNotNull { it.hostAddress?.substringBefore('%') }.orEmpty()
        return list.ifEmpty { listOf("1.1.1.1", "8.8.8.8") }
    }

    /** What makes a network "the same one": interface, its IPv4 addresses, its IPv4 DNS (IPv6 parts change by themselves). */
    private fun signature(lp: LinkProperties?): String {
        lp ?: return ""
        fun v4(list: List<InetAddress>) = list.filterIsInstance<Inet4Address>().mapNotNull { it.hostAddress }.sorted()
        return "${lp.interfaceName}|${v4(lp.linkAddresses.map { it.address })}|${v4(lp.dnsServers)}"
    }

    /**
     * Per-app list: "proxy" = only the chosen apps use the tunnel, "bypass" = all except the chosen;
     * Android Auto always stays outside. A Builder takes either allowed or disallowed apps, never both.
     * Apps no longer on the phone are skipped. Returns what was applied (for the log).
     */
    private fun perApp(b: Builder, s: TunnelSession): String {
        fun installed(p: String) = try { packageManager.getApplicationInfo(p, 0); true } catch (_: Throwable) { false }
        val apps = s.apps.filter { it != ANDROID_AUTO && it != packageName && installed(it) }
        if (s.perApp == "proxy" && apps.isNotEmpty()) {
            apps.forEach { b.addAllowedApplication(it) }
            return "proxy:${apps.size}"
        }
        // "proxy" with nothing chosen = no list at all: the whole phone uses the tunnel (never a silent "no VPN")
        val out = (if (s.perApp == "bypass") apps else emptyList()) + listOf(ANDROID_AUTO).filter(::installed)
        out.forEach { b.addDisallowedApplication(it) }
        return if (s.perApp == "bypass") "bypass:${apps.size}" else if (s.perApp == "proxy") "proxy:empty=all" else "off"
    }

    /** Local SOCKS / HTTP ports: the usual 10808 / 10809, or free ones when another app holds them. */
    private fun localPorts(): Pair<Int, Int> {
        val loopback = InetAddress.getByName("127.0.0.1")
        fun open(port: Int): ServerSocket = try {
            ServerSocket().apply { reuseAddress = true; bind(InetSocketAddress(loopback, port)) }
        } catch (_: java.io.IOException) {
            ServerSocket(0, 1, loopback)
        }
        // both stay open until both are known, so the two never get the same port
        open(DEFAULT_SOCKS).use { s -> open(DEFAULT_HTTP).use { h -> return s.localPort to h.localPort } }
    }

    private fun openApp(): PendingIntent = PendingIntent.getActivity(
        this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
    )

    /** Ongoing notification with Disconnect; also keeps the service in the foreground. */
    private fun foreground(title: String, text: String) {
        if (Build.VERSION.SDK_INT >= 26) {
            getSystemService(NotificationManager::class.java).createNotificationChannel(
                NotificationChannel(CHANNEL, getString(R.string.vpn_channel), NotificationManager.IMPORTANCE_LOW),
            )
        }
        val stop = PendingIntent.getService(
            this, 1, Intent(this, AnikaVpnService::class.java).setAction(VpnIpc.ACTION_DISCONNECT), PendingIntent.FLAG_IMMUTABLE,
        )
        val n = NotificationCompat.Builder(this, CHANNEL)
            .setSmallIcon(R.drawable.ic_vpn).setContentTitle(title).setContentText(text)
            .setOngoing(true).setOnlyAlertOnce(true).setContentIntent(openApp())
            .addAction(0, getString(R.string.vpn_disconnect), stop)
            .setForegroundServiceBehavior(NotificationCompat.FOREGROUND_SERVICE_IMMEDIATE)
            .build()
        if (Build.VERSION.SDK_INT >= 34) startForeground(NOTIFICATION_ID, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        else startForeground(NOTIFICATION_ID, n)
    }

    private companion object {
        const val TAG = "AnikaVpn"
        const val CHANNEL = "vpn_status"
        const val NOTIFICATION_ID = 1
        const val TRIAL_NOTIFICATION_ID = 2
        const val STOP_GUARD_MS = 5000L
        const val DEFAULT_SOCKS = 10808
        const val DEFAULT_HTTP = 10809
        const val ANDROID_AUTO = "com.google.android.projection.gearhead"

        /**
         * Our life token: the guard watches it and learns at once when this process dies. One per process, not
         * per service object (the service is re-created at every connect; a new token each time made the guard
         * collect one death watcher per connect).
         */
        val life = Binder()
    }
}
