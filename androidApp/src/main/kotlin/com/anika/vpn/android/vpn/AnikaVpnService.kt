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
import com.anika.vpn.domain.Allowance
import com.anika.vpn.domain.ConnectionErrors
import com.anika.vpn.domain.ConnectionState
import com.anika.vpn.domain.NotifyMode
import com.anika.vpn.domain.Trial
import com.anika.vpn.domain.TrialMeter
import com.anika.vpn.logs.LogFile
import com.anika.vpn.vpn.AllowanceMeter
import com.anika.vpn.vpn.CheckProbes
import com.anika.vpn.vpn.CheckResult
import com.anika.vpn.vpn.ConnectionCheck
import com.anika.vpn.vpn.DirectNet
import com.anika.vpn.vpn.MissingSession
import com.anika.vpn.vpn.TunnelProbe
import com.anika.vpn.vpn.StatusNotice
import com.anika.vpn.vpn.ExitTracker
import com.anika.vpn.vpn.Traffic
import com.anika.vpn.vpn.TrafficMeter
import com.anika.vpn.vpn.TrialStop
import com.anika.vpn.vpn.TunnelSession
import com.anika.vpn.vpn.bytesText
import com.anika.vpn.xray.ConfigBuilder
import com.anika.vpn.xray.LocalNet
import com.anika.vpn.xray.Platform
import com.anika.vpn.xray.SystemHostResolver
import com.anika.vpn.xray.TunnelAddresses
import com.anika.vpn.xray.newTunnelAddresses
import kotlinx.coroutines.runBlocking
import java.io.File
import java.net.Inet4Address
import java.net.InetAddress
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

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
    @Volatile private var tun: ParcelFileDescriptor? = null // written on the worker; noteSystemBlock reads it

    /**
     * A restart (network change, another server): the interface of the tunnel before stays up, with its core
     * stopped, until the new one is established. Nobody reads it, so what apps send waits in it and nothing goes
     * out beside the tunnel in between; the system replaces it by the new interface in one step. Worker thread;
     * set only inside a start, closed on every way out of it.
     */
    private var oldTun: ParcelFileDescriptor? = null

    /**
     * A torrent session without a tunnel (its allowance or trial is over, it did not start, no network yet): an
     * interface nobody reads, so nothing goes out beside the VPN until the user turns it off ([disconnect]) or the
     * next tunnel is up. Our own app stays outside it (the site, a purchase check). Worker thread; never together with
     * [tun]. It dies with this process: a crash or a restart of the phone never leaves the phone without internet.
     */
    private var heldTun: ParcelFileDescriptor? = null

    /** Session text of the tunnel that is up (an automatic start with the same session is ignored). */
    private var running: String? = null

    /** An automatic start found no network: the tunnel starts when one appears. */
    private var waiting = false

    /**
     * An automatic start found no session and asked the UI process for one (MissingSession): the open request's
     * number (0 = none) and the start it belongs to. Any other connect or a disconnect closes it.
     */
    private var asking = 0
    private var askStartId = -1
    private var lastRequest = 0

    /** Physical network now (from the callback) and the one the tunnel was started on. */
    @Volatile private var current: Network? = null
    private var startedNet: Network? = null
    private var startedSig = ""

    @Volatile private var state: ConnectionState = ConnectionState.Disconnected
    @Volatile private var guardBound = false
    private var dieObserver: FileObserver? = null

    /** The core is up: our own requests may go through it ([CoreProbes]). */
    @Volatile private var coreUp = false

    /**
     * The tunnel's own addresses. They stay over restarts (network change, another server), so that apps keep their
     * connections; null after the tunnel is off: the next one gets new ones. Worker thread.
     */
    private var addresses: TunnelAddresses? = null

    private val syncReceiver = object : BroadcastReceiver() {
        override fun onReceive(c: Context, i: Intent) {
            when (i.action) {
                VpnIpc.checkAction(c) -> Thread(::check, "check").start()
                VpnIpc.whereAction(c) -> Thread(::where, "where").start()
                VpnIpc.postAction(c) -> Thread({ post(i) }, "post").start()
                VpnIpc.sessionAnswerAction(c) -> {
                    val id = VpnIpc.requestOf(i)
                    val answer = VpnIpc.answerOf(i)
                    worker.execute { onSessionAnswer(id, answer) }
                }
                VpnIpc.notifyModeAction(c) -> worker.execute(::applyNotifyMode)
                else -> publish()
            }
        }
    }

    /** A server report: through the core only (own thread); no tunnel = not sent. */
    private fun post(i: Intent) {
        val code = if (!coreUp || state !is ConnectionState.Connected) VpnIpc.NOT_SENT else try {
            CoreProbes.post(VpnIpc.postUrlOf(i), VpnIpc.postHeadersOf(i), VpnIpc.postBodyOf(i))
        } catch (e: Throwable) {
            0
        }
        sendBroadcast(VpnIpc.postResultIntent(this, VpnIpc.requestOf(i), code), VpnIpc.permission(this))
    }

    /** The country the tunnel comes out in, for the picture on Home (own thread; only the code goes to the log). */
    private fun where() {
        val code = CoreProbes.exitCountry()
        VLog.i(TAG, "exit country: ${code ?: "-"}")
        sendBroadcast(VpnIpc.whereResultIntent(this, code.orEmpty()), VpnIpc.permission(this))
    }

    /**
     * Home "Check" button (own thread: a connect or disconnect is never held up). The request goes through the
     * core itself; when it fails, the physical network is asked: the system's captive portal mark,
     * then plain TCP connects on that network (they leave outside the tunnel).
     */
    private fun check() {
        val result = try {
            val probe = CoreProbes.tunnel()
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
            worker.execute { if (current == network) { current = null; VLog.i(TAG,"network lost"); heldNetwork(false) } }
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

    /** The app's count of the traffic allowances the row uses; null = no tunnel or nothing to count. */
    @Volatile private var allowance: AllowanceMeter? = null
    private var allowanceTicks = 0 // timer thread only

    /**
     * The user's choice of the notification while connected (NotifyMode, written by the UI process): FULL = one
     * notification "Connected · country", speeds, session time, ping, traffic, "Disconnect"; ICON = removed once
     * the tunnel is up (the system's key icon stays). [shown] = our ongoing notification is up and the service is
     * in the foreground.
     */
    @Volatile private var notifyMode = NotifyMode.FULL
    @Volatile private var shown = false
    private val speedMeter = TrafficMeter() // worker thread only
    /** Ping and exit country of the tunnel that is up, for the FULL notification (null = no tunnel; new at every connect). */
    @Volatile private var probe: Probe? = null
    private val probing = AtomicBoolean(false)
    private var quietTicks = 0
    private val trialFiles by lazy { DirTrialFiles(VpnIpc.sessionFile(this).parentFile!!) }

    override fun onCreate() {
        super.onCreate()
        trafficTimer.scheduleWithFixedDelay(::publishTraffic, 1, 1, TimeUnit.SECONDS)
        // the detailed core log grows fast: cut it now and then
        trafficTimer.scheduleWithFixedDelay({ if (state is ConnectionState.Connected) LogFile.trim(VpnIpc.logFile(this)) }, 1, 1, TimeUnit.MINUTES)
        ContextCompat.registerReceiver(
            this, syncReceiver, IntentFilter(VpnIpc.syncAction(this)).apply { addAction(VpnIpc.checkAction(this@AnikaVpnService)); addAction(VpnIpc.whereAction(this@AnikaVpnService)); addAction(VpnIpc.postAction(this@AnikaVpnService));addAction(VpnIpc.sessionAnswerAction(this@AnikaVpnService)); addAction(VpnIpc.notifyModeAction(this@AnikaVpnService)) },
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
        notifyMode = readNotifyMode()
        foreground(AppInfo.TITLE, getString(R.string.vpn_connecting))
        if (action == VpnIpc.ACTION_HOLD) {
            val reason = VpnIpc.holdReasonOf(intent)
            worker.execute { holdAsked(startId, reason) }
            return START_STICKY
        }
        val restore = action == null || action == VpnIpc.ACTION_RESTORE
        worker.execute { connect(startId, auto = action != VpnIpc.ACTION_CONNECT, restore = restore, force = false) }
        return START_STICKY
    }

    /**
     * @param auto no user is waiting: with no network wait for one instead of failing; same session = no restart
     * @param restore only when the tunnel was on in this boot (after a reboot the boot rule decides)
     * @param force restart even when the same session is up (network change)
     * @param asked the UI process has just written the session we asked for (MissingSession: ask only once)
     */
    private fun connect(startId: Int, auto: Boolean, restore: Boolean, force: Boolean, asked: Boolean = false) {
        if (asking != 0) {
            VLog.i(TAG, "session request $asking closed by a newer start")
            asking = 0
        }
        var torrents: TunnelSession? = null // set for a torrent session: a failed start keeps the internet closed
        try {
            if (restore && !VpnIpc.activeThisBoot(this)) {
                VLog.i(TAG,"nothing to restore")
                if (tun == null && heldTun == null && !waiting) { set(ConnectionState.Disconnected); finish(startId) }
                return
            }
            val text = VpnIpc.sessionFile(this).takeIf { it.exists() }?.let { f -> runCatching { f.readText() }.getOrNull() }
            val session = text?.let { TunnelSession.decode(it) }
            if (session == null) {
                if (MissingSession.step(auto, asked) == MissingSession.Step.ASK_UI) return askSession(startId)
                throw IllegalStateException("no saved session")
            }
            torrents = session.takeIf { it.torrents }
            if (auto && !force && tun != null && text == running) {
                VLog.i(TAG,"already running this session")
                return
            }
            // every start comes through here (user, tile, boot, restore, Always-on): a trial that is over gets no tunnel
            val meter = session.account.takeIf { it.isNotEmpty() }?.let { TrialMeter(trialFiles, it, SystemClock::elapsedRealtime) }
            if (meter?.state()?.blocked == true) {
                // nobody looks at the window (Always-on, boot, restore): with the system block on the phone is offline now
                if (TrialStop.notify(auto)) trialStopped(tell = torrents == null)
                throw IllegalStateException(Trial.ENDED_ERROR)
            }
            VpnIpc.markActive(this)
            bindGuard()
            // a tunnel is already up = server switch / network change. Core stuck: the guard starts a clean process
            if (!teardown(keep = true)) return hardExit()
            set(ConnectionState.Connecting)

            val t0 = SystemClock.elapsedRealtime()
            val net = physicalNetwork()
            if (net == null) {
                // a fixed text, not the phone's language: the UI tells the kind of error by it and shows its own words
                if (!auto) throw IllegalStateException(ConnectionErrors.NO_NETWORK_ERROR)
                // no network, the start comes later; a torrent session: what comes with the network must find no open way
                if (torrents != null) establishHeld(session)
                closeOld()
                waiting = true
                status(placeOrName(session.serverName), getString(R.string.vpn_waiting))
                VLog.i(TAG,"no network, waiting")
                return
            }
            waiting = false
            status(placeOrName(session.serverName), getString(R.string.vpn_connecting))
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

            val at = addressesFor(net)
            val b = Builder().setSession(AppInfo.TITLE).setMtu(session.mtu)
                .addAddress(at.v4, TunnelAddresses.PREFIX4).addRoute("0.0.0.0", 0)
                .addDnsServer(at.dns4)
                .setConfigureIntent(openApp())
                .setUnderlyingNetworks(arrayOf(net))
            // IPv6 address and route always: the IPv6 setting "off" is a block rule inside the core (ConfigBuilder),
            // so IPv6 is refused in the tunnel and never left outside it
            b.addAddress(at.v6, TunnelAddresses.PREFIX6).addRoute("::", 0)
            if (Build.VERSION.SDK_INT >= 29) b.setMetered(false)
            val perApp = perApp(b, session)
            val pfd = b.establish() ?: throw IllegalStateException("no VPN permission")
            tun = pfd // set at once: a failure below must close the interface, not leave a dead tunnel
            closeOld() // the new interface has taken over
            noteSystemBlock() // the system answers only while our interface is up: note it even if the core fails below
            val t2 = SystemClock.elapsedRealtime()

            val log = VpnIpc.logFile(this).also { LogFile.rotate(it) } // the log of the tunnel before stays as core.1.log
            // test switch: an empty file files/vpn/debug turns the core log to info (put there over adb only)
            val level = if (File(log.parentFile, "debug").exists()) "info" else session.logLevel
            val config = ConfigBuilder.build(
                session.rowConfig,
                session.copy(logLevel = level).buildOptions(Platform.ANDROID, pinned, null, log.absolutePath, localDns(net))
                    // no SOCKS / HTTP ports: every app can look for open ports of this phone
                    .copy(localProxy = false, addresses = at),
            )
            Anikacore.startWithTunFd(config, pfd.fd.toLong())
            coreUp = true
            trial = meter
            // made only now: it reads the count that the tunnel before wrote in teardown
            allowance = AllowanceMeter.of(trialFiles, session) { System.currentTimeMillis() / 1000 }
            val t3 = SystemClock.elapsedRealtime()

            running = text
            VpnIpc.lastStopFile(this).delete() // a tunnel is up: an old trial stop has nothing more to tell
            speedMeter.reset()
            probe = Probe(session.serverName, SystemClock.elapsedRealtime())
            set(ConnectionState.Connected(session.serverName, System.currentTimeMillis()))
            showConnected()
            Alerts.autoOk(this)
            VLog.i(TAG,"CONNECTED core=${Anikacore.version()} pinned=${pinned.size}/${hosts.size} resolve=${t1 - t0}ms " +
                "establish=${t2 - t1}ms coreStart=${t3 - t2}ms total=${t3 - t0}ms auto=$auto perApp=$perApp")
        } catch (e: Throwable) {
            VLog.e(TAG,"START FAILED: ${e.message}")
            // nobody asked for this start (boot, restore, network change, Always-on): the tunnel is off now and
            // nobody may be looking at the window. The end of the trial or of an allowance has its own notification.
            val message = e.message ?: e.javaClass.simpleName
            if (torrents != null && hold(torrents, message)) return
            if (auto && e.message != Trial.ENDED_ERROR && e.message != Allowance.ENDED_ERROR) Alerts.autoFailed(this, message)
            stopWithError(startId, message)
        }
    }

    /**
     * The torrent [session] has no tunnel ([message] = why): what is up stops and the internet stays closed until the
     * user turns the VPN off: the notification says so and has the button. false = Android did not
     * give us the interface (another VPN app took over, no permission): the caller stops as usual. Worker thread.
     */
    private fun hold(session: TunnelSession, message: String): Boolean {
        waiting = false
        VpnIpc.markActive(this) // this process dies: the guard brings the session back, which ends here again
        bindGuard()
        if (!teardown(keep = true)) { hardExit(); return true }
        val closed = establishHeld(session)
        closeOld()
        if (!closed) return false
        VLog.i(TAG, "torrents: no tunnel ($message), the internet stays closed until the VPN is turned off")
        Alerts.autoOk(this)
        set(ConnectionState.Error(message, held = true))
        showHeld(message)
        return true
    }

    /** The UI process asks for it: the trial or an allowance is over, or the chosen torrent server is gone. */
    private fun holdAsked(startId: Int, reason: String) {
        asking = 0
        val session = runCatching { TunnelSession.decode(VpnIpc.sessionFile(this).readText()) }.getOrNull()
        if (session == null || !hold(session, reason)) stopWithError(startId, reason)
    }

    /** Puts up [heldTun] over the same apps as the tunnel of [session]; the interface before is replaced in one step. */
    private fun establishHeld(session: TunnelSession): Boolean {
        val pfd = try {
            val at = addressesFor(physicalNetwork())
            val b = Builder().setSession(AppInfo.TITLE).setMtu(session.mtu)
                .addAddress(at.v4, TunnelAddresses.PREFIX4).addRoute("0.0.0.0", 0)
                .addAddress(at.v6, TunnelAddresses.PREFIX6).addRoute("::", 0)
                .addDnsServer(at.dns4)
                .setConfigureIntent(openApp())
            if (Build.VERSION.SDK_INT >= 29) b.setMetered(false)
            perApp(b, session, selfOutside = true)
            b.establish()
        } catch (e: Throwable) {
            VLog.e(TAG, "torrents: the internet could not be closed: ${e.message}")
            null
        } ?: return false
        try { heldTun?.close() } catch (_: Throwable) {}
        heldTun = pfd
        return true
    }

    /** "Internet is closed": why, what to do, and "Turn the VPN off"; shown in every notification mode, with one sound. */
    private fun showHeld(message: String) {
        Alerts.channel(this)
        val why = when (message) {
            Trial.ENDED_ERROR -> R.string.vpn_trial_ended
            Allowance.ENDED_ERROR -> R.string.vpn_limit_title
            else -> R.string.vpn_auto_failed
        }
        val text = getString(why) + ". " + getString(R.string.vpn_held_text)
        post(
            ongoing(Alerts.CHANNEL, R.string.vpn_held_off).setSilent(false)
                .setContentTitle(getString(R.string.vpn_held_title)).setContentText(text)
                .setStyle(NotificationCompat.BigTextStyle().bigText(text)).build(),
        )
    }

    /** A start failed: the tunnel stays off and the UI shows [message] (worker thread). */
    private fun stopWithError(startId: Int, message: String) {
        waiting = false
        VpnIpc.clearActive(this)
        unbindGuard()
        val clean = teardown()
        set(ConnectionState.Error(message))
        if (!clean) return hardExit()
        finish(startId)
    }

    /**
     * The system started us (Always-on, worker thread) and there is no session: only the UI process can build one.
     * We stay in the foreground in Connecting and ask it; the answer (or [MissingSession.WAIT_MS] without one)
     * comes to [onSessionAnswer]. Nothing is marked active until a session is there.
     */
    private fun askSession(startId: Int) {
        val id = ++lastRequest
        asking = id
        askStartId = startId
        set(ConnectionState.Connecting)
        foreground(AppInfo.TITLE, getString(R.string.vpn_connecting))
        VLog.i(TAG, "no saved session: asking the app ($id)")
        try {
            sendBroadcast(VpnIpc.sessionRequestIntent(this, id), VpnIpc.permission(this))
        } catch (e: Throwable) {
            VLog.e(TAG, "session request: ${e.message}")
        }
        try {
            trafficTimer.schedule(Runnable { worker.execute { onSessionAnswer(id, null) } }, MissingSession.WAIT_MS, TimeUnit.MILLISECONDS)
        } catch (_: Throwable) {} // service going away
    }

    /** The UI process answered request [id] (answer null = no answer in time). Worker thread. */
    private fun onSessionAnswer(id: Int, answer: String?) {
        if (!MissingSession.current(asking, id)) return // already answered, or a Disconnect / Connect came first
        asking = 0
        VLog.i(TAG, "session request $id: ${answer ?: "no answer in time"}")
        when (MissingSession.outcome(answer)) {
            MissingSession.Outcome.CONNECT -> connect(askStartId, auto = true, restore = false, force = false, asked = true)
            MissingSession.Outcome.TRIAL_ENDED -> {
                trialStopped()
                stopWithError(askStartId, Trial.ENDED_ERROR)
            }
            MissingSession.Outcome.AUTO_FAILED -> {
                Alerts.autoFailed(this, "no session from the app")
                stopWithError(askStartId, ConnectionErrors.AUTO_START_ERROR)
            }
        }
    }

    private fun disconnect(startId: Int) {
        val t0 = SystemClock.elapsedRealtime()
        asking = 0 // a late session answer must not connect after this
        set(ConnectionState.Disconnecting)
        waiting = false
        VpnIpc.clearActive(this) // the user switched it off: nothing to restore (the session file stays for Always-on)
        VpnIpc.lastStopFile(this).delete()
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
        heldNetwork(true)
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

    /** The internet is kept closed ([hold]): the reason on the screen follows the network (worker thread). */
    private fun heldNetwork(present: Boolean) {
        set(ConnectionErrors.onNetwork(state, present) ?: return)
        VLog.i(TAG, if (present) "network is back, the internet stays closed" else "no network, the internet stays closed")
    }

    /** [addresses], new ones when there are none yet or the network [net] (null = no network) uses the same. */
    private fun addressesFor(net: Network?): TunnelAddresses {
        val lp = net?.let { getSystemService(ConnectivityManager::class.java).getLinkProperties(it) }
        val taken = lp?.run {
            linkAddresses.map { LocalNet(it.address, it.prefixLength) } + dnsServers.map { LocalNet(it, it.address.size * 8) } +
                routes.filterNot { it.isDefaultRoute }.map { LocalNet(it.destination.address, it.destination.prefixLength) }
        }.orEmpty()
        addresses?.let { a -> if (taken.none { it.overlaps(InetAddress.getByName(a.v4).address, TunnelAddresses.PREFIX4) }) return a }
        return newTunnelAddresses(taken).also { addresses = it }
    }

    private fun closeOld() {
        try { oldTun?.close() } catch (_: Throwable) {}
        oldTun = null
    }

    /**
     * Stops the core and closes the interface; [keep] = a new tunnel follows at once: the interface stays up as
     * [oldTun] until the new one replaces it. false = the core did not stop in time (process must be replaced).
     */
    private fun teardown(keep: Boolean = false): Boolean {
        running = null
        coreUp = false
        probe = null
        // the trial count takes the core's last numbers before the core goes
        trial?.let { m ->
            trial = null
            runCatching { m.sample(Anikacore.traffic()) }
            m.flush()
        }
        // so does the count of the traffic allowance
        allowance?.let { m ->
            allowance = null
            runCatching { m.sample(Anikacore.trafficByOutbound()) }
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
        if (!keep) addresses = null
        val up = tun ?: heldTun
        if (keep && stop.isAlive.not()) {
            if (up != null) { // else what a start before left in oldTun stays
                closeOld()
                oldTun = up
            }
        } else {
            try { up?.close() } catch (_: Throwable) {}
            closeOld()
        }
        tun = null
        heldTun = null
        return !stop.isAlive
    }

    /** The core is stuck: leave the process. With the active mark set the guard starts a clean one. */
    private fun hardExit() {
        VLog.e(TAG,"core did not stop in ${STOP_GUARD_MS}ms, leaving the process")
        shown = false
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
        shown = false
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
        worker.execute { if (tun != null || heldTun != null) { teardown(); set(ConnectionState.Disconnected) } }
        worker.shutdown()
        super.onDestroy()
    }

    private fun set(s: ConnectionState) {
        state = s
        publish()
        VpnTileService.refresh(this) // also when the UI process is gone (Disconnect from the notification)
    }

    private fun publish() {
        noteSystemBlock() // before the broadcast: the UI reads the file when the state comes
        sendBroadcast(VpnIpc.stateIntent(this, state), VpnIpc.permission(this))
    }

    /**
     * Our app has no kill switch on Android: when a start or a restart after a network change fails, the interface
     * is closed and apps go out directly (a torrent session keeps them closed, [hold]), unless the system blocks them ("Block connections without VPN"). The UI
     * shows whether that is on; only a VpnService can ask (Android 10+). Asked only while our interface is up: with
     * it closed the system answers "off" even when the block is on (seen on the S20), so the last answer stays.
     */
    private fun noteSystemBlock() {
        if (Build.VERSION.SDK_INT < 29 || tun == null) return
        try {
            val v = when {
                isLockdownEnabled -> "lockdown"
                isAlwaysOn -> "always_on"
                else -> "off"
            }
            val f = VpnIpc.systemBlockFile(this)
            if (!f.exists() || f.readText() != v) f.writeText(v)
        } catch (e: Throwable) {
            VLog.e(TAG, "system block: ${e.message}")
        }
    }

    /**
     * Once a second while connected: the core's counters go to the UI (which turns them into speed). Not with
     * the screen off (nobody looks; saves battery). Own thread: the wrapper call never waits for a start / stop.
     */
    private fun publishTraffic() {
        try {
            if (state !is ConnectionState.Connected) return
            val meter = trial
            val screenOn = getSystemService(PowerManager::class.java).isInteractive
            // the detailed notification: once a second, only with the screen on (nobody sees it otherwise)
            val speed = screenOn && notifyMode == NotifyMode.FULL
            if (!screenOn) probe?.paused = true
            countAllowance(screenOn) // before the returns below: it counts with the screen off too
            if (meter == null && !screenOn) return
            // screen off and not a trial account: only a look now and then (the site may say "trial" later)
            if (!screenOn && meter?.state() == null && ++quietTicks % 10 != 0) return
            val counters = Anikacore.traffic()
            if (counters.isEmpty()) return
            if (screenOn) sendBroadcast(VpnIpc.trafficIntent(this, counters), VpnIpc.permission(this))
            if (speed) {
                worker.execute { showSpeed(counters) }
                probeIfDue()
            }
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
        runningTorrents()?.let { if (hold(it, Trial.ENDED_ERROR)) return trialStopped(tell = false) }
        waiting = false
        VpnIpc.clearActive(this)
        unbindGuard()
        val clean = teardown()
        trialStopped()
        set(ConnectionState.Error(Trial.ENDED_ERROR))
        if (!clean) return hardExit()
        finish(-1)
    }

    /**
     * The trial is over and no one may be looking at the window: a notification, and a mark the app
     * reads when it starts (its trial screen opens). With Always-on + "Block connections without VPN" the phone is
     * offline: the notification says so and offers Android's VPN settings. The block is never lifted by the app:
     * the user decides (buy a subscription, or turn the block off there).
     */
    private fun trialStopped(tell: Boolean = true) {
        runCatching { VpnIpc.lastStopFile(this).writeText(TrialStop.MARK) }
            .onFailure { VLog.e(TAG, "last stop: ${it.message}") }
        if (!tell) return // a torrent session: [showHeld] tells
        val notice = TrialStop.notice(lockdownSetting())
        VLog.i(TAG, "trial over: telling the user (${notice.name.lowercase()})")
        when (notice) {
            TrialStop.Notice.BLOCKED -> notifyUser(
                TRIAL_NOTIFICATION_ID, getString(R.string.vpn_trial_ended), getString(R.string.vpn_trial_blocked_text),
                vpnSettings = true,
            )
            TrialStop.Notice.VPN_OFF -> notifyUser(
                TRIAL_NOTIFICATION_ID, getString(R.string.vpn_trial_ended), getString(R.string.vpn_trial_ended_text),
            )
        }
    }

    /** "Block connections without VPN": 1 = on, 0 = off, null = not readable. */
    private fun lockdownSetting(): Int? = runCatching {
        android.provider.Settings.Secure.getInt(contentResolver, LOCKDOWN_SETTING, -1).takeIf { it == 0 || it == 1 }
    }.getOrNull()

    /**
     * The traffic allowance on the timer thread: every second with the screen on, every [ALLOWANCE_QUIET_TICKS] with
     * it off (the core's counters add up, nothing is lost in between).
     */
    private fun countAllowance(screenOn: Boolean) {
        val meter = allowance ?: return
        if (!screenOn && ++allowanceTicks % ALLOWANCE_QUIET_TICKS != 0) return
        try {
            val lines = Anikacore.trafficByOutbound()
            if (allowance !== meter) return // the core was replaced meanwhile: these may be another tunnel's numbers
            val key = meter.sample(lines) ?: return
            worker.execute { limitEnded(meter, key) }
        } catch (e: Throwable) {
            VLog.e(TAG, "allowance: ${e.message}")
        }
    }

    /**
     * The traffic allowance [key] of the row the tunnel is on ran out (worker thread): the tunnel moves to the way out
     * prepared in the session, as on a network change (the old interface stays up until the new one replaces it); with
     * none it stops and stays off. [meter] = the count that said so: asked again every second, only the first counts.
     */
    private fun limitEnded(meter: AllowanceMeter, key: String) {
        if (allowance !== meter) return // already moved or stopped, or another tunnel by now
        val text = running ?: return
        val saved = runCatching { VpnIpc.sessionFile(this).takeIf { it.exists() }?.readText() }.getOrNull()
        if (saved != null && saved != text) return // the user has just picked another server: that start comes next
        val old = TunnelSession.decode(text)
        val from = old?.serverName.orEmpty()
        val next = old?.moved()
        if (next != null && saveMoved(next)) {
            VLog.i(TAG, "traffic allowance used up: moving to the way out")
            meter.moved(key, from, next.serverName)
            connect(-1, auto = true, restore = false, force = true)
            // no network or a failed start: nothing works through the new server yet (a failure has its own notification)
            if (state is ConnectionState.Connected) {
                notifyUser(
                    Alerts.LIMIT_ID, getString(R.string.vpn_limit_title),
                    getString(R.string.vpn_limit_moved_text, placeOrName(next.serverName)),
                )
            }
            return
        }
        VLog.i(TAG, "traffic allowance used up, no way out: stopping the tunnel")
        meter.moved(key, from, "")
        if (old?.torrents == true && hold(old, Allowance.ENDED_ERROR)) return limitStopped(tell = false)
        waiting = false
        VpnIpc.clearActive(this)
        unbindGuard()
        val clean = teardown()
        limitStopped()
        set(ConnectionState.Error(Allowance.ENDED_ERROR))
        if (!clean) return hardExit()
        finish(-1)
    }

    /** The session of the tunnel that is up when it is a torrent one. */
    private fun runningTorrents(): TunnelSession? = running?.let { TunnelSession.decode(it) }?.takeIf { it.torrents }

    /** The moved session becomes the saved one: connect and every later restore read it. false = not written. */
    private fun saveMoved(next: TunnelSession): Boolean = runCatching {
        val text = next.encode()
        VpnIpc.writeSession(this, text, "session.json.vpn.tmp")
        VpnIpc.sessionFile(this).readText() == text
    }.getOrElse { VLog.e(TAG, "moved session: ${it.message}"); false }

    /** The tunnel stopped for the allowance: the mark for the app's next start and a notification, as [trialStopped]. */
    private fun limitStopped(tell: Boolean = true) {
        runCatching { VpnIpc.lastStopFile(this).writeText(TrialStop.LIMIT_MARK) }
            .onFailure { VLog.e(TAG, "last stop: ${it.message}") }
        if (!tell) return
        val blocked = TrialStop.notice(lockdownSetting()) == TrialStop.Notice.BLOCKED
        val text = if (blocked) R.string.vpn_limit_blocked_text else R.string.vpn_limit_ended_text
        notifyUser(Alerts.LIMIT_ID, getString(R.string.vpn_limit_title), getString(text), vpnSettings = blocked)
    }

    /**
     * A one-off notification that opens the app (the tunnel is off and the window may be closed). [vpnSettings]:
     * a second button to Android's VPN list (Always-on and the block are switched there).
     */
    private fun notifyUser(id: Int, title: String, text: String, vpnSettings: Boolean = false) =
        Alerts.show(this, id, title, text, vpnSettings)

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

    /**
     * The phone's own DNS servers for the names of local services that go around the server (BuildOptions.localDns);
     * IPv4 first. None when the user chose a private DNS provider in the system: plain questions would go past it.
     */
    private fun localDns(net: Network): List<String> {
        val lp = getSystemService(ConnectivityManager::class.java).getLinkProperties(net) ?: return emptyList()
        if (Build.VERSION.SDK_INT >= 28 && lp.privateDnsServerName != null) return emptyList()
        return lp.dnsServers.filterNot { it.isLinkLocalAddress || it.isLoopbackAddress }.sortedBy { it !is Inet4Address }.mapNotNull { it.hostAddress }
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
     * Apps no longer on the phone are skipped. Returns what was applied (for the log). [selfOutside] = our own app
     * goes out directly ([heldTun]; with "proxy" it is not in the list anyway).
     */
    private fun perApp(b: Builder, s: TunnelSession, selfOutside: Boolean = false): String {
        fun installed(p: String) = try { packageManager.getApplicationInfo(p, 0); true } catch (_: Throwable) { false }
        val apps = s.apps.filter { it != ANDROID_AUTO && it != packageName && installed(it) }
        if (s.perApp == "proxy" && apps.isNotEmpty()) {
            apps.forEach { b.addAllowedApplication(it) }
            return "proxy:${apps.size}"
        }
        // "proxy" with nothing chosen = no list at all: the whole phone uses the tunnel (never a silent "no VPN")
        val out = (if (s.perApp == "bypass") apps else emptyList()) + listOf(ANDROID_AUTO).filter(::installed)
        out.forEach { b.addDisallowedApplication(it) }
        if (selfOutside) b.addDisallowedApplication(packageName)
        return if (s.perApp == "bypass") "bypass:${apps.size}" else if (s.perApp == "proxy") "proxy:empty=all" else "off"
    }

    private fun openApp(): PendingIntent = PendingIntent.getActivity(
        this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
    )

    /** Ongoing notification with Disconnect; also keeps the service in the foreground (a start command needs it). */
    private fun foreground(title: String, text: String) {
        goForeground(ongoing(CHANNEL).setContentTitle(title).setContentText(text).build())
    }

    /**
     * A status line during a start (worker thread). In ICON mode with no notification up (the tunnel restarts after
     * a network change) nothing is shown: the user chose no notification, and the service stays as it is.
     */
    private fun status(title: String, text: String) {
        if (shown || notifyMode != NotifyMode.ICON) foreground(title, text)
    }

    /** The tunnel is up: the notification the user chose (worker thread). */
    private fun showConnected() {
        val s = state as? ConnectionState.Connected ?: return
        when (notifyMode) {
            NotifyMode.FULL -> post(speedNotification(s, null))
            NotifyMode.ICON -> if (shown) {
                // the system keeps a connected VpnService alive by itself (it is bound to it): the tunnel stays,
                // the key icon in the status bar stays, the notification goes
                shown = false
                stopForeground(STOP_FOREGROUND_REMOVE)
                VLog.i(TAG, "notification removed (mode icon)")
            }
        }
    }

    /** The UI changed the mode in Settings: applied at once, no reconnect (worker thread). */
    private fun applyNotifyMode() {
        val mode = readNotifyMode()
        if (mode == notifyMode) return
        notifyMode = mode
        VLog.i(TAG, "notification mode: ${mode.key}")
        speedMeter.reset()
        when (state) {
            is ConnectionState.Connected -> showConnected()
            // a start is on its way: it shows the right thing when it is up
            else -> {}
        }
    }

    private fun readNotifyMode(): NotifyMode =
        NotifyMode.of(runCatching { VpnIpc.notifyModeFile(this).takeIf { it.exists() }?.readText()?.trim() }.getOrNull())

    /** The detailed notification, once a second with the screen on (worker thread: never races a mode change or a stop). */
    private fun showSpeed(counters: String) {
        if (notifyMode != NotifyMode.FULL) return
        val s = state as? ConnectionState.Connected ?: return
        val t = speedMeter.sample(counters, SystemClock.elapsedRealtime()) ?: return
        post(speedNotification(s, t))
    }

    /**
     * "Connected · Germany" (the row's flag, or the exit seen for the automatic row; "Connected" until it is known),
     * ↓/↑ speed now; expanded: ping and session traffic. Session time: the system counts it from
     * [ConnectionState.Connected.sinceEpochMs] in the header. "Disconnect" comes from [ongoing].
     */
    private fun speedNotification(s: ConnectionState.Connected, t: Traffic?): android.app.Notification {
        if (Build.VERSION.SDK_INT >= 26) {
            getSystemService(NotificationManager::class.java).createNotificationChannel(
                NotificationChannel(SPEED_CHANNEL, getString(R.string.vpn_speed_channel), NotificationManager.IMPORTANCE_LOW),
            )
        }
        val p = probe
        val title = StatusNotice.country(s.serverName, p?.exit)
            ?.let { getString(R.string.vpn_connected_in, countryName(it)) } ?: getString(R.string.vpn_connected)
        // the unit words of the phone's language (ru / uk: "МБ"), as the app's window writes them
        val u = com.anika.vpn.vpn.ByteUnits(getString(R.string.vpn_unit_b), getString(R.string.vpn_unit_kb), getString(R.string.vpn_unit_mb), getString(R.string.vpn_unit_gb))
        val speed = getString(R.string.vpn_speed_text, bytesText(t?.downSpeed ?: 0, u), bytesText(t?.upSpeed ?: 0, u))
        val lines = mutableListOf(speed)
        p?.pingMs?.let { lines += if (it > 0) getString(R.string.vpn_ping, it) else getString(R.string.vpn_ping_none) }
        lines += getString(R.string.vpn_session_traffic, bytesText(t?.down ?: 0, u), bytesText(t?.up ?: 0, u))
        return ongoing(SPEED_CHANNEL)
            .setContentTitle(title).setContentText(speed)
            .setStyle(NotificationCompat.BigTextStyle().bigText(lines.joinToString("\n")))
            .setShowWhen(true).setWhen(s.sinceEpochMs).setUsesChronometer(true)
            .build()
    }

    /**
     * Ping and exit country of one tunnel for the FULL notification. The tick (screen on only) asks [probeIfDue];
     * requests run on their own thread, one at a time.
     */
    private class Probe(serverName: String, startMs: Long) {
        /** null = not measured yet, <= 0 = no answer. */
        @Volatile var pingMs: Int? = null
        @Volatile var exit: String? = null
        @Volatile var nextPing = startMs + StatusNotice.FIRST_MS
        @Volatile var nextExit = if (StatusNotice.needsExit(serverName)) startMs + StatusNotice.FIRST_MS else Long.MAX_VALUE
        /** The screen went off since the last request: a new country waiting for its second answer is forgotten. */
        @Volatile var paused = false
        val tracker = ExitTracker() // probe thread only
    }

    /** Screen on, FULL mode (traffic tick): starts the requests that are due. Never with the screen off. */
    private fun probeIfDue() {
        val p = probe ?: return
        val now = SystemClock.elapsedRealtime()
        val ping = now >= p.nextPing
        val exit = now >= p.nextExit
        if (!ping && !exit) return
        if (!probing.compareAndSet(false, true)) return
        Thread({
            try {
                if (exit) askExit(p)
                if (ping) measurePing(p)
            } catch (e: Throwable) {
                VLog.e(TAG, "notification probe: ${e.message}")
            } finally {
                probing.set(false)
            }
        }, "notice-probe").start()
    }

    /** One round trip through the server, as the "Check" button measures it (probe thread). */
    private fun measurePing(p: Probe) {
        val r = CoreProbes.tunnel()
        if (probe !== p) return // another tunnel by now
        p.pingMs = (r as? TunnelProbe.Http)?.takeIf { it.code == 204 }?.ms ?: -1
        p.nextPing = SystemClock.elapsedRealtime() + StatusNotice.PING_EVERY_MS
        VLog.i(TAG, "notification ping: ${p.pingMs}")
    }

    /** The automatic row: where the tunnel comes out (as Home asks it: shown after two equal answers). Probe thread. */
    private fun askExit(p: Probe) {
        if (p.paused) { p.paused = false; p.tracker.resumed() }
        val code = CoreProbes.exitCountry()
        if (probe !== p) return
        if (p.tracker.feed(code)) {
            p.exit = p.tracker.shown
            VLog.i(TAG, "notification country: ${p.exit}")
        }
        p.nextExit = SystemClock.elapsedRealtime() + p.tracker.nextDelayMs()
    }

    private fun ongoing(channel: String, stopWord: Int = R.string.vpn_disconnect): NotificationCompat.Builder {
        if (Build.VERSION.SDK_INT >= 26 && channel == CHANNEL) {
            getSystemService(NotificationManager::class.java).createNotificationChannel(
                NotificationChannel(CHANNEL, getString(R.string.vpn_channel), NotificationManager.IMPORTANCE_LOW),
            )
        }
        val stop = PendingIntent.getService(
            this, 1, Intent(this, AnikaVpnService::class.java).setAction(VpnIpc.ACTION_DISCONNECT), PendingIntent.FLAG_IMMUTABLE,
        )
        return NotificationCompat.Builder(this, channel)
            .setSmallIcon(R.drawable.ic_vpn)
            .setOngoing(true).setOnlyAlertOnce(true).setSilent(true).setContentIntent(openApp())
            .addAction(0, getString(stopWord), stop)
            .setForegroundServiceBehavior(NotificationCompat.FOREGROUND_SERVICE_IMMEDIATE)
    }

    /**
     * Shows [n] as our one ongoing notification: an update when it is up, else back to the foreground (NONE ->
     * NORMAL / SPEED while connected). If the system refuses the foreground now, a plain notification still shows.
     */
    private fun post(n: android.app.Notification) {
        if (shown) getSystemService(NotificationManager::class.java).notify(NOTIFICATION_ID, n)
        else goForeground(n)
    }

    /** Every start command must reach this (startForegroundService), also when the service is in the foreground already. */
    private fun goForeground(n: android.app.Notification) {
        try {
            if (Build.VERSION.SDK_INT >= 34) startForeground(NOTIFICATION_ID, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
            else startForeground(NOTIFICATION_ID, n)
            shown = true
        } catch (e: Throwable) {
            VLog.e(TAG, "foreground: ${e.message}")
            runCatching { getSystemService(NotificationManager::class.java).notify(NOTIFICATION_ID, n) }
        }
    }

    private companion object {
        const val TAG = "AnikaVpn"
        const val CHANNEL = "vpn_status"
        const val SPEED_CHANNEL = "vpn_speed"
        const val NOTIFICATION_ID = 1
        const val TRIAL_NOTIFICATION_ID = Alerts.TRIAL_ID
        /** With the screen off the traffic allowance is counted every this many ticks (seconds). */
        const val ALLOWANCE_QUIET_TICKS = 10
        /** Settings.Secure.ALWAYS_ON_VPN_LOCKDOWN (hidden in the SDK, readable by apps). */
        const val LOCKDOWN_SETTING = "always_on_vpn_lockdown"
        const val STOP_GUARD_MS = 5000L
        const val ANDROID_AUTO = "com.google.android.projection.gearhead"

        /**
         * Our life token: the guard watches it and learns at once when this process dies. One per process, not
         * per service object (the service is re-created at every connect; a new token each time made the guard
         * collect one death watcher per connect).
         */
        val life = Binder()
    }
}
