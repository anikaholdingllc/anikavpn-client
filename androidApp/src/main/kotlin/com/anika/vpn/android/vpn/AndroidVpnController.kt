package com.anika.vpn.android.vpn

import android.app.AppOpsManager
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.net.Uri
import android.net.VpnService
import android.os.Handler
import android.os.Looper
import android.os.PowerManager
import android.os.Process
import android.os.SystemClock
import android.provider.Settings
import android.util.Log
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.core.content.ContextCompat
import androidx.core.graphics.drawable.toBitmap
import com.anika.vpn.domain.ConnectionState
import com.anika.vpn.domain.InstalledApp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import com.anika.vpn.vpn.CheckResult
import com.anika.vpn.vpn.ConnectionCheck
import com.anika.vpn.vpn.Traffic
import com.anika.vpn.vpn.TrafficMeter
import kotlinx.coroutines.CompletableDeferred
import com.anika.vpn.vpn.TunnelSession
import com.anika.vpn.vpn.VpnController
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import java.io.File

/** UI-process side of the VPN layer: sends commands to AnikaVpnService and mirrors its state. */
class AndroidVpnController(private val ctx: Context) : VpnController {
    private val _state = MutableStateFlow<ConnectionState>(ConnectionState.Disconnected)
    override val state: StateFlow<ConnectionState> = _state
    override val canAutostart = true

    /** Set by MainActivity: shows the system "allow VPN" dialog. */
    var permissionLauncher: ((Intent) -> Unit)? = null
    private var pending: TunnelSession? = null

    private val main = Handler(Looper.getMainLooper())
    private var answered = false

    private val meter = TrafficMeter()
    private val _traffic = MutableStateFlow<Traffic?>(null)
    override val traffic: StateFlow<Traffic?> = _traffic

    init {
        ContextCompat.registerReceiver(
            ctx, object : BroadcastReceiver() {
                override fun onReceive(c: Context, i: Intent) {
                    if (i.action == VpnIpc.checkResultAction(ctx)) {
                        checkWaiter?.complete(ConnectionCheck.decode(VpnIpc.checkResultOf(i)) ?: CheckResult.ServerUnreachable)
                        return
                    }
                    if (i.action == VpnIpc.trafficAction(ctx)) {
                        if (_state.value is ConnectionState.Connected) {
                            meter.sample(VpnIpc.countersOf(i), SystemClock.elapsedRealtime())?.let { _traffic.value = it }
                        }
                        return
                    }
                    answered = true
                    val s = VpnIpc.stateOf(i)
                    // another tunnel (or none): its numbers start from 0
                    if (s != _state.value) { meter.reset(); _traffic.value = null }
                    _state.value = s
                }
            },
            IntentFilter(VpnIpc.stateAction(ctx)).apply { addAction(VpnIpc.trafficAction(ctx)); addAction(VpnIpc.checkResultAction(ctx)) },
            VpnIpc.permission(ctx), null, ContextCompat.RECEIVER_NOT_EXPORTED,
        )
        sync()
    }

    @Volatile private var checkWaiter: CompletableDeferred<CheckResult>? = null

    /** The service runs the check (it knows the core's local port) and answers by broadcast; no answer = no service. */
    override suspend fun checkConnection(): CheckResult {
        val waiter = CompletableDeferred<CheckResult>()
        checkWaiter = waiter
        ctx.sendBroadcast(Intent(VpnIpc.checkAction(ctx)).setPackage(ctx.packageName), VpnIpc.permission(ctx))
        return withTimeoutOrNull(CHECK_WAIT_MS) { waiter.await() } ?: CheckResult.ServerUnreachable
    }


    /**
     * Asks the service for its state (app start, window shown again). A running service answers at once;
     * no answer = the service is not there, so a "connected" left on the screen is wrong and is cleared.
     */
    fun sync() {
        answered = false
        ctx.sendBroadcast(Intent(VpnIpc.syncAction(ctx)).setPackage(ctx.packageName), VpnIpc.permission(ctx))
        main.postDelayed({
            val s = _state.value
            if (!answered && (s is ConnectionState.Connected || s == ConnectionState.Connecting || s == ConnectionState.Disconnecting)) {
                _state.value = ConnectionState.Disconnected
            }
        }, SYNC_WAIT_MS)
    }

    /** The state as the service reports it right now (tile tap in a fresh process). Main thread. */
    suspend fun freshState(): ConnectionState {
        sync()
        withTimeoutOrNull(FRESH_WAIT_MS) { while (!answered) delay(20) }
        return if (answered) _state.value else ConnectionState.Disconnected
    }

    override val canPerApp = true

    /** Apps that can use the network, without our own; user apps first, then by name. */
    override suspend fun installedApps(): List<InstalledApp> = withContext(Dispatchers.Default) {
        val pm = ctx.packageManager
        pm.getInstalledApplications(0).asSequence()
            .filter { it.packageName != ctx.packageName && it.packageName != ANDROID_AUTO } // Android Auto: always outside
            .filter { pm.checkPermission(android.Manifest.permission.INTERNET, it.packageName) == PackageManager.PERMISSION_GRANTED }
            .map {
                val system = it.flags and ApplicationInfo.FLAG_SYSTEM != 0 && it.flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP == 0
                InstalledApp(it.packageName, pm.getApplicationLabel(it).toString(), system)
            }
            .sortedWith(compareBy<InstalledApp> { it.system }.thenBy { it.label.lowercase() })
            .toList()
    }

    override suspend fun appIcon(packageName: String, sizePx: Int): ImageBitmap? = withContext(Dispatchers.IO) {
        runCatching { ctx.packageManager.getApplicationIcon(packageName).toBitmap(sizePx, sizePx).asImageBitmap() }.getOrNull()
    }

    private val _blocked = MutableStateFlow(false)
    override val permissionBlocked: StateFlow<Boolean> = _blocked

    override fun dismissPermissionBlocked() {
        _blocked.value = false
    }

    override fun openAppSettings() {
        _blocked.value = false
        val i = Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.fromParts("package", ctx.packageName, null))
        runCatching { ctx.startActivity(i.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)) }
    }

    override val canBattery = true
    private val _batteryLimited = MutableStateFlow(batteryLimitedNow())
    override val batteryLimited: StateFlow<Boolean> = _batteryLimited

    /** Reads the battery state again (MainActivity.onResume: the user may come back from the system page). */
    fun refreshBattery() {
        _batteryLimited.value = batteryLimitedNow()
    }

    private fun batteryLimitedNow(): Boolean {
        val pm = ctx.getSystemService(PowerManager::class.java) ?: return false
        return !pm.isIgnoringBatteryOptimizations(ctx.packageName)
    }

    /** The system question for our app (REQUEST_IGNORE_BATTERY_OPTIMIZATIONS); already allowed = the list. */
    override fun openBatterySettings() {
        val i = if (_batteryLimited.value) {
            Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS, Uri.fromParts("package", ctx.packageName, null))
        } else {
            Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS)
        }
        runCatching { ctx.startActivity(i.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)) }
            .onFailure { openAppSettings() }
    }

    private var askedAt = 0L

    override fun connect(session: TunnelSession) {
        val ask = VpnService.prepare(ctx)
        if (ask == null) return start(session, VpnIpc.ACTION_CONNECT)
        val launcher = permissionLauncher
        if (launcher == null) {
            _state.value = ConnectionState.Error("VPN permission is not granted")
            return
        }
        pending = session
        askedAt = SystemClock.elapsedRealtime()
        launcher(ask)
    }

    /** Start without the window (tile): only when the VPN permission is already there. */
    fun connectQuietly(session: TunnelSession): Boolean {
        if (VpnService.prepare(ctx) != null) return false
        start(session, VpnIpc.ACTION_CONNECT)
        return true
    }

    /** Boot: starts only when the VPN permission is already there (no window to ask in). */
    fun autostart(session: TunnelSession): Boolean {
        if (VpnService.prepare(ctx) != null) return false
        start(session, VpnIpc.ACTION_AUTOSTART)
        return true
    }

    fun onPermissionResult(granted: Boolean) {
        val session = pending
        pending = null
        if (granted && session != null) return start(session, VpnIpc.ACTION_CONNECT)
        _state.value = ConnectionState.Error("VPN permission denied")
        // Xiaomi / HyperOS can refuse without showing the system dialog (MIUI + appop activate_vpn):
        // a "no" that came back faster than a person can answer, and the permission is still missing.
        val quick = fakeMiui() || SystemClock.elapsedRealtime() - askedAt < NO_DIALOG_MS
        if (isMiui() && quick && !vpnOpAllowed()) {
            Log.i(TAG, "VPN dialog did not appear (MIUI): showing the hint")
            _blocked.value = true
        }
    }

    /** Test switch (debug builds, put over adb): file files/vpn/miui = behave as a Xiaomi whose dialog did not appear. */
    private fun fakeMiui() = debuggable && File(VpnIpc.sessionFile(ctx).parentFile, "miui").exists()

    private fun isMiui(): Boolean {
        if (fakeMiui()) return true
        return runCatching {
            val c = Class.forName("android.os.SystemProperties")
            (c.getMethod("get", String::class.java).invoke(null, "ro.miui.ui.version.name") as String).isNotEmpty()
        }.getOrDefault(false)
    }

    private fun vpnOpAllowed(): Boolean = runCatching {
        val ops = ctx.getSystemService(AppOpsManager::class.java)
        @Suppress("DEPRECATION")
        ops.checkOpNoThrow("android:activate_vpn", Process.myUid(), ctx.packageName) == AppOpsManager.MODE_ALLOWED
    }.getOrDefault(false)

    private val debuggable get() = ctx.applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE != 0

    private fun start(session: TunnelSession, action: String) {
        answered = true // a start is on its way: a pending sync check must not clear the state
        _state.value = ConnectionState.Connecting
        // whole file or nothing: the service never reads a half-written session
        val file = VpnIpc.sessionFile(ctx)
        val tmp = File(file.parentFile, file.name + ".tmp")
        tmp.writeText(session.encode())
        if (!tmp.renameTo(file)) { file.delete(); tmp.renameTo(file) }
        ContextCompat.startForegroundService(ctx, Intent(ctx, AnikaVpnService::class.java).setAction(action))
    }

    override fun disconnect() {
        pending = null
        ctx.startService(Intent(ctx, AnikaVpnService::class.java).setAction(VpnIpc.ACTION_DISCONNECT))
    }

    private companion object {
        const val SYNC_WAIT_MS = 1500L
        const val NO_DIALOG_MS = 700L
        const val FRESH_WAIT_MS = 500L
        /** Longer than the slowest check: tunnel request (2 + 5 s) and the look outside (4 s). */
        const val CHECK_WAIT_MS = 15_000L
        const val ANDROID_AUTO = "com.google.android.projection.gearhead"
        const val TAG = "AnikaVpn"
    }
}
