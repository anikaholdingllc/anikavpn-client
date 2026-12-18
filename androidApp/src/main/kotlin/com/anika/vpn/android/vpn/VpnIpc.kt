package com.anika.vpn.android.vpn

import android.content.Context
import android.content.Intent
import com.anika.vpn.domain.ConnectionState
import java.io.File

/**
 * Contract between the UI process and the `:vpn` process: commands = service intents,
 * state = broadcasts inside our package protected by a signature permission.
 */
object VpnIpc {
    const val ACTION_CONNECT = "connect"
    const val ACTION_DISCONNECT = "disconnect"

    /** Guard / app update: bring back the session that was on in this boot. */
    const val ACTION_RESTORE = "restore"

    /** Boot with the autostart setting on: like connect, but nobody is waiting (no network = wait for it). */
    const val ACTION_AUTOSTART = "autostart"

    /**
     * The "active" mark: exists while the user wants the tunnel on (written at start, removed at Disconnect /
     * revoke / failed start). Holds the boot count: after a reboot the mark is stale and the boot rule decides.
     */
    private fun activeFile(c: Context) = File(File(c.filesDir, "vpn").apply { mkdirs() }, "active")

    private fun bootCount(c: Context) =
        android.provider.Settings.Global.getInt(c.contentResolver, android.provider.Settings.Global.BOOT_COUNT, -1)

    fun markActive(c: Context) = activeFile(c).writeText(bootCount(c).toString())

    fun clearActive(c: Context) { activeFile(c).delete() }

    fun activeThisBoot(c: Context): Boolean =
        runCatching { activeFile(c).readText().trim() == bootCount(c).toString() }.getOrDefault(false)

    /** Declared in the manifest with protectionLevel=signature: no other app can send or read our state. */
    fun permission(c: Context) = "${c.packageName}.permission.INTERNAL_BROADCAST"

    /** `:vpn` -> UI: current state. */
    fun stateAction(c: Context) = "${c.packageName}.vpn.STATE"

    /** `:vpn` -> UI, once a second while connected and the screen is on: the core's counters. */
    fun trafficAction(c: Context) = "${c.packageName}.vpn.TRAFFIC"

    fun trafficIntent(c: Context, counters: String): Intent =
        Intent(trafficAction(c)).setPackage(c.packageName).putExtra(COUNTERS, counters)

    fun countersOf(i: Intent): String = i.getStringExtra(COUNTERS).orEmpty()

    private const val COUNTERS = "counters"

    /** UI -> `:vpn`: "tell me the state" (answered only when the service is alive; nothing is started). */
    fun syncAction(c: Context) = "${c.packageName}.vpn.SYNC"

    /** UI -> `:vpn`: Home "Check" button (answered only while the service is alive). */
    fun checkAction(c: Context) = "${c.packageName}.vpn.CHECK"

    /** `:vpn` -> UI: the answer, as ConnectionCheck.encode. */
    fun checkResultAction(c: Context) = "${c.packageName}.vpn.CHECK_RESULT"

    fun checkResultIntent(c: Context, result: String): Intent =
        Intent(checkResultAction(c)).setPackage(c.packageName).putExtra(RESULT, result)

    fun checkResultOf(i: Intent): String = i.getStringExtra(RESULT).orEmpty()

    private const val RESULT = "result"

    /** The last session (TunnelSession JSON, holds keys). Written by the UI, read by the service; kept for Always-on. */
    fun sessionFile(c: Context) = File(File(c.filesDir, "vpn").apply { mkdirs() }, "session.json")

    /**
     * geoip.dat / geosite.dat for the core (shipped inside the APK, unpacked to the files dir).
     * Bundled set: assets\geo, filled by app\tools\update-geo.ps1; version.txt = release tag. Unpacked again
     * when the bundled version differs (first start, app update) or a file is missing.
     */
    fun geoDir(c: Context): File {
        val dir = File(c.filesDir, "geo").apply { mkdirs() }
        val names = listOf("geoip.dat", "geosite.dat")
        val bundled = c.assets.open("geo/version.txt").use { it.readBytes().decodeToString().trim() }
        val mark = File(dir, "version.txt")
        val current = mark.takeIf { it.exists() }?.readText()?.trim()
        if (current == bundled && names.all { File(dir, it).exists() }) return dir
        mark.delete() // written last: an interrupted copy is repeated on the next start
        for (n in names) {
            val tmp = File(dir, "$n.tmp")
            c.assets.open("geo/$n").use { i -> tmp.outputStream().use { o -> i.copyTo(o, 1 shl 16) } }
            File(dir, n).delete()
            if (!tmp.renameTo(File(dir, n))) throw IllegalStateException("cannot unpack $n")
        }
        mark.writeText(bundled)
        return dir
    }

    fun logFile(c: Context) = File(File(c.filesDir, "vpn").apply { mkdirs() }, "core.log")

    fun stateIntent(c: Context, s: ConnectionState): Intent = Intent(stateAction(c)).setPackage(c.packageName).apply {
        when (s) {
            ConnectionState.Disconnected -> putExtra(STATE, "disconnected")
            ConnectionState.Connecting -> putExtra(STATE, "connecting")
            ConnectionState.Disconnecting -> putExtra(STATE, "disconnecting")
            is ConnectionState.Connected -> {
                putExtra(STATE, "connected"); putExtra(SERVER, s.serverName); putExtra(SINCE, s.sinceEpochMs)
            }
            is ConnectionState.Error -> { putExtra(STATE, "error"); putExtra(MESSAGE, s.message) }
        }
    }

    fun stateOf(i: Intent): ConnectionState = when (i.getStringExtra(STATE)) {
        "connecting" -> ConnectionState.Connecting
        "disconnecting" -> ConnectionState.Disconnecting
        "connected" -> ConnectionState.Connected(i.getStringExtra(SERVER).orEmpty(), i.getLongExtra(SINCE, 0))
        "error" -> ConnectionState.Error(i.getStringExtra(MESSAGE).orEmpty())
        else -> ConnectionState.Disconnected
    }

    private const val STATE = "state"
    private const val SERVER = "server"
    private const val SINCE = "since"
    private const val MESSAGE = "message"
}
