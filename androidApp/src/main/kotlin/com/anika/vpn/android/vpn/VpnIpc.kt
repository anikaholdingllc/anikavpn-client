package com.anika.vpn.android.vpn

import android.content.Context
import android.content.Intent
import com.anika.vpn.domain.ConnectionState
import com.anika.vpn.domain.NotifyMode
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

    /** No tunnel for the saved torrent session ([MESSAGE] = why): the internet stays closed (VpnController.hold). */
    const val ACTION_HOLD = "hold"

    fun holdIntent(c: Context, reason: String): Intent =
        Intent(c, AnikaVpnService::class.java).setAction(ACTION_HOLD).putExtra(MESSAGE, reason)

    fun holdReasonOf(i: Intent): String = i.getStringExtra(MESSAGE).orEmpty()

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

    /** UI -> `:vpn`: "which country does the tunnel come out in" (answered only while the service is alive). */
    fun whereAction(c: Context) = "${c.packageName}.vpn.WHERE"

    /** UI -> `:vpn`: "POST this through the core" (server reports; answered only while the service is alive). */
    fun postAction(c: Context) = "${c.packageName}.vpn.POST"

    /** `:vpn` -> UI: the HTTP status, 0 = no answer, [NOT_SENT] = no tunnel. */
    fun postResultAction(c: Context) = "${c.packageName}.vpn.POST_RESULT"

    const val NOT_SENT = -1

    fun postIntent(c: Context, id: Int, url: String, headers: Map<String, String>, json: String): Intent =
        Intent(postAction(c)).setPackage(c.packageName).putExtra(REQUEST, id).putExtra(URL, url).putExtra(BODY, json)
            .putExtra(HEADER_NAMES, headers.keys.toTypedArray()).putExtra(HEADER_VALUES, headers.values.toTypedArray())

    fun postUrlOf(i: Intent): String = i.getStringExtra(URL).orEmpty()

    fun postBodyOf(i: Intent): String = i.getStringExtra(BODY).orEmpty()

    fun postHeadersOf(i: Intent): Map<String, String> =
        i.getStringArrayExtra(HEADER_NAMES).orEmpty().zip(i.getStringArrayExtra(HEADER_VALUES).orEmpty()).toMap()

    fun postResultIntent(c: Context, id: Int, code: Int): Intent =
        Intent(postResultAction(c)).setPackage(c.packageName).putExtra(REQUEST, id).putExtra(RESULT, code)

    fun postCodeOf(i: Intent): Int = i.getIntExtra(RESULT, NOT_SENT)

    private const val URL = "url"
    private const val BODY = "body"
    private const val HEADER_NAMES = "header-names"
    private const val HEADER_VALUES = "header-values"

    /** `:vpn` -> UI: the country code, "" = not known. */
    fun whereResultAction(c: Context) = "${c.packageName}.vpn.WHERE_RESULT"

    fun whereResultIntent(c: Context, code: String): Intent =
        Intent(whereResultAction(c)).setPackage(c.packageName).putExtra(RESULT, code)

    /**
     * The notification while the VPN is on (domain.NotifyMode.key: "full" / "icon"; an old "normal" / "speed" /
     * "none" still reads). Written by the UI from the saved setting (at its start and on every change), read by the
     * service at each start; no file = NotifyMode.DEFAULT.
     */
    fun notifyModeFile(c: Context) = File(File(c.filesDir, "vpn").apply { mkdirs() }, "notify-mode")

    /** UI -> `:vpn`: the choice changed; a running service rebuilds or removes its notification (no reconnect). */
    fun notifyModeAction(c: Context) = "${c.packageName}.vpn.NOTIFY_MODE"

    /** UI process: saves [mode] for the service, then tells a running one (sent with [permission]). */
    fun writeNotifyMode(c: Context, mode: NotifyMode) {
        val file = notifyModeFile(c)
        val tmp = File(file.parentFile, file.name + ".tmp")
        tmp.writeText(mode.key)
        if (!tmp.renameTo(file)) { file.delete(); tmp.renameTo(file) }
        c.sendBroadcast(Intent(notifyModeAction(c)).setPackage(c.packageName).putExtra(MODE, mode.key), permission(c))
    }

    /** Service side: the mode of a [notifyModeAction] broadcast. */
    fun notifyModeOf(i: Intent): NotifyMode = NotifyMode.of(i.getStringExtra(MODE))

    /** Service side: the saved mode (the file), NotifyMode.DEFAULT when none. */
    fun readNotifyMode(c: Context): NotifyMode =
        NotifyMode.of(runCatching { notifyModeFile(c).readText().trim() }.getOrNull())

    private const val MODE = "mode"

    /** The last session (TunnelSession JSON, holds keys). Written by the UI, read by the service; kept for Always-on. */
    fun sessionFile(c: Context) = File(File(c.filesDir, "vpn").apply { mkdirs() }, "session.json")

    /**
     * Whole file or nothing, so the service never reads a half-written session. The UI process writes it; the
     * service only when a traffic allowance moves the tunnel, with its own [tmpName] (two writers, two files).
     */
    fun writeSession(c: Context, text: String, tmpName: String = "session.json.tmp") {
        val file = sessionFile(c)
        val tmp = File(file.parentFile, tmpName)
        tmp.writeText(text)
        if (!tmp.renameTo(file)) { file.delete(); tmp.renameTo(file) }
    }

    /**
     * `:vpn` -> UI (SessionRequestReceiver, a manifest receiver: the UI process may not run yet): an automatic
     * start found no session, write one (MissingSession). Explicit to our receiver.
     */
    fun sessionRequestAction(c: Context) = "${c.packageName}.vpn.SESSION_REQUEST"

    fun sessionRequestIntent(c: Context, id: Int): Intent =
        Intent(sessionRequestAction(c)).setClassName(c.packageName, SessionRequestReceiver::class.java.name).putExtra(REQUEST, id)

    /** UI -> `:vpn`: the answer (MissingSession.READY / NONE / TRIAL) for request [REQUEST]. */
    fun sessionAnswerAction(c: Context) = "${c.packageName}.vpn.SESSION_ANSWER"

    fun sessionAnswerIntent(c: Context, id: Int, answer: String): Intent =
        Intent(sessionAnswerAction(c)).setPackage(c.packageName).putExtra(REQUEST, id).putExtra(RESULT, answer)

    fun requestOf(i: Intent): Int = i.getIntExtra(REQUEST, 0)

    fun answerOf(i: Intent): String = i.getStringExtra(RESULT).orEmpty()

    private const val REQUEST = "request"

    /**
     * geoip.dat / geosite.dat / blocked.dat for the core (shipped inside the APK, unpacked to the files dir).
     * Bundled set: assets\geo, filled by app\tools\update-geo.ps1; version.txt = the release tags. Unpacked again
     * when the bundled version differs (first start, app update) or a file is missing.
     */
    fun geoDir(c: Context): File {
        val dir = File(c.filesDir, "geo").apply { mkdirs() }
        val names = listOf("geoip.dat", "geosite.dat", "blocked.dat")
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

    /**
     * What the system says about Always-on / "Block connections without VPN" for our app: "off", "always_on" or
     * "lockdown". Only a VpnService can ask (Android 10+), so the service writes it on every state report.
     */
    fun systemBlockFile(c: Context) = File(File(c.filesDir, "vpn").apply { mkdirs() }, "system-block")

    /** The service's mark of a stop the user must hear about (TrialStop.MARK); the UI reads it at its start. */
    fun lastStopFile(c: Context) = File(File(c.filesDir, "vpn").apply { mkdirs() }, "last-stop")

    fun logFile(c: Context) = File(File(c.filesDir, "vpn").apply { mkdirs() }, "core.log")

    fun stateIntent(c: Context, s: ConnectionState): Intent = Intent(stateAction(c)).setPackage(c.packageName).apply {
        when (s) {
            ConnectionState.Disconnected -> putExtra(STATE, "disconnected")
            ConnectionState.Connecting -> putExtra(STATE, "connecting")
            ConnectionState.Disconnecting -> putExtra(STATE, "disconnecting")
            is ConnectionState.Connected -> {
                putExtra(STATE, "connected"); putExtra(SERVER, s.serverName); putExtra(SINCE, s.sinceEpochMs)
            }
            is ConnectionState.Error -> { putExtra(STATE, "error"); putExtra(MESSAGE, s.message); putExtra(HELD, s.held) }
        }
    }

    fun stateOf(i: Intent): ConnectionState = when (i.getStringExtra(STATE)) {
        "connecting" -> ConnectionState.Connecting
        "disconnecting" -> ConnectionState.Disconnecting
        "connected" -> ConnectionState.Connected(i.getStringExtra(SERVER).orEmpty(), i.getLongExtra(SINCE, 0))
        "error" -> ConnectionState.Error(i.getStringExtra(MESSAGE).orEmpty(), i.getBooleanExtra(HELD, false))
        else -> ConnectionState.Disconnected
    }

    private const val STATE = "state"
    private const val SERVER = "server"
    private const val SINCE = "since"
    private const val MESSAGE = "message"
    private const val HELD = "held"
}
