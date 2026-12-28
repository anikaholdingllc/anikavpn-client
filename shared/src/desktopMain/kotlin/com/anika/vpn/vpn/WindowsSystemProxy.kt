package com.anika.vpn.vpn

import com.sun.jna.Library
import com.sun.jna.Memory
import com.sun.jna.Native
import com.sun.jna.Pointer
import com.sun.jna.ptr.IntByReference
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import java.io.File
import java.lang.ref.Reference
import java.net.InetAddress
import java.net.ServerSocket

@Suppress("FunctionName")
private interface WinInet : Library {
    fun InternetQueryOptionW(handle: Pointer?, option: Int, buffer: Pointer, size: IntByReference): Boolean
    fun InternetSetOptionW(handle: Pointer?, option: Int, buffer: Pointer?, size: Int): Boolean
}

@Suppress("FunctionName")
private interface Kernel32Free : Library {
    fun GlobalFree(memory: Pointer): Pointer?
}

/**
 * The user's Windows proxy settings ("LAN settings"; browsers and most apps follow them).
 * [flags]: 1 direct, 2 proxy [server], 4 script [pacUrl], 8 detect automatically.
 */
@Serializable
internal data class ProxySettings(val flags: Int, val server: String = "", val bypass: String = "", val pacUrl: String = "")

/** What was there before us + the server we set ([applied]): enough to put things back, also after a crash. */
@Serializable
private data class ProxySnapshot(val old: ProxySettings, val applied: String)

/**
 * System-proxy mode (snapshot file, restore at the next start after a crash, no
 * administrator rights). Instead of writing the registry values and notifying wininet, this goes through wininet's own call
 * (per-connection options), which also switches a proxy script / auto-detect off while we are on and tells
 * running apps at once. Raw x64 layouts: INTERNET_PER_CONN_OPTION_LISTW = 32 bytes, INTERNET_PER_CONN_OPTIONW = 16.
 */
internal object WindowsSystemProxy {
    private val inet by lazy { Native.load("wininet", WinInet::class.java) }
    private val kernel by lazy { Native.load("kernel32", Kernel32Free::class.java) }
    private val json = Json { ignoreUnknownKeys = true }

    /** Local names and private networks never go to the proxy. */
    const val BYPASS = "localhost;127.*;10.*;172.16.*;172.17.*;172.18.*;172.19.*;172.20.*;172.21.*;172.22.*;" +
        "172.23.*;172.24.*;172.25.*;172.26.*;172.27.*;172.28.*;172.29.*;172.30.*;172.31.*;192.168.*;<local>"

    fun read(): ProxySettings? = query(OPTION_FLAGS_UI) ?: query(OPTION_FLAGS)

    private fun query(flagsOption: Int): ProxySettings? {
        val ids = intArrayOf(flagsOption, OPTION_SERVER, OPTION_BYPASS, OPTION_PAC_URL)
        val options = Memory(16L * ids.size).apply { clear() }
        ids.forEachIndexed { i, id -> options.setInt(16L * i, id) }
        val list = list(options, ids.size)
        if (!inet.InternetQueryOptionW(null, PER_CONNECTION_OPTION, list, IntByReference(32))) return null
        fun text(i: Int): String {
            val p = options.getPointer(16L * i + 8) ?: return ""
            return p.getWideString(0).also { kernel.GlobalFree(p) }
        }
        return ProxySettings(options.getInt(8), text(1), text(2), text(3))
    }

    fun write(s: ProxySettings): Boolean {
        val texts = listOf(s.server, s.bypass, s.pacUrl).map { t -> Memory((t.length + 1) * 2L).apply { setWideString(0, t) } }
        val options = Memory(64).apply { clear() }
        options.setInt(0, OPTION_FLAGS)
        options.setInt(8, s.flags)
        listOf(OPTION_SERVER, OPTION_BYPASS, OPTION_PAC_URL).forEachIndexed { i, id ->
            options.setInt(16L * (i + 1), id)
            options.setPointer(16L * (i + 1) + 8, texts[i])
        }
        val ok = inet.InternetSetOptionW(null, PER_CONNECTION_OPTION, list(options, 4), 32)
        Reference.reachabilityFence(texts)
        // running apps read the settings again
        inet.InternetSetOptionW(null, SETTINGS_CHANGED, null, 0)
        inet.InternetSetOptionW(null, REFRESH, null, 0)
        return ok
    }

    private fun list(options: Memory, count: Int) = Memory(32).apply {
        clear()
        setInt(0, 32)
        setInt(16, count)
        setPointer(24, options)
    }

    /**
     * Points Windows at [server] ("127.0.0.1:port"). The settings of before go to [file] first; a file that is
     * already there holds the real old settings and keeps them. null = done, else the error text.
     */
    @Synchronized
    fun apply(server: String, file: File): String? {
        val now = read() ?: return "cannot read the Windows proxy settings"
        val old = decode(file)?.old ?: now
        file.writeText(json.encodeToString(ProxySnapshot.serializer(), ProxySnapshot(old, server)))
        if (!write(ProxySettings(FLAG_DIRECT or FLAG_PROXY, server, BYPASS, ""))) {
            file.delete()
            return "cannot change the Windows proxy settings"
        }
        return null
    }

    /**
     * Puts back the settings saved in [file] (no file = nothing to do). Settings that are no longer ours stay:
     * the user or another app changed them meanwhile. Called at stop, at exit and at every start (crash).
     */
    @Synchronized
    fun restore(file: File) {
        if (!file.exists()) return
        val snap = decode(file)
        val now = read()
        val ours = snap != null && now != null && now.server == snap.applied && (now.flags and FLAG_PROXY) != 0
        if (ours && !write(snap!!.old)) return // keep the file: the next start tries again
        file.delete()
    }

    private fun decode(file: File): ProxySnapshot? =
        runCatching { json.decodeFromString(ProxySnapshot.serializer(), file.readText()) }.getOrNull()

    /** Two different ports that are free now (SOCKS, HTTP), given by Windows. */
    fun anyPorts(): Pair<Int, Int> {
        val local = InetAddress.getByName("127.0.0.1")
        // both stay open until both are known
        ServerSocket(0, 1, local).use { a -> ServerSocket(0, 1, local).use { b -> return a.localPort to b.localPort } }
    }

    /** [preferred] when nobody listens on it, else a free port given by Windows. */
    fun freePort(preferred: Int): Int {
        val local = InetAddress.getByName("127.0.0.1")
        return runCatching { ServerSocket(preferred, 1, local).use { it.localPort } }
            .getOrElse { ServerSocket(0, 1, local).use { it.localPort } }
    }

    private const val PER_CONNECTION_OPTION = 75
    private const val SETTINGS_CHANGED = 39
    private const val REFRESH = 37
    private const val OPTION_FLAGS = 1
    private const val OPTION_SERVER = 2
    private const val OPTION_BYPASS = 3
    private const val OPTION_PAC_URL = 4
    private const val OPTION_FLAGS_UI = 10
    private const val FLAG_DIRECT = 1
    private const val FLAG_PROXY = 2
}
