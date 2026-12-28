package com.anika.vpn.vpn

import com.anika.vpn.domain.AppLink
import com.sun.jna.Library
import com.sun.jna.Native
import com.sun.jna.NativeLibrary
import com.sun.jna.Pointer
import com.sun.jna.WString
import com.sun.jna.ptr.IntByReference
import com.sun.jna.Memory
import com.sun.jna.ptr.LongByReference
import com.sun.jna.ptr.PointerByReference
import java.io.File
import java.io.IOException
import java.lang.management.ManagementFactory
import java.nio.file.AccessDeniedException
import java.nio.file.Files
import java.nio.file.attribute.BasicFileAttributes

/** anikacore.dll (core-wrapper\dll\main.go). Strings are UTF-8; every returned string must be freed. */
@Suppress("FunctionName")
internal interface AnikaCore : Library {
    fun AnikaVersion(): Pointer?
    fun AnikaSetAssetDir(dir: ByteArray)
    fun AnikaStart(configJson: ByteArray): Pointer?
    fun AnikaStop(): Pointer?
    fun AnikaIsRunning(): Int
    fun AnikaFreeString(s: Pointer)

    /** "<uplink> <downlink>" bytes since the core start, "" = not running. */
    fun AnikaTraffic(): Pointer?

    /** One line per outbound, "<uplink> <downlink> <tag>": bytes since the core start, "" = not running. */
    fun AnikaTrafficByOutbound(): Pointer?

    /** Kill switch (core-wrapper\killswitch_windows.go). [persistent] 0 = soft, 1 = strict; subnets of the tunnel or "". */
    fun AnikaKillSwitchOn(persistent: Int, tun4: ByteArray, tun6: ByteArray): Pointer?
    fun AnikaKillSwitchOff(): Pointer?

    /** The uninstaller: kill switch of both modes off, the Hyper-V firewall (WSL) back to the user's values. */
    fun AnikaUninstallCleanup(name: ByteArray): Pointer?

    /** Bit 0 = soft on in this process, bit 1 = strict filters in Windows, -1 = unknown. */
    fun AnikaKillSwitchState(): Int
}

internal fun utf8z(s: String) = s.toByteArray(Charsets.UTF_8) + 0

internal fun AnikaCore.take(p: Pointer?): String? {
    if (p == null) return null
    val s = p.getString(0, "UTF-8")
    AnikaFreeString(p)
    return s
}

@Suppress("FunctionName")
private interface IpHlp : Library {
    fun GetBestInterface(destAddr: Int, bestIfIndex: IntByReference): Int
    fun ConvertInterfaceIndexToLuid(index: Int, luid: LongByReference): Int
    fun ConvertInterfaceLuidToAlias(luid: LongByReference, alias: CharArray, length: Long): Int
    fun GetIpForwardTable2(family: Short, table: PointerByReference): Int
    fun FreeMibTable(memory: Pointer)
    fun GetIpInterfaceEntry(row: Pointer): Int
    fun GetIfEntry2(row: Pointer): Int
}

@Suppress("FunctionName")
private interface RasApi : Library {
    fun RasEnumConnectionsW(connections: Pointer, bytes: IntByReference, count: IntByReference): Int
}

@Suppress("FunctionName")
private interface Shell32 : Library {
    fun IsUserAnAdmin(): Boolean
    fun ShellExecuteW(hwnd: Pointer?, operation: WString, file: WString, parameters: WString?, dir: WString?, show: Int): Pointer?
}

@Suppress("FunctionName")
private interface Kernel32 : Library {
    fun CreateEventW(attributes: Pointer?, manualReset: Boolean, initialState: Boolean, name: WString): Pointer?
    fun OpenEventW(access: Int, inherit: Boolean, name: WString): Pointer?
    fun SetEvent(handle: Pointer): Boolean
    fun WaitForSingleObject(handle: Pointer, milliseconds: Int): Int
    fun CloseHandle(handle: Pointer): Boolean
    fun CreateFileMappingW(file: Pointer?, attributes: Pointer?, protect: Int, sizeHigh: Int, sizeLow: Int, name: WString): Pointer?
    fun OpenFileMappingW(access: Int, inherit: Boolean, name: WString): Pointer?
    fun MapViewOfFile(handle: Pointer, access: Int, offsetHigh: Int, offsetLow: Int, bytes: Long): Pointer?
    fun UnmapViewOfFile(address: Pointer): Boolean
    fun CreateMutexW(attributes: Pointer?, initialOwner: Boolean, name: WString): Pointer?
    fun GetCurrentProcess(): Pointer
    fun GetSystemDirectoryW(buffer: CharArray, size: Int): Int
}

@Suppress("FunctionName")
private interface Advapi32 : Library {
    fun ConvertStringSecurityDescriptorToSecurityDescriptorW(
        sddl: WString, revision: Int, descriptor: PointerByReference, size: IntByReference?,
    ): Boolean
    fun RegCreateKeyExW(
        key: Pointer, sub: WString, reserved: Int, cls: WString?, options: Int, access: Int, attributes: Pointer?,
        result: PointerByReference, disposition: IntByReference?,
    ): Int
    fun RegSetValueExW(key: Pointer, name: WString?, reserved: Int, type: Int, data: CharArray, bytes: Int): Int
    fun RegCloseKey(key: Pointer): Int
    fun RegGetValueW(key: Pointer, sub: WString, value: WString, flags: Int, type: IntByReference?, data: Pointer?, size: IntByReference?): Int
    fun RegDeleteKeyValueW(key: Pointer, sub: WString, value: WString): Int
    fun RegDeleteTreeW(key: Pointer, path: WString): Int
    fun OpenProcessToken(process: Pointer, access: Int, token: PointerByReference): Boolean
    fun GetTokenInformation(token: Pointer, infoClass: Int, info: IntByReference, length: Int, returned: IntByReference): Boolean
}

/** A network adapter by its Windows name (as Get-NetAdapter shows it). [vpn] = it belongs to another VPN. */
internal data class Uplink(val name: String, val gateway: String, val vpn: Boolean, val ifType: Int = 0)

/** The few Windows calls of the VPN layer (x64 only). */
internal object WindowsNative {
    private val ipHlp by lazy { Native.load("iphlpapi", IpHlp::class.java) }
    private val shell by lazy { Native.load("shell32", Shell32::class.java) }
    @Suppress("unused") private var wintun: NativeLibrary? = null

    /**
     * Folder with anikacore.dll, wintun.dll, geoip.dat, geosite.dat: the app resources folder (Compose sets the
     * property for `run` and for the packaged app; files come from desktopApp's copyNative task).
     */
    fun nativeDir(): File = System.getProperty("compose.application.resources.dir")?.let(::File)
        ?.takeIf { File(it, "anikacore.dll").exists() }
        ?: throw IllegalStateException("core files not found")

    /** Loads wintun first by full path (the core looks for it only next to the exe and in System32), then the core. */
    fun loadCore(): AnikaCore {
        val dir = nativeDir()
        CoreLogPipe.install() // before the DLL: the core's log goes into our pipe, never straight to a file
        // keep the reference: JNA unloads a library whose object was garbage collected
        wintun = NativeLibrary.getInstance(File(dir, "wintun.dll").absolutePath)
        val core = Native.load(File(dir, "anikacore.dll").absolutePath, AnikaCore::class.java)
        core.AnikaSetAssetDir(utf8z(dir.absolutePath))
        return core
    }

    fun isAdmin(): Boolean = runCatching { shell.IsUserAnAdmin() }.getOrDefault(false)

    /**
     * true = this account can get administrator rights by a simple Windows confirmation: it is an administrator
     * (UAC "limited" token, elevation type 3) or already elevated. false = a standard account: Windows would ask
     * for ANOTHER account's password, and the app would then run with that account's data (the app
     * offers the system-proxy mode instead).
     */
    fun canElevate(): Boolean {
        if (isAdmin()) return true
        return runCatching {
            val token = PointerByReference()
            if (!advapi.OpenProcessToken(kernel.GetCurrentProcess(), TOKEN_QUERY, token)) return@runCatching true
            try {
                val type = IntByReference()
                if (!advapi.GetTokenInformation(token.value, TOKEN_ELEVATION_TYPE, type, 4, IntByReference())) true
                else type.value == ELEVATION_LIMITED
            } finally {
                kernel.CloseHandle(token.value)
            }
        }.getOrDefault(true) // unknown: as before (the restart question)
    }

    private const val TOKEN_QUERY = 8
    private const val TOKEN_ELEVATION_TYPE = 18
    private const val ELEVATION_LIMITED = 3

    /**
     * The adapter that holds the route to the internet right now (with a tunnel up that is the tunnel's own
     * adapter), or null = no network. [Uplink.gateway] is empty here.
     */
    fun bestAdapter(): Uplink? {
        val index = IntByReference()
        if (ipHlp.GetBestInterface(0x08080808, index) != 0) return null // 8.8.8.8
        val luid = LongByReference()
        if (ipHlp.ConvertInterfaceIndexToLuid(index.value, luid) != 0) return null
        return Uplink(alias(luid.value) ?: return null, "", isVpnAdapter(luid.value))
    }

    /**
     * The adapter with the best default route (0.0.0.0/0), not counting the adapter named [skip] (our tunnel adds
     * only /1 routes, so this still shows the real network while the tunnel is up). null = no network.
     * Raw reads of MIB_IPFORWARD_TABLE2 / MIB_IPFORWARD_ROW2 (x64 layout, row = 104 bytes).
     */
    fun uplink(skip: String): Uplink? {
        val ref = PointerByReference()
        if (ipHlp.GetIpForwardTable2(2, ref) != 0) return null // AF_INET
        val table = ref.value ?: return null
        try {
            var best: Uplink? = null
            var bestMetric = Long.MAX_VALUE
            for (i in 0 until table.getInt(0)) {
                val row = 8L + i * 104L
                if (table.getByte(row + 40).toInt() != 0) continue // prefix length: default routes only
                val luid = table.getLong(row)
                val name = alias(luid) ?: continue
                if (name == skip) continue
                val metric = (table.getInt(row + 84).toLong() and 0xffffffffL) + (interfaceMetric(luid) ?: continue)
                if (metric >= bestMetric) continue
                bestMetric = metric
                val hop = table.getByteArray(row + 48, 4).joinToString(".") { (it.toInt() and 0xff).toString() }
                best = Uplink(name, hop, isVpnAdapter(luid), (luid ushr 48).toInt())
            }
            return best
        } finally {
            ipHlp.FreeMibTable(table)
        }
    }

    /**
     * The routes that send traffic into our tunnel: IPv4 routes with a prefix of 0 or 1 bits on a connected adapter
     * that [own] takes for ours (the core adds 0.0.0.0/1 and 128.0.0.0/1). 0 = the adapter is switched off, gone,
     * or lost its routes (Restart-NetAdapter); null = the table could not be read. See [TunnelGuard].
     */
    fun tunnelRoutes(own: (String) -> Boolean): Int? {
        val ref = PointerByReference()
        if (ipHlp.GetIpForwardTable2(2, ref) != 0) return null // AF_INET
        val table = ref.value ?: return null
        try {
            var routes = 0
            for (i in 0 until table.getInt(0)) {
                val row = 8L + i * 104L
                if ((table.getByte(row + 40).toInt() and 0xff) > 1) continue // prefix length
                val luid = table.getLong(row)
                if (!own(alias(luid) ?: continue)) continue
                if (interfaceMetric(luid) == null) continue // not connected
                routes++
            }
            return routes
        } finally {
            ipHlp.FreeMibTable(table)
        }
    }

    /** The kind of network by the adapter's interface type (IANA numbers: 6 Ethernet, 71 Wi-Fi, 243 / 244 cellular). */
    fun netKind(ifType: Int?): String = when (ifType) {
        6 -> "cable"
        71 -> "wifi"
        243, 244 -> "mobile"
        else -> "other"
    }

    private fun alias(luid: Long): String? {
        val alias = CharArray(257)
        if (ipHlp.ConvertInterfaceLuidToAlias(LongByReference(luid), alias, alias.size.toLong()) != 0) return null
        return String(alias).substringBefore('\u0000').takeIf { it.isNotBlank() }
    }

    /** IPv4 metric of a connected interface, null = not connected (MIB_IPINTERFACE_ROW: Metric @148, Connected @156). */
    private fun interfaceMetric(luid: Long): Long? {
        val row = Memory(256).apply { clear(); setShort(0, 2); setLong(8, luid) }
        if (ipHlp.GetIpInterfaceEntry(row) != 0 || row.getByte(156).toInt() == 0) return null
        return row.getInt(148).toLong() and 0xffffffffL
    }

    /**
     * true = the adapter belongs to another VPN: by interface type (top 16 bits of the LUID: 53 virtual = wintun /
     * TAP, 131 tunnel; 23 PPP only when it is a VPN connection, [pppIsVpn]) or by a known name in its description
     * (MIB_IF_ROW2: Description @542).
     */
    private fun isVpnAdapter(luid: Long): Boolean {
        val type = (luid ushr 48).toInt()
        // PPP is also the provider's own line (PPPoE without a router, a modem): Windows' dial-up list tells them apart
        if (type == IF_TYPE_PPP) return pppIsVpn(alias(luid), dialUps())
        if (type in VPN_TYPES) return true
        val row = Memory(1400).apply { clear(); setLong(0, luid) }
        if (ipHlp.GetIfEntry2(row) != 0) return false
        val description = row.getWideString(542).lowercase()
        return VPN_NAMES.any { it in description }
    }

    private const val IF_TYPE_PPP = 23
    private val VPN_TYPES = setOf(53, 131)
    private val VPN_NAMES = listOf("wintun", "tap-windows", "wireguard", "openvpn", "tailscale", "zerotier", "vpn")

    /**
     * A PPP adapter named [alias]: true = it belongs to another VPN. [dialUps] = Windows' active dial-up connections
     * as name to device type ("vpn", "pppoe", "modem", ...), null = the list could not be read.
     * The adapter carries its connection's name: that connection's type decides. No connection of that name: a VPN
     * only when some active connection is one. Unknown list: a VPN, as before (the user sees "another VPN is on").
     */
    internal fun pppIsVpn(alias: String?, dialUps: List<Pair<String, String>>?): Boolean {
        if (dialUps == null) return true
        dialUps.firstOrNull { alias != null && it.first.equals(alias, ignoreCase = true) }?.let { return it.second.equals(RAS_VPN, ignoreCase = true) }
        return dialUps.any { it.second.equals(RAS_VPN, ignoreCase = true) }
    }

    private const val RAS_VPN = "vpn"
    private val ras by lazy { Native.load("rasapi32", RasApi::class.java) }

    /**
     * Windows' active dial-up connections (RasEnumConnectionsW) as entry name to device type; null = not readable.
     * RASCONNW, x64, packed by 4: size 1388 (checked on Windows 11: any other size is refused with 632), entry name
     * @12 (257 chars), device type @526 (17 chars).
     */
    private fun dialUps(): List<Pair<String, String>>? = runCatching<List<Pair<String, String>>?> {
        var count = 4
        repeat(2) {
            val buf = Memory(RASCONN_SIZE * count.toLong()).apply { clear(); setInt(0, RASCONN_SIZE.toInt()) }
            val bytes = IntByReference(buf.size().toInt())
            val found = IntByReference()
            when (ras.RasEnumConnectionsW(buf, bytes, found)) {
                0 -> return@runCatching (0 until found.value).map { i ->
                    val at = i * RASCONN_SIZE
                    buf.getWideString(at + 12) to buf.getWideString(at + 526)
                }
                ERROR_BUFFER_TOO_SMALL -> count = (bytes.value / RASCONN_SIZE.toInt()) + 1
                else -> return@runCatching null
            }
        }
        null
    }.getOrNull()

    private const val RASCONN_SIZE = 1388L
    private const val ERROR_BUFFER_TOO_SMALL = 603

    // ---- single instance (a named event; a second start signals it and exits) ----

    private val kernel by lazy { Native.load("kernel32", Kernel32::class.java) }
    private val advapi by lazy { Native.load("advapi32", Advapi32::class.java) }

    /**
     * Makes this process the only instance. true = it is; then [onSecondStart] runs (on its own thread) every time
     * the app is started again, with the arguments of that start (a link; empty = just show the window).
     * false = another instance is running and got [args]: exit.
     * [waitForOld] = started by the old instance (restart as administrator): wait until that one is gone.
     * Event and mapping are open to processes without administrator rights (the first instance may be elevated).
     */
    fun singleInstance(name: String, waitForOld: Boolean, args: List<String>, onSecondStart: (List<String>) -> Unit): Boolean {
        val descriptor = PointerByReference()
        // everyone may signal; label "medium": a normal process can reach the event of an elevated one,
        // a low-integrity process (a sandboxed browser tab or reader) cannot
        val sa = if (advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW(
                WString("D:(A;;GA;;;WD)S:(ML;;NW;;;ME)"), 1, descriptor, null)
        ) Memory(24).apply { clear(); setInt(0, 24); setPointer(8, descriptor.value) } else null
        val eventName = WString("Local\\$name-show")
        val mapName = WString("Local\\$name-args")
        val deadline = System.currentTimeMillis() + if (waitForOld) 15_000 else 0
        while (true) {
            val h = kernel.CreateEventW(sa, false, false, eventName)
            val error = Native.getLastError()
            if (h != null && error != ERROR_ALREADY_EXISTS) {
                // the installer waits for this mutex to go before it replaces or removes the files (AnikaVPN.iss)
                running = kernel.CreateMutexW(sa, false, WString("Local\\$name-running"))
                val view = kernel.CreateFileMappingW(Pointer.createConstant(-1L), sa, PAGE_READWRITE, 0, ARGS_BYTES, mapName)
                    ?.let { kernel.MapViewOfFile(it, FILE_MAP_WRITE, 0, 0, 0) }
                Thread({
                    while (true) {
                        if (kernel.WaitForSingleObject(h, -1) == 0) runCatching { onSecondStart(takeArgs(view)) } else Thread.sleep(1000)
                    }
                }, "second-start").apply { isDaemon = true }.start()
                return true
            }
            if (System.currentTimeMillis() >= deadline) {
                val open = h ?: kernel.OpenEventW(EVENT_MODIFY_STATE, false, eventName) ?: return false
                if (!waitForOld) runCatching { sendArgs(mapName, args) }
                kernel.SetEvent(open)
                kernel.CloseHandle(open)
                return false
            }
            h?.let(kernel::CloseHandle)
            Thread.sleep(100)
        }
    }

    /** Open for the life of the process (Windows closes it at exit). */
    @Suppress("unused") private var running: Pointer? = null

    /**
     * The mapping holds one message: length (4 bytes), then the arguments as UTF-8 lines.
     * A link with a line break in it comes as several lines: only the link counts (AppLink.startArgs).
     */
    private fun takeArgs(view: Pointer?): List<String> {
        val n = view?.getInt(0) ?: return emptyList()
        if (n <= 0 || n > ARGS_BYTES - 4) return emptyList()
        val text = String(view.getByteArray(4, n), Charsets.UTF_8)
        view.setInt(0, 0)
        return AppLink.startArgs(text.split('\n').filter { it.isNotBlank() })
    }

    private fun sendArgs(mapName: WString, args: List<String>) {
        val bytes = args.joinToString("\n").toByteArray(Charsets.UTF_8)
        if (bytes.isEmpty() || bytes.size > ARGS_BYTES - 4) return
        val map = kernel.OpenFileMappingW(FILE_MAP_WRITE, false, mapName) ?: return
        kernel.MapViewOfFile(map, FILE_MAP_WRITE, 0, 0, 0)?.let { view ->
            view.write(4, bytes, 0, bytes.size)
            view.setInt(0, bytes.size)
            kernel.UnmapViewOfFile(view)
        }
        kernel.CloseHandle(map)
    }

    private const val ERROR_ALREADY_EXISTS = 183
    private const val EVENT_MODIFY_STATE = 2
    private const val PAGE_READWRITE = 4
    private const val FILE_MAP_WRITE = 2
    private const val ARGS_BYTES = 8192

    // ---- link scheme (HKCU\Software\Classes\<scheme>, written at every start; no admin needed) ----

    /** The launcher exe of the packaged app; null when run from Gradle (development). */
    fun launcher(): String? = System.getProperty("jpackage.app-path")

    /** Makes Windows start [exe] with the link as its argument for <scheme>:// links of this user. */
    fun registerScheme(scheme: String, title: String, exe: String) {
        val base = "Software\\Classes\\$scheme"
        setRegistry(base, null, "URL:$title")
        setRegistry(base, "URL Protocol", "")
        setRegistry("$base\\shell\\open\\command", null, "\"$exe\" \"%1\"")
    }

    private fun setRegistry(path: String, name: String?, value: String) {
        val key = PointerByReference()
        if (advapi.RegCreateKeyExW(HKEY_CURRENT_USER, WString(path), 0, null, 0, KEY_WRITE, null, key, null) != 0) return
        val data = (value + '\u0000').toCharArray()
        advapi.RegSetValueExW(key.value, name?.let(::WString), 0, REG_SZ, data, data.size * 2)
        advapi.RegCloseKey(key.value)
    }

    private val HKEY_CURRENT_USER = Pointer(0x80000001.toInt().toLong())
    private const val KEY_WRITE = 0x20006
    private const val REG_SZ = 1

    // ---- autostart with the tunnel service: this user's "Run" list (no administrator rights needed) ----

    private const val RUN_KEY = "Software\\Microsoft\\Windows\\CurrentVersion\\Run"

    fun runEntryExists(name: String): Boolean =
        advapi.RegGetValueW(HKEY_CURRENT_USER, WString(RUN_KEY), WString(name), 2 /* a text value */, null, null, IntByReference()) == 0

    /** Removes the links entry of this user ([registerScheme]). */
    fun removeScheme(scheme: String) {
        advapi.RegDeleteTreeW(HKEY_CURRENT_USER, WString("Software\\Classes\\$scheme"))
    }

    /** [command] null = remove the entry. */
    fun setRunEntry(name: String, command: String?) {
        if (command == null) advapi.RegDeleteKeyValueW(HKEY_CURRENT_USER, WString(RUN_KEY), WString(name))
        else setRegistry(RUN_KEY, name, command)
    }

    // ---- logon tasks of older versions (they ran the app with the highest rights; never made any more) ----

    /** "DOMAIN\user" of this process. */
    fun userId(): String = listOfNotNull(System.getenv("USERDOMAIN"), System.getProperty("user.name")).joinToString("\\")

    fun taskName(appName: String, user: String) = "$appName Autostart-${user.substringAfterLast('\\')}"

    /**
     * C:\Windows\System32 as Windows knows it, not from %SystemRoot% (a user's program can change the user's environment);
     * null = not found.
     */
    fun systemDir(): File? = runCatching {
        val buf = CharArray(260)
        val n = kernel.GetSystemDirectoryW(buf, buf.size)
        if (n in 1 until buf.size) File(String(buf, 0, n)).takeIf { it.isDirectory } else null
    }.getOrNull()

    /** By full path: a bare name is looked up in the app's and the current folder first. No such file = nothing runs. */
    internal fun schtasks(): String = File(systemDir() ?: throw IllegalStateException("no system folder"), "schtasks.exe").path

    /**
     * True also for a task this account may not read (an administrator's access list): it still runs at logon.
     * schtasks then only fails; the task's file answers "access denied", a missing one "not found".
     */
    fun taskExists(task: String, folder: File? = systemDir()?.resolve("Tasks")): Boolean =
        run("/Query", "/TN", task).first == 0 || (folder != null && refused(File(folder, task)))

    private fun refused(file: File): Boolean = try {
        Files.readAttributes(file.toPath(), BasicFileAttributes::class.java)
        false
    } catch (e: AccessDeniedException) {
        true
    } catch (e: IOException) {
        false
    }

    /**
     * Names of the logon tasks of every user that start with [prefix] (needs administrator rights). Read from the
     * task folder, not from schtasks: its text output is in the console code page (a Cyrillic user name breaks).
     */
    fun tasks(prefix: String): List<String> =
        File(System.getenv("SystemRoot") ?: "C:\\Windows", "System32\\Tasks").listFiles()
            ?.filter { it.isFile && it.name.startsWith(prefix) }?.map { it.name }.orEmpty()

    /** Needs administrator rights. null = the task is gone. */
    fun removeTask(task: String): String? {
        if (!taskExists(task)) return null
        val (code, out) = run("/Delete", "/TN", task, "/F")
        return if (code == 0) null else "schtasks $code: ${out.trim()}"
    }

    /** Runs schtasks with [args]: exit code (-1 = it did not start) and output. */
    private fun run(vararg args: String): Pair<Int, String> = runCatching {
        val p = ProcessBuilder(schtasks(), *args).redirectErrorStream(true).start()
        val out = p.inputStream.bufferedReader().readText()
        p.waitFor() to out
    }.getOrElse { -1 to (it.message ?: it.toString()) }

    /** The elevation step next to the core files (core-wrapper\worker\anika-admin.c). */
    const val ADMIN_HELPER = "anika-admin.exe"

    /**
     * Starts this app again as administrator (Windows shows its confirmation). false = the user said no or the
     * start failed. Packaged app: Windows elevates [ADMIN_HELPER], never the launcher itself: Java would read
     * JAVA_TOOL_OPTIONS and the like from the user's environment (any program of the user can set them) and load
     * a foreign DLL into the elevated process. The helper removes them and starts the launcher. No helper = no start.
     * Run from Gradle (development only): java.exe with an argument file in [workDir].
     */
    fun relaunchElevated(args: List<String>, workDir: File): Boolean {
        val exe: String
        val params: String
        val launcher = launcher()
        if (launcher != null) {
            exe = runCatching { File(nativeDir(), ADMIN_HELPER) }.getOrNull()?.takeIf { it.isFile }?.absolutePath ?: return false
            params = (listOf(launcher) + args).joinToString(" ") { quoteArg(it) }
        } else {
            exe = ProcessHandle.current().info().command().orElse(null) ?: return false
            val main = System.getProperty("sun.java.command").orEmpty().substringBefore(' ')
            val lines = ManagementFactory.getRuntimeMXBean().inputArguments +
                listOf("-cp", System.getProperty("java.class.path"), main) + args
            val file = File(workDir, "relaunch.args")
            file.writeText(lines.joinToString("\n") { "\"" + it.replace("\\", "\\\\").replace("\"", "\\\"") + "\"" })
            params = "\"@${file.absolutePath}\""
        }
        val r = shell.ShellExecuteW(null, WString("runas"), WString(exe), WString(params), WString(System.getProperty("user.dir")), 1)
        return Pointer.nativeValue(r) > 32
    }

    /** One argument in quotes, read back whole by the C runtime (backslashes before a quote are doubled). */
    fun quoteArg(arg: String): String = buildString {
        append('"')
        var slashes = 0
        for (c in arg) {
            when (c) {
                '\\' -> { slashes++; continue }
                '"' -> repeat(slashes * 2 + 1) { append('\\') }
                else -> repeat(slashes) { append('\\') }
            }
            slashes = 0
            append(c)
        }
        repeat(slashes * 2) { append('\\') }
        append('"')
    }

    /** Starts [exe] the way Explorer does (an installer that needs administrator rights gets Windows' question). */
    fun shellOpen(exe: String, params: String): Boolean {
        val r = shell.ShellExecuteW(null, WString("open"), WString(exe), WString(params), null, 1)
        return Pointer.nativeValue(r) > 32
    }
}
