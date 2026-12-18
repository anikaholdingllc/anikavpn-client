package com.anika.vpn.vpn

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
import java.lang.management.ManagementFactory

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

    /** Kill switch (core-wrapper\killswitch_windows.go). [persistent] 0 = soft, 1 = strict; subnets of the tunnel or "". */
    fun AnikaKillSwitchOn(persistent: Int, tun4: ByteArray, tun6: ByteArray): Pointer?
    fun AnikaKillSwitchOff(): Pointer?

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
    fun OpenProcessToken(process: Pointer, access: Int, token: PointerByReference): Boolean
    fun GetTokenInformation(token: Pointer, infoClass: Int, info: IntByReference, length: Int, returned: IntByReference): Boolean
}

/** A network adapter by its Windows name (as Get-NetAdapter shows it). [vpn] = it belongs to another VPN. */
internal data class Uplink(val name: String, val gateway: String, val vpn: Boolean)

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
                best = Uplink(name, hop, isVpnAdapter(luid))
            }
            return best
        } finally {
            ipHlp.FreeMibTable(table)
        }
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
     * TAP, 131 tunnel, 23 PPP) or by a known name in its description (MIB_IF_ROW2: Description @542).
     */
    private fun isVpnAdapter(luid: Long): Boolean {
        if ((luid ushr 48).toInt() in VPN_TYPES) return true
        val row = Memory(1400).apply { clear(); setLong(0, luid) }
        if (ipHlp.GetIfEntry2(row) != 0) return false
        val description = row.getWideString(542).lowercase()
        return VPN_NAMES.any { it in description }
    }

    private val VPN_TYPES = setOf(53, 131, 23)
    private val VPN_NAMES = listOf("wintun", "tap-windows", "wireguard", "openvpn", "tailscale", "zerotier", "vpn")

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
        // everyone may signal; label "low": a normal process can reach the event of an elevated one
        val sa = if (advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW(
                WString("D:(A;;GA;;;WD)S:(ML;;NW;;;LW)"), 1, descriptor, null)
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

    /** The mapping holds one message: length (4 bytes), then the arguments as UTF-8 lines. */
    private fun takeArgs(view: Pointer?): List<String> {
        val n = view?.getInt(0) ?: return emptyList()
        if (n <= 0 || n > ARGS_BYTES - 4) return emptyList()
        val text = String(view.getByteArray(4, n), Charsets.UTF_8)
        view.setInt(0, 0)
        return text.split('\n').filter { it.isNotBlank() }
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

    // ---- autostart (a Task Scheduler task at logon with the highest rights) ----

    /** "DOMAIN\user" of this process. */
    fun userId(): String = listOfNotNull(System.getenv("USERDOMAIN"), System.getProperty("user.name")).joinToString("\\")

    fun taskName(appName: String, user: String) = "$appName Autostart-${user.substringAfterLast('\\')}"

    fun taskExists(task: String): Boolean = run("schtasks", "/Query", "/TN", task).first == 0

    /**
     * Creates the logon task for [user] (needs administrator rights). null = done, else the error text.
     * From XML because the short form of schtasks cannot switch off "only on mains power" and the 3 day limit.
     * The file goes to the Windows temp folder: a file made there by an administrator cannot be changed by others.
     */
    fun installTask(task: String, exe: String, arguments: String, user: String): String? {
        fun x(s: String) = s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\"", "&quot;")
        val xml = """<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Triggers><LogonTrigger><Enabled>true</Enabled><UserId>${x(user)}</UserId></LogonTrigger></Triggers>
  <Principals><Principal id="Author"><UserId>${x(user)}</UserId><LogonType>InteractiveToken</LogonType><RunLevel>HighestAvailable</RunLevel></Principal></Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>4</Priority>
  </Settings>
  <Actions Context="Author"><Exec><Command>${x(exe)}</Command><Arguments>${x(arguments)}</Arguments></Exec></Actions>
</Task>
"""
        return runCatching {
            val file = File.createTempFile("task", ".xml", File(System.getenv("SystemRoot") ?: "C:\\Windows", "Temp"))
            try {
                file.writeBytes(byteArrayOf(0xFF.toByte(), 0xFE.toByte()) + xml.toByteArray(Charsets.UTF_16LE))
                val (code, out) = run("schtasks", "/Create", "/TN", task, "/XML", file.absolutePath, "/F")
                if (code == 0) null else "schtasks $code: ${out.trim()}"
            } finally {
                file.delete()
            }
        }.getOrElse { it.message ?: it.toString() }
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
        val (code, out) = run("schtasks", "/Delete", "/TN", task, "/F")
        return if (code == 0) null else "schtasks $code: ${out.trim()}"
    }

    private fun run(vararg command: String): Pair<Int, String> = runCatching {
        val p = ProcessBuilder(*command).redirectErrorStream(true).start()
        val out = p.inputStream.bufferedReader().readText()
        p.waitFor() to out
    }.getOrElse { -1 to (it.message ?: it.toString()) }

    /**
     * Starts this app again as administrator (Windows shows its confirmation). false = the user said no or the
     * start failed. Packaged app: the launcher exe. Run from Gradle (development only): java.exe with an argument
     * file in [workDir].
     */
    fun relaunchElevated(args: List<String>, workDir: File): Boolean {
        val exe: String
        val params: String
        val launcher = launcher()
        if (launcher != null) {
            exe = launcher
            params = args.joinToString(" ") { if (' ' in it) "\"$it\"" else it }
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

    /** Starts [exe] the way Explorer does (an installer that needs administrator rights gets Windows' question). */
    fun shellOpen(exe: String, params: String): Boolean {
        val r = shell.ShellExecuteW(null, WString("open"), WString(exe), WString(params), null, 1)
        return Pointer.nativeValue(r) > 32
    }
}
