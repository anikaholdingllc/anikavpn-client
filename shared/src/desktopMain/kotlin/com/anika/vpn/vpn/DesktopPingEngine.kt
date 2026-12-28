package com.anika.vpn.vpn

import com.anika.vpn.logs.AppLog
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import java.io.File

/**
 * Windows pings: one anika-ping.exe process per batch of servers, next to
 * anikacore.dll; it gets the batch config on stdin (it holds keys: never on the command line) and prints
 * "<tag> <ms> [reason]" lines (all servers of the batch measured at once) or "error: ...".
 * With a VPN-mode tunnel up the config binds the sockets to the physical adapter, and the kill switch lets the
 * worker through (core-wrapper\killswitch_windows.go). Host names are resolved here, see [HostMemory].
 */
class DesktopPingEngine(private val vpn: DesktopVpnController, dataDir: String) : PingEngine {
    init {
        runCatching { File(File(dataDir, "vpn"), OLD_LOG).delete() } // older versions kept one: it goes
    }

    private val names = vpn.names

    override suspend fun resolve(hosts: Set<String>): Map<String, List<String>> {
        val found = names.resolve(hosts, tunnelUp = outboundInterface() != null)
        if (found.size < hosts.size) note("no address for ${hosts.size - found.size} of ${hosts.size} servers")
        return found
    }

    override suspend fun learn(hosts: Set<String>) {
        names.resolve(hosts, tunnelUp = outboundInterface() != null)
    }

    override suspend fun outboundInterface(): String? = withContext(Dispatchers.IO) { runCatching { vpn.pingInterface() }.getOrNull() }

    override suspend fun pingBatch(config: String, url: String, timeoutMs: Int, startMs: Long): Map<String, Int>? = withContext(Dispatchers.IO) {
        val exe = runCatching { File(WindowsNative.nativeDir(), WORKER) }.getOrNull()?.takeIf { it.exists() }
            ?: return@withContext null.also { note("no $WORKER") }
        val p = ProcessBuilder(exe.absolutePath, url, timeoutMs.toString())
            .redirectError(ProcessBuilder.Redirect.DISCARD).start()
        try {
            p.outputStream.use { it.write(config.toByteArray(Charsets.UTF_8)) }
            // read while it runs (a full pipe would stop the worker); the guard is for a stuck worker
            val text = coroutineScope {
                val out = async(Dispatchers.IO) { p.inputStream.bufferedReader().readText() }
                withTimeoutOrNull(timeoutMs + GUARD_MS) { out.await() }
                    ?: run { p.destroyForcibly(); out.cancel(); null }
            } ?: return@withContext null.also { note("worker stuck, killed") }
            parsePingLines(text).takeIf { it.isNotEmpty() }
        } catch (e: Exception) {
            note("worker: ${e.javaClass.simpleName}")
            null
        } finally {
            if (p.isAlive) p.destroyForcibly()
        }
    }

    /**
     * A failure of the worker itself, one short line in the app log. Fixed texts only: no address, no core text
     * (the worker's own error lines are not kept anywhere, there is no ping log file).
     */
    private fun note(text: String) = AppLog.w("ping", text)

    private companion object {
        const val WORKER = "anika-ping.exe"
        const val OLD_LOG = "ping.log"
        /** Process start + DLL load + core start come on top of the timeout. */
        const val GUARD_MS = 5000L
    }
}
