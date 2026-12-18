package com.anika.vpn.vpn

import com.anika.vpn.xray.SystemHostResolver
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
 * worker through (core-wrapper\killswitch_windows.go). Host names are resolved here (with the tunnel up through
 * its DNS: only the name lookup, the ping itself goes outside).
 */
class DesktopPingEngine(private val vpn: DesktopVpnController, dataDir: String) : PingEngine {
    private val log = File(File(dataDir, "vpn").apply { mkdirs() }, "ping.log")

    override suspend fun resolve(hosts: Set<String>) = SystemHostResolver().resolve(hosts)

    override suspend fun outboundInterface(): String? = withContext(Dispatchers.IO) { runCatching { vpn.pingInterface() }.getOrNull() }

    override suspend fun pingBatch(config: String, url: String, timeoutMs: Int): Map<String, Int>? = withContext(Dispatchers.IO) {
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
            text.lines().filter { it.isNotBlank() && !Regex("^\\S+ \\d+$").matches(it.trim()) }.forEach(::note)
            parsePingLines(text).takeIf { it.isNotEmpty() }
        } catch (e: Exception) {
            note("worker: $e")
            null
        } finally {
            if (p.isAlive) p.destroyForcibly()
        }
    }

    /** Failures of the last pings (no keys in them: the core's error texts), for the tests and the logs step. */
    private fun note(text: String) {
        runCatching {
            if (log.length() > 64_000) log.delete()
            log.appendText("${System.currentTimeMillis()} $text\n")
        }
    }

    private companion object {
        const val WORKER = "anika-ping.exe"
        /** Process start + DLL load + core start come on top of the timeout. */
        const val GUARD_MS = 5000L
    }
}
