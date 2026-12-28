package com.anika.vpn.android.vpn

import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.os.Bundle
import android.os.Handler
import android.os.HandlerThread
import android.os.IBinder
import android.os.Message
import android.os.Messenger
import android.os.SystemClock
import android.util.Log
import com.anika.vpn.vpn.PingEngine
import com.anika.vpn.vpn.parsePingLines
import com.anika.vpn.xray.SystemHostResolver
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.withTimeoutOrNull
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicInteger

/**
 * Android pings: the four PingService processes, bound for one batch and released after it. Server
 * hosts are resolved here on the physical network (Wi-Fi / mobile, as the VPN service does before a start), so
 * the workers need no DNS; their sockets are protected, so nothing goes through our tunnel.
 */
class AndroidPingEngine(private val ctx: Context) : PingEngine {
    private inner class Worker(val cls: Class<out PingService>) : ServiceConnection {
        @Volatile var messenger = CompletableDeferred<Messenger>()
        var bound = false

        override fun onServiceConnected(name: ComponentName?, service: IBinder?) {
            service?.let { messenger.complete(Messenger(it)) }
        }

        /** The process died (it is started again by the binding): wait for the new one. */
        override fun onServiceDisconnected(name: ComponentName?) {
            Log.w(TAG, "${cls.simpleName} died")
            messenger = CompletableDeferred()
        }
    }

    private val classes = listOf(PingService0::class.java, PingService1::class.java, PingService2::class.java, PingService3::class.java)
    private var workers: List<Worker> = emptyList()
    private var free = Channel<Worker>(Channel.UNLIMITED)
    private val pending = ConcurrentHashMap<Int, CompletableDeferred<Bundle>>()
    private val ids = AtomicInteger()
    private val replies: Messenger by lazy {
        val t = HandlerThread("ping-replies").apply { start() }
        Messenger(Handler(t.looper) { m -> pending.remove(m.arg1)?.complete(m.data ?: Bundle()); true })
    }
    @Volatile private var dns = ""

    override suspend fun resolve(hosts: Set<String>): Map<String, List<String>> {
        val net = physicalNetwork() ?: return emptyMap()
        dns = physicalDns(net).joinToString(",")
        return SystemHostResolver(lookup = { h -> net.getAllByName(h).toList() }).resolve(hosts)
    }

    override suspend fun pingBatch(config: String, url: String, timeoutMs: Int, startMs: Long): Map<String, Int>? {
        bindAll()
        val w = free.receive()
        try {
            val asked = SystemClock.elapsedRealtime()
            val m = withTimeoutOrNull(startMs) { w.messenger.await() } ?: return null.also { Log.w(TAG, "${w.cls.simpleName} not bound in $startMs ms") }
            val waited = SystemClock.elapsedRealtime() - asked
            if (waited > SLOW_START_MS) Log.i(TAG, "${w.cls.simpleName} slow start: $waited ms")
            val id = ids.incrementAndGet()
            val answer = CompletableDeferred<Bundle>()
            pending[id] = answer
            val msg = Message.obtain(null, PingService.MSG_PING, id, 0).apply {
                replyTo = replies
                data = Bundle().apply {
                    putString(PingService.CONFIG, config); putString(PingService.URL, url)
                    putInt(PingService.TIMEOUT, timeoutMs); putString(PingService.DNS, dns)
                }
            }
            val res = try {
                m.send(msg)
                // the worker stops itself after the timeout; this guard is for a dead or stuck process
                withTimeoutOrNull(timeoutMs + GUARD_MS) { answer.await() }
            } catch (e: Throwable) {
                Log.w(TAG, "send: ${e.message}")
                null
            } finally {
                pending.remove(id)
            }
            res?.getString(PingService.ERROR)?.let { Log.i(TAG, "failed: $it") }
            val lines = res?.getString(PingService.LINES) ?: return null
            lines.lines().filter { it.isNotBlank() && !Regex("^\\S+ \\d+$").matches(it.trim()) }.forEach { Log.i(TAG, it) }
            return parsePingLines(lines).takeIf { it.isNotEmpty() }
        } finally {
            free.trySend(w)
        }
    }

    @Synchronized
    private fun bindAll() {
        if (workers.isNotEmpty()) return
        workers = classes.map { Worker(it) }
        free = Channel(Channel.UNLIMITED)
        for (w in workers) {
            w.bound = ctx.bindService(Intent(ctx, w.cls), w, Context.BIND_AUTO_CREATE)
            if (w.bound) free.trySend(w)
        }
    }

    /** Unbinds the workers: their processes go away when Android needs the memory. */
    @Synchronized
    override fun release() {
        for (w in workers) if (w.bound) runCatching { ctx.unbindService(w) }
        workers = emptyList()
        free.close()
    }

    private fun physicalNetwork(): Network? {
        val cm = ctx.getSystemService(ConnectivityManager::class.java)
        fun ok(n: Network?): Boolean {
            val caps = cm.getNetworkCapabilities(n ?: return false) ?: return false
            return caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN) &&
                caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
        }
        cm.activeNetwork?.takeIf(::ok)?.let { return it }
        @Suppress("DEPRECATION")
        return cm.allNetworks.firstOrNull(::ok)
    }

    private fun physicalDns(net: Network): List<String> {
        val cm = ctx.getSystemService(ConnectivityManager::class.java)
        val list = cm.getLinkProperties(net)?.dnsServers?.mapNotNull { it.hostAddress?.substringBefore('%') }.orEmpty()
        return list.ifEmpty { listOf("1.1.1.1", "8.8.8.8") }
    }

    private companion object {
        const val TAG = "AnikaPing"
        const val SLOW_START_MS = 2000L
        /** Core start comes on top of the timeout (one core per batch). */
        const val GUARD_MS = 6000L
    }
}
