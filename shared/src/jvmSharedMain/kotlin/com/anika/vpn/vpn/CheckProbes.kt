package com.anika.vpn.vpn

import com.anika.vpn.xray.ProxyCredentials
import java.io.IOException
import java.io.InputStream
import java.net.HttpURLConnection
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketTimeoutException
import java.net.URI
import java.net.URL
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import kotlin.io.encoding.Base64
import kotlin.io.encoding.ExperimentalEncodingApi

/** The network requests of the connection check (ConnectionCheck decides what they mean). Blocking: call off the main thread. */
object CheckProbes {
    /**
     * HEAD https://<host><path> through the core's local HTTP port: the same way out as every app's traffic, also
     * when our own app is outside the tunnel (Android per-app list). CONNECT and TLS are done by hand, so the
     * port's login never becomes a process-wide setting. The time is one request on the open connection (best of
     * two): one round trip through the server, as the ping numbers.
     */
    @OptIn(ExperimentalEncodingApi::class)
    fun tunnel(
        port: Int, login: ProxyCredentials?, timeoutMs: Int = ConnectionCheck.TIMEOUT_MS,
        host: String = ConnectionCheck.HOST, path: String = ConnectionCheck.PATH,
        tls: SSLSocketFactory = SSLSocketFactory.getDefault() as SSLSocketFactory,
    ): TunnelProbe = try {
        Socket().use { raw ->
            raw.connect(InetSocketAddress(InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1)), port), 2000)
            raw.soTimeout = timeoutMs
            val auth = login?.let { "Proxy-Authorization: Basic ${Base64.encode("${it.user}:${it.pass}".toByteArray())}\r\n" }.orEmpty()
            raw.getOutputStream().apply { write("CONNECT $host:443 HTTP/1.1\r\nHost: $host:443\r\n$auth\r\n".toByteArray()); flush() }
            val opened = readStatus(raw.getInputStream())
            if (opened != 200) return TunnelProbe.Failed("local proxy answered $opened")
            (tls.createSocket(raw, host, 443, true) as SSLSocket).use { s ->
                s.sslParameters = s.sslParameters.apply { endpointIdentificationAlgorithm = "HTTPS" }
                s.startHandshake() // opens the way through the server; not counted
                var best = Int.MAX_VALUE
                repeat(2) {
                    val t0 = System.nanoTime()
                    s.outputStream.apply { write("HEAD $path HTTP/1.1\r\nHost: $host\r\nConnection: keep-alive\r\n\r\n".toByteArray()); flush() }
                    val code = readStatus(s.inputStream)
                    val ms = ((System.nanoTime() - t0) / 1_000_000).toInt().coerceAtLeast(1)
                    if (code != 204) return TunnelProbe.Http(code, ms)
                    best = minOf(best, ms)
                }
                TunnelProbe.Http(204, best)
            }
        }
    } catch (e: SocketTimeoutException) {
        TunnelProbe.TimedOut
    } catch (e: IOException) {
        TunnelProbe.Failed(e.toString())
    }

    /**
     * POST [json] to the https [url] through the core's local HTTP port and no other way: with the core gone the
     * port is closed and nothing leaves. No redirect is followed, no retry. The HTTP status, 0 = no answer.
     */
    @OptIn(ExperimentalEncodingApi::class)
    fun post(
        port: Int, login: ProxyCredentials?, url: String, headers: Map<String, String>, json: String,
        timeoutMs: Int = 15_000, tls: SSLSocketFactory = SSLSocketFactory.getDefault() as SSLSocketFactory,
    ): Int = try {
        val u = URI(url)
        require(u.scheme == "https") { "https only" }
        val at = if (u.port == -1) 443 else u.port
        Socket().use { raw ->
            raw.connect(InetSocketAddress(InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1)), port), 2000)
            raw.soTimeout = timeoutMs
            val auth = login?.let { "Proxy-Authorization: Basic ${Base64.encode("${it.user}:${it.pass}".toByteArray())}\r\n" }.orEmpty()
            raw.getOutputStream().apply { write("CONNECT ${u.host}:$at HTTP/1.1\r\nHost: ${u.host}:$at\r\n$auth\r\n".toByteArray()); flush() }
            if (readStatus(raw.getInputStream()) != 200) return 0
            (tls.createSocket(raw, u.host, at, true) as SSLSocket).use { s ->
                s.sslParameters = s.sslParameters.apply { endpointIdentificationAlgorithm = "HTTPS" }
                val body = json.encodeToByteArray()
                val head = "POST ${u.rawPath.ifEmpty { "/" }} HTTP/1.1\r\nHost: ${u.host}\r\n" +
                    headers.entries.joinToString("") { "${it.key}: ${it.value}\r\n" } +
                    "Content-Type: application/json; charset=utf-8\r\nContent-Length: ${body.size}\r\nConnection: close\r\n\r\n"
                s.outputStream.apply { write(head.toByteArray()); write(body); flush() }
                readStatus(s.inputStream)
            }
        }
    } catch (e: IOException) {
        0
    }

    /**
     * The country the tunnel comes out in ([ExitCountry]): GET through the core's local HTTP port ([port] != null)
     * or from this process through the tunnel adapter. null = no answer in time or no country in it.
     */
    @OptIn(ExperimentalEncodingApi::class)
    fun exitCountry(
        port: Int?, login: ProxyCredentials?, host: String = ExitCountry.HOST, timeoutMs: Int = ExitCountry.TIMEOUT_MS,
        tls: SSLSocketFactory = SSLSocketFactory.getDefault() as SSLSocketFactory,
    ): String? = try {
        if (port == null) {
            val c = URL("https://$host${ExitCountry.PATH}").openConnection() as HttpURLConnection
            c.connectTimeout = timeoutMs
            c.readTimeout = timeoutMs
            c.useCaches = false
            c.instanceFollowRedirects = false
            if (c.responseCode != 200) null else c.inputStream.use { ExitCountry.parse(readSome(it)) }
        } else Socket().use { raw ->
            raw.connect(InetSocketAddress(InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1)), port), 2000)
            raw.soTimeout = timeoutMs
            val auth = login?.let { "Proxy-Authorization: Basic ${Base64.encode("${it.user}:${it.pass}".toByteArray())}\r\n" }.orEmpty()
            raw.getOutputStream().apply { write("CONNECT $host:443 HTTP/1.1\r\nHost: $host:443\r\n$auth\r\n".toByteArray()); flush() }
            if (readStatus(raw.getInputStream()) != 200) return null
            (tls.createSocket(raw, host, 443, true) as SSLSocket).use { s ->
                s.sslParameters = s.sslParameters.apply { endpointIdentificationAlgorithm = "HTTPS" }
                s.startHandshake()
                s.outputStream.apply { write("GET ${ExitCountry.PATH} HTTP/1.1\r\nHost: $host\r\nConnection: close\r\n\r\n".toByteArray()); flush() }
                // head and body together: the wanted line is plain text in either
                ExitCountry.parse(readSome(s.inputStream))
            }
        }
    } catch (e: IOException) {
        null
    }

    /** At most the first 4 KB of [input] as text. */
    private fun readSome(input: InputStream): String {
        val buf = ByteArray(4096)
        var n = 0
        while (n < buf.size) {
            val got = try { input.read(buf, n, buf.size - n) } catch (e: IOException) { if (n > 0) -1 else throw e }
            if (got < 0) break
            n += got
        }
        return String(buf, 0, n, Charsets.ISO_8859_1)
    }

    /** The same request without a local proxy port: from this process, through the tunnel adapter like any app. */
    fun plain(timeoutMs: Int = ConnectionCheck.TIMEOUT_MS): TunnelProbe = try {
        fun once(): Pair<Int, Int> {
            val c = URL("https://${ConnectionCheck.HOST}${ConnectionCheck.PATH}").openConnection() as HttpURLConnection
            c.requestMethod = "HEAD"
            c.connectTimeout = timeoutMs
            c.readTimeout = timeoutMs
            c.useCaches = false
            c.instanceFollowRedirects = false
            val t0 = System.nanoTime()
            val code = c.responseCode
            return code to ((System.nanoTime() - t0) / 1_000_000).toInt().coerceAtLeast(1)
        }
        val first = once() // opens the connection (kept alive for the next request)
        if (first.first != 204) TunnelProbe.Http(first.first, first.second) else once().let { TunnelProbe.Http(it.first, minOf(it.second, first.second)) }
    } catch (e: SocketTimeoutException) {
        TunnelProbe.TimedOut
    } catch (e: IOException) {
        TunnelProbe.Failed(e.toString())
    }

    /**
     * Is there internet outside the tunnel: TCP connects to [targets] port 443, all at once; the first that opens
     * says yes. [open] gives a new unconnected socket that leaves outside the tunnel (Windows: bound to the
     * physical adapter's address; Android: bound to the physical network).
     */
    fun direct(
        open: () -> Socket, timeoutMs: Int = 3000, targets: List<String> = ConnectionCheck.DIRECT_TARGETS, port: Int = 443,
    ): DirectNet {
        val answers = LinkedBlockingQueue<Boolean>()
        targets.forEach { ip ->
            Thread({
                answers.put(runCatching { open().use { it.connect(InetSocketAddress(InetAddress.getByName(ip), port), timeoutMs) } }.isSuccess)
            }, "check-direct").apply { isDaemon = true }.start()
        }
        repeat(targets.size) {
            if (answers.poll(timeoutMs + 1000L, TimeUnit.MILLISECONDS) ?: return DirectNet.OFFLINE) return DirectNet.ONLINE
        }
        return DirectNet.OFFLINE
    }

    /** Reads an HTTP answer head (a HEAD / CONNECT answer has no body) and returns its status code. */
    private fun readStatus(input: InputStream): Int {
        val head = StringBuilder()
        while (!head.endsWith("\r\n\r\n")) {
            val b = input.read()
            if (b < 0) throw IOException("connection closed" + if (head.isEmpty()) "" else " inside the answer")
            head.append(b.toChar())
            if (head.length > 16_384) throw IOException("answer head too long")
        }
        return head.substring(0, head.indexOf("\r\n")).split(' ').getOrNull(1)?.toIntOrNull()
            ?: throw IOException("not an HTTP answer")
    }
}
