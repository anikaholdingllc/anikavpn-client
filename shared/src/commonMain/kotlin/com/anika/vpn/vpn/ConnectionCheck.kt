package com.anika.vpn.vpn

/**
 * Answer of the Home "Check" button: a request through the live tunnel and,
 * when it fails, a look at the network outside the tunnel, so "no internet" and "the server does not answer"
 * are told apart.
 */
sealed interface CheckResult {
    /** The tunnel works; [ms] = one round trip through the server (as the ping numbers). */
    data class Ok(val ms: Int) : CheckResult

    /** The network wants a sign-in page first (hotel / cafe Wi-Fi). */
    data object CaptivePortal : CheckResult

    /** The device itself has no internet: the server is not to blame. */
    data object NoInternet : CheckResult

    /** The internet works, the server refuses or drops the connection. */
    data object ServerUnreachable : CheckResult

    /** The internet works, the server did not answer in time. */
    data object Timeout : CheckResult
}

/** What the request through the tunnel gave. */
sealed interface TunnelProbe {
    data class Http(val code: Int, val ms: Int) : TunnelProbe
    data object TimedOut : TunnelProbe
    data class Failed(val reason: String) : TunnelProbe
}

/** The network outside the tunnel. */
enum class DirectNet { ONLINE, CAPTIVE, OFFLINE }

object ConnectionCheck {
    /** HTTPS, an empty answer with code 204. */
    const val HOST = "www.gstatic.com"
    const val PATH = "/generate_204"
    const val TIMEOUT_MS = 5000

    /**
     * Well-known addresses for "is there internet at all" (TCP 443, by IP: with the tunnel up names cannot be
     * resolved outside it). Several owners and countries: one blocked or down address changes nothing.
     */
    val DIRECT_TARGETS = listOf("9.9.9.9", "1.1.1.1", "8.8.8.8", "94.140.14.14", "208.67.222.222")

    /** The tunnel is up, the internet works, the server lets nothing through. */
    fun serverSilent(r: CheckResult): Boolean = r == CheckResult.ServerUnreachable || r == CheckResult.Timeout

    /** A tunnel that just came up gets this long before the check the app runs by itself. */
    const val SETTLE_MS = 1500L

    /** A silent server is asked once more after this long: a tunnel may need a moment on a slow network. */
    const val AGAIN_MS = 3000L

    /** The window is shown again: an answer older than this is asked anew. */
    const val FRESH_MS = 60_000L

    /**
     * The check the app runs by itself for a tunnel nobody else watches: "connected" alone says only that the
     * local side is up. One more try when the server is silent; null = the tunnel changed meanwhile ([still]).
     */
    suspend fun verify(check: suspend () -> CheckResult, wait: suspend (Long) -> Unit, still: () -> Boolean): CheckResult? {
        if (!still()) return null
        var r = check()
        if (!still()) return null
        if (serverSilent(r)) {
            wait(AGAIN_MS)
            if (!still()) return null
            r = check()
            if (!still()) return null
        }
        return r
    }

    /** [direct] runs only when the tunnel request failed. */
    inline fun classify(tunnel: TunnelProbe, direct: () -> DirectNet): CheckResult = when (tunnel) {
        is TunnelProbe.Http -> if (tunnel.code == 204) CheckResult.Ok(tunnel.ms) else CheckResult.CaptivePortal
        else -> when (direct()) {
            DirectNet.OFFLINE -> CheckResult.NoInternet
            DirectNet.CAPTIVE -> CheckResult.CaptivePortal
            DirectNet.ONLINE -> if (tunnel is TunnelProbe.TimedOut) CheckResult.Timeout else CheckResult.ServerUnreachable
        }
    }

    /** One word for IPC and the log: "ok 85", "captive", "offline", "unreachable", "timeout". */
    fun encode(r: CheckResult): String = when (r) {
        is CheckResult.Ok -> "ok ${r.ms}"
        CheckResult.CaptivePortal -> "captive"
        CheckResult.NoInternet -> "offline"
        CheckResult.ServerUnreachable -> "unreachable"
        CheckResult.Timeout -> "timeout"
    }

    fun decode(text: String): CheckResult? {
        val p = text.trim().split(' ')
        return when (p[0]) {
            "ok" -> CheckResult.Ok(p.getOrNull(1)?.toIntOrNull() ?: return null)
            "captive" -> CheckResult.CaptivePortal
            "offline" -> CheckResult.NoInternet
            "unreachable" -> CheckResult.ServerUnreachable
            "timeout" -> CheckResult.Timeout
            else -> null
        }
    }
}
