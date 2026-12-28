package com.anika.vpn.logs

/**
 * Hides what must not leave the device in a log line: links, e-mails, UUIDs, IP addresses,
 * host names, long keys / ids. Applied to every line the Logs screen shows, copies or exports. What stays readable:
 * loopback and our tunnel addresses, file names, code names (packages, Go modules).
 */
object LogSanitizer {
    const val URL = "[url]"
    const val EMAIL = "[email]"
    const val UUID = "[uuid]"
    const val IP4 = "x.x.x.x"
    const val IP6 = "[ipv6]"
    const val DOMAIN = "[domain]"
    const val KEY = "[key]"
    const val HIDDEN = "[hidden]"

    internal val url = Regex("""\b[a-zA-Z][a-zA-Z0-9+.-]{1,15}://[^\s"'<>\])]+""")
    internal val email = Regex("""[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+""")
    internal val uuid = Regex("""\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b""")
    internal val ip6Bracket = Regex("""\[[0-9a-fA-F:.]*:[0-9a-fA-F:.%\w]*]""")
    internal val ip4 = Regex("""(?<![\d.])\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}(?![\d\w]|\.\d)""")
    // with "::", or 5 groups and more: a time like 17:06:25 is not an address
    internal val ip6Short = Regex("""(?<![\w:.])(?:[0-9a-fA-F]{1,4}(?::[0-9a-fA-F]{1,4}){0,6})?::(?:[0-9a-fA-F]{1,4}(?::[0-9a-fA-F]{1,4}){0,6})?(?![\w:])""")
    internal val ip6Full = Regex("""(?<![\w:.])(?:[0-9a-fA-F]{1,4}:){4,7}[0-9a-fA-F]{1,4}(?![\w:])""")
    // the last part in small or in capital letters only (or a well-known ending, or "xn--...", or not Latin), and
    // nothing dotted after it: java.net.SocketException is not a host
    internal val domain = Regex(
        """(?<![\p{L}\p{N}_.@-])(?:[\p{L}\p{N}](?:[\p{L}\p{N}-]{0,61}[\p{L}\p{N}])?\.)+""" +
            """(?:[a-z]{2,24}|[A-Z]{2,24}|(?i:com|net|org|info|app|xn--[a-z0-9-]{2,59})|[\p{L}&&[^A-Za-z]]{2,24})""" +
            """(?![\p{L}\p{N}_-]|\.[\p{L}\p{N}])""",
    )
    internal val token = Regex("""(?<![A-Za-z0-9_-])[A-Za-z0-9_-]{20,}(?![A-Za-z0-9_-])""")

    internal val KEEP_IP4 = Regex("""127\.\d+\.\d+\.\d+|0\.0\.0\.0|198\.18\.0\.[12]""")
    private val FILE_ENDS = setOf("log", "json", "dll", "exe", "txt", "dat", "db", "tmp", "apk", "aar", "xml", "kt", "go", "ps", "pb")
    private val CODE_STARTS = listOf("com.anika.", "java.", "javax.", "kotlin.", "kotlinx.", "android.", "androidx.", "github.com", "golang.org", "google.golang.org")

    /** [secrets] = exact texts to hide first (the HWID, a subscription link). */
    fun mask(line: String, secrets: List<String> = emptyList()): String {
        var s = line
        for (secret in secrets) if (secret.length >= 6) s = s.replace(secret, HIDDEN)
        s = url.replace(s, URL)
        s = email.replace(s, EMAIL)
        s = uuid.replace(s, UUID)
        s = ip6Bracket.replace(s, IP6)
        s = ip4.replace(s) { m -> if (KEEP_IP4.matches(m.value)) m.value else IP4 }
        s = ip6Short.replace(s) { m -> if (m.value.length < 3) m.value else IP6 }
        s = ip6Full.replace(s, IP6)
        s = domain.replace(s) { m -> if (isCodeName(m.value)) m.value else DOMAIN }
        s = token.replace(s) { m -> if (m.value.any(Char::isDigit) && m.value.any(Char::isLetter)) KEY else m.value }
        return s
    }

    /** A file name or a code name (package, Go module) that looks like a host name: stays readable. */
    internal fun isCodeName(v: String) =
        isFileName(v) || CODE_STARTS.any { v.startsWith(it) || "$v.".startsWith(it) }

    internal fun isFileName(v: String) = v.substringAfterLast('.').lowercase() in FILE_ENDS
}
