package com.anika.vpn.logs

enum class LogSource { APP, CORE }

enum class LogLevel { DEBUG, INFO, WARNING, ERROR }

/** One line of the Logs screen. [text] is already masked (LogSanitizer). [stamp] = "2026/11/20 17:06:25.370672". */
data class LogLine(val source: LogSource, val level: LogLevel, val stamp: String, val text: String) {
    /** "17:06:25" */
    val time: String get() = stamp.substringAfter(' ').substringBefore('.')

    fun exportText(): String = "$stamp [${level.name.lowercase().replaceFirstChar(Char::uppercase)}] $text"
}

/** SAVED = written to a file the user chose (Windows); SHARED = handed to the system's share sheet (Android). */
enum class ExportResult { SAVED, SHARED, CANCELLED, FAILED }

/** The letter to support: all three are shown to the user in the mail app before anything is sent. */
data class SupportMail(val to: String, val subject: String, val body: String)

/** The log files of the app as the UI sees them (jvmSharedMain FileLogStore). */
interface LogStore {
    /** App log + core log of all processes, masked, by time, oldest first. */
    suspend fun read(): List<LogLine>

    /** Gives [text] to the user as a file (Android: the share sheet; Windows: a "save as" window titled [title]). */
    suspend fun export(text: String, title: String): ExportResult

    suspend fun clear()

    /**
     * "Write to support": [text] as a file plus a letter to [mail] that the user sends by hand. Android: the mail
     * app opens with the file attached; Windows: a "save as" window titled [title], then the letter opens and the
     * user attaches the saved file. The app itself sends nothing.
     */
    suspend fun support(text: String, mail: SupportMail, title: String): ExportResult = ExportResult.FAILED
}

object NoLogStore : LogStore {
    override suspend fun read() = emptyList<LogLine>()
    override suspend fun export(text: String, title: String) = ExportResult.FAILED
    override suspend fun clear() {}
}

object Logs {
    private val head = Regex("""^(\d{4}/\d\d/\d\d \d\d:\d\d:\d\d(?:\.\d+)?) \[(\w+)] ?""")
    private val started = Regex("""core: Xray \S+ started""")

    /**
     * Lines of several files -> one list by time. The core's format is "<date> <time.micros> [Level] text"; our
     * app log writes the same. A line without that head belongs to the line before it.
     */
    fun merge(parts: List<Pair<LogSource, List<String>>>, secrets: List<String> = emptyList()): List<LogLine> {
        val all = ArrayList<LogLine>()
        for ((source, lines) in parts) {
            var stamp = ""
            var level = LogLevel.INFO
            for (raw in lines) {
                if (raw.isBlank()) continue
                val m = head.find(raw)
                if (m != null) {
                    stamp = m.groupValues[1]
                    level = levelOf(m.groupValues[2])
                }
                val text = if (m != null) raw.substring(m.range.last + 1) else raw
                // the core says "started" at level warning (so it shows at every level): it is no warning
                if (m != null && source == LogSource.CORE && level == LogLevel.WARNING && started.matches(text)) level = LogLevel.INFO
                all += LogLine(source, level, stamp, LogSanitizer.mask(text, secrets))
            }
        }
        return all.sortedBy { it.stamp } // stable: lines of one file and of one moment keep their order
    }

    private fun levelOf(word: String) = when (word.lowercase()) {
        "error" -> LogLevel.ERROR
        "warning" -> LogLevel.WARNING
        "debug" -> LogLevel.DEBUG
        else -> LogLevel.INFO
    }

    /**
     * The exported file: a head with what support asks first, then the log.
     * [facts] = name -> value lines of the head; never an address, a link or the HWID.
     */
    fun exportText(appName: String, facts: List<Pair<String, String>>, lines: List<LogLine>): String = buildString {
        append("=== ").append(appName).append(" diagnostics ===\n")
        facts.forEach { (k, v) -> append(k).append(": ").append(LogSanitizer.mask(v)).append('\n') }
        append("=== Log: ").append(lines.size).append(" lines, addresses and keys hidden ===\n")
        lines.forEach { append(it.exportText()).append('\n') }
    }
}
