package com.anika.vpn.logs

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File
import java.io.RandomAccessFile
import java.text.SimpleDateFormat
import java.util.Locale
import java.util.TimeZone

/**
 * Reads the log files in [dir] (the app's `vpn` folder): core.log + core.1.log (the core, tunnel now / before) and
 * app*.log (our own lines, one file per process on Android). Only the end of each file is read ([TAIL_BYTES]).
 * [deliver] = the platform's way to hand a text file to the user (file name, text, window title).
 */
class FileLogStore(
    private val dir: File,
    private val secrets: () -> List<String>,
    /** true = the core stamps its lines in UTC (Android): they are moved to the device's time, as our own lines. */
    private val coreUtc: Boolean = false,
    /** The platform's "write to support": file name, text, the letter, window title. null = no such way here. */
    private val mail: (suspend (String, String, SupportMail, String) -> ExportResult)? = null,
    private val deliver: suspend (String, String, String) -> ExportResult,
) : LogStore {
    private var cacheKey = ""
    private var cache = emptyList<LogLine>()

    private fun files(): List<File> = dir.listFiles { f ->
        f.isFile && f.name.endsWith(".log") && (f.name.startsWith("core") || f.name.startsWith("app"))
    }?.sortedBy { it.name }.orEmpty() // "x.1.log" before "x.log": the older part first

    override suspend fun read(): List<LogLine> = withContext(Dispatchers.IO) {
        val files = files()
        val key = files.joinToString("|") { "${it.name}:${it.length()}:${it.lastModified()}" }
        synchronized(this@FileLogStore) { if (key == cacheKey) return@withContext cache }
        val parts = files.map { if (it.name.startsWith("core")) LogSource.CORE to tail(it).let { l -> if (coreUtc) toLocal(l) else l } else LogSource.APP to tail(it) }
        Logs.merge(parts, secrets()).also { synchronized(this@FileLogStore) { cache = it; cacheKey = key } }
    }

    override suspend fun export(text: String, title: String): ExportResult = deliver(EXPORT_NAME, text, title)

    override suspend fun support(text: String, mail: SupportMail, title: String): ExportResult =
        this.mail?.invoke(EXPORT_NAME, text, mail, title) ?: ExportResult.FAILED

    /** Older parts go; live files are cut in place (the core keeps its file open in append mode). */
    override suspend fun clear() = withContext(Dispatchers.IO) {
        files().forEach { f ->
            if (f.name.endsWith(".1.log")) f.delete() else runCatching { RandomAccessFile(f, "rw").use { it.setLength(0) } }
        }
        synchronized(this@FileLogStore) { cacheKey = "" }
    }

    /** "2026/11/20 15:30:15.323972 ..." in UTC -> the same moment in the device's time zone. */
    private fun toLocal(lines: List<String>): List<String> {
        val utc = SimpleDateFormat(STAMP, Locale.US).apply { timeZone = TimeZone.getTimeZone("UTC") }
        val local = SimpleDateFormat(STAMP, Locale.US)
        return lines.map { line ->
            if (line.length < STAMP.length || !line[0].isDigit()) return@map line
            val at = runCatching { utc.parse(line.substring(0, STAMP.length)) }.getOrNull() ?: return@map line
            local.format(at) + line.substring(STAMP.length)
        }
    }

    private fun tail(file: File): List<String> = runCatching {
        RandomAccessFile(file, "r").use { f ->
            val size = f.length()
            val from = (size - TAIL_BYTES).coerceAtLeast(0)
            f.seek(from)
            val bytes = ByteArray((size - from).toInt())
            f.readFully(bytes)
            val lines = bytes.decodeToString().lines()
            if (from > 0) lines.drop(1) else lines // the first line is cut somewhere in the middle
        }
    }.getOrDefault(emptyList())

    companion object {
        const val TAIL_BYTES = 256L * 1024
        private const val STAMP = "yyyy/MM/dd HH:mm:ss"
        val EXPORT_NAME = "${com.anika.vpn.AppInfo.SCHEME}-logs.txt"
    }
}
