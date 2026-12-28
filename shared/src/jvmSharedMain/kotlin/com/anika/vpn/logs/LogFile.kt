package com.anika.vpn.logs

import com.anika.vpn.AppInfo
import java.io.File
import java.io.RandomAccessFile
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * A log file of the app: lines in the core's format ("2026/11/20 17:06:25.370672 [Warning] core: ..."), so both
 * logs sort together by time. One older part is kept (<name>.1.<ext>).
 */
class LogFile(private val file: File, private val maxBytes: Long = APP_MAX) {
    private val stamp = SimpleDateFormat("yyyy/MM/dd HH:mm:ss.SSS", Locale.US)

    @Synchronized
    fun write(level: String, tag: String, text: String) {
        runCatching {
            if (file.length() > maxBytes) rotate(file)
            // "anikavpn/<tag>:" - the core's own lines start with its packages ("app/dispatcher:", "proxy/vless:")
            file.appendText("${stamp.format(Date())}000 [$level] ${AppInfo.SCHEME}/$tag: ${text.replace('\n', ' ').replace('\r', ' ')}\n")
        }
    }

    companion object {
        const val APP_MAX = 256L * 1024
        /** The core's log at level info grows with every connection: cut at this size. */
        const val CORE_MAX = 8L * 1024 * 1024

        /** This process writes AppLog into [file] from now on. */
        fun attach(file: File) {
            file.parentFile?.mkdirs()
            AppLog.sink = LogFile(file)::write
        }

        fun older(file: File) = File(file.parentFile, "${file.nameWithoutExtension}.1.${file.extension}")

        /** [file] becomes the older part and starts empty. Only while nobody else has the file open. */
        fun rotate(file: File) {
            if (!file.exists()) return
            val old = older(file)
            old.delete()
            if (!file.renameTo(old)) cut(file)
        }

        /**
         * Call now and then while the core runs. The core keeps the file open in append mode, so the file is not
         * renamed (on Android the core would go on writing into the renamed file): copied, then cut in place.
         */
        fun trim(file: File, maxBytes: Long = CORE_MAX) {
            if (file.length() > maxBytes) cut(file)
        }

        private fun cut(file: File) {
            runCatching { file.copyTo(older(file), overwrite = true) }
            runCatching { RandomAccessFile(file, "rw").use { it.setLength(0) } }
        }
    }
}
