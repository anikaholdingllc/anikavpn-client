package com.anika.vpn.vpn

/** Traffic of the tunnel that is up: bytes since it started (same start as the timer on Home) and bytes per second now. */
data class Traffic(val up: Long, val down: Long, val upSpeed: Long, val downSpeed: Long)

/**
 * Turns the core's counters (wrapper call Traffic: "<uplink> <downlink>", read about once a second) into [Traffic].
 * The counters start from 0 with the core, so a restart or server switch starts the numbers again, as the timer does.
 */
class TrafficMeter {
    private var lastUp = -1L
    private var lastDown = 0L
    private var lastAt = 0L

    fun reset() {
        lastUp = -1
    }

    /** null = no numbers in [counters] (the core is not running, or is starting / stopping right now). */
    fun sample(counters: String, nowMs: Long): Traffic? {
        val parts = counters.trim().split(' ')
        val up = parts.getOrNull(0)?.toLongOrNull() ?: return null
        val down = parts.getOrNull(1)?.toLongOrNull() ?: return null
        val ms = nowMs - lastAt
        // first sample, a new core (counters went back) or a clock jump: no speed yet
        val known = lastUp >= 0 && up >= lastUp && down >= lastDown && ms in 200..10_000
        val result = Traffic(up, down, if (known) (up - lastUp) * 1000 / ms else 0, if (known) (down - lastDown) * 1000 / ms else 0)
        lastUp = up
        lastDown = down
        lastAt = nowMs
        return result
    }
}

/**
 * Turns the core's per-outbound counters (wrapper call TrafficByOutbound: lines "<uplink> <downlink> <tag>") into
 * the bytes that are new since the last sample on the chosen outbounds. [reset] at every core start.
 */
class OutboundMeter {
    private var last = emptyMap<String, Long>()

    fun reset() {
        last = emptyMap()
    }

    /** Bytes (both directions) carried since the last sample by the outbounds whose tag is in [counted]. */
    fun sample(lines: String, counted: Set<String>): Long {
        val now = HashMap<String, Long>()
        for (line in lines.lineSequence()) {
            val parts = line.trimEnd('\r').split(' ', limit = 3)
            if (parts.size < 3 || parts[2].isEmpty()) continue
            val up = parts[0].toLongOrNull() ?: continue
            val down = parts[1].toLongOrNull() ?: continue
            if (up < 0 || down < 0) continue
            now[parts[2]] = up + down
        }
        // no numbers (the core is not running or is busy): keep the last ones, nothing new
        if (now.isEmpty()) return 0
        var fresh = 0L
        for ((tag, total) in now) {
            if (tag !in counted) continue
            val before = last[tag] ?: 0
            // a counter that went back = a new core we were not told about: all of it is new
            fresh += if (total >= before) total - before else total
        }
        last = now
        return fresh
    }
}

/** The unit words of [bytesText] in the language on screen (ru / uk: "ГБ", fr: "Go"); [LATIN] where none is given. */
class ByteUnits(val b: String, val kb: String, val mb: String, val gb: String) {
    companion object {
        val LATIN = ByteUnits("B", "KB", "MB", "GB")
    }
}

/** "0 B", "532 KB", "12.4 MB", "1.25 GB" (1024-based, as the subscription card). */
fun bytesText(bytes: Long, u: ByteUnits = ByteUnits.LATIN): String {
    val b = bytes.coerceAtLeast(0)
    fun fixed(value: Long, unit: Long, digits: Int): String {
        var scale = 1L
        repeat(digits) { scale *= 10 }
        val n = (value * scale + unit / 2) / unit
        return if (digits == 0) "$n" else "${n / scale}.${(n % scale).toString().padStart(digits, '0')}"
    }
    return when {
        b < 1024 -> "$b ${u.b}"
        b < 1024 * 1024 -> "${fixed(b, 1024, 0)} ${u.kb}"
        b < 1024L * 1024 * 1024 -> "${fixed(b, 1024 * 1024, 1)} ${u.mb}"
        else -> "${fixed(b, 1024L * 1024 * 1024, 2)} ${u.gb}"
    }
}
