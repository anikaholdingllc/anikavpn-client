package com.anika.vpn.logs

/**
 * The app's own log: what the VPN layer and the UI did, in a small file the Logs screen
 * shows next to the core's log. Each process sets its own [sink] (jvmSharedMain LogFile). Never log a
 * subscription link, a key or the HWID; addresses are masked again when shown or exported (LogSanitizer).
 */
object AppLog {
    /** (level "Info" / "Warning" / "Error", tag, text). */
    @Volatile var sink: ((String, String, String) -> Unit)? = null

    fun i(tag: String, text: String) = sink?.invoke("Info", tag, text) ?: Unit

    fun w(tag: String, text: String) = sink?.invoke("Warning", tag, text) ?: Unit

    fun e(tag: String, text: String) = sink?.invoke("Error", tag, text) ?: Unit
}
