package com.anika.vpn.android.vpn

import android.util.Log
import com.anika.vpn.logs.AppLog

/** Service logs go to logcat (adb) and to the app's log file of this process (the Logs screen reads the files). */
internal object VLog {
    /** Short name of this process in the log lines: "ui", "vpn", "guard" (set by AnikaApplication). */
    @Volatile var process = "ui"

    fun i(tag: String, text: String) {
        Log.i(tag, text)
        AppLog.i(process, text)
    }

    fun e(tag: String, text: String) {
        Log.e(tag, text)
        AppLog.e(process, text)
    }
}
