package com.anika.vpn.android.vpn

import android.content.Intent
import android.net.VpnService
import android.os.Bundle
import android.os.Handler
import android.os.HandlerThread
import android.os.IBinder
import android.os.Message
import android.os.Messenger
import android.util.Log
import anikacore.Anikacore
import anikacore.Protector

/**
 * Ping worker: four classes = four processes :ping0..3, each with a core
 * of its own, so a ping never touches the tunnel's process. A VpnService only to protect its sockets: they leave
 * outside our tunnel (never establishes an interface). The UI process binds it (AndroidPingEngine) and sends one
 * batch of servers over a Messenger (all measured at once in one core); the reply carries the lines or the error.
 */
open class PingService : VpnService() {
    private lateinit var thread: HandlerThread
    private lateinit var messenger: Messenger
    private var protectWarned = false

    override fun onCreate() {
        super.onCreate()
        Anikacore.setProtector(object : Protector {
            override fun protect(fd: Long): Boolean {
                // false only when another app is the VPN app now: then there is no tunnel of ours to avoid
                if (!this@PingService.protect(fd.toInt()) && !protectWarned) {
                    protectWarned = true
                    Log.w(TAG, "protect failed (another VPN app is prepared?)")
                }
                return true
            }
        })
        thread = HandlerThread("ping").apply { start() }
        messenger = Messenger(Handler(thread.looper) { msg -> handle(msg); true })
    }

    override fun onBind(intent: Intent?): IBinder = messenger.binder

    override fun onDestroy() {
        thread.quitSafely()
        super.onDestroy()
    }

    /** One batch, on the worker thread. */
    private fun handle(msg: Message) {
        val reply = msg.replyTo ?: return
        val data = msg.data
        val out = Bundle()
        try {
            data.getString(DNS)?.takeIf { it.isNotEmpty() }?.let { Anikacore.setSystemDNS(it) }
            // the whole batch at once in one core: "<tag> <ms> [reason]" lines
            out.putString(LINES, Anikacore.pingBatch(data.getString(CONFIG).orEmpty(), data.getString(URL).orEmpty(), data.getInt(TIMEOUT).toLong()))
        } catch (e: Throwable) {
            out.putString(ERROR, e.message ?: e.javaClass.simpleName)
        }
        try {
            reply.send(Message.obtain(null, MSG_RESULT, msg.arg1, 0).apply { this.data = out })
        } catch (e: Throwable) {
            Log.w(TAG, "reply: ${e.message}")
        }
    }

    companion object {
        private const val TAG = "AnikaPing"
        const val MSG_PING = 1
        const val MSG_RESULT = 2
        const val CONFIG = "config"
        const val URL = "url"
        const val TIMEOUT = "timeout"
        const val DNS = "dns"
        const val LINES = "lines"
        const val ERROR = "error"
    }
}

class PingService0 : PingService()
class PingService1 : PingService()
class PingService2 : PingService()
class PingService3 : PingService()
