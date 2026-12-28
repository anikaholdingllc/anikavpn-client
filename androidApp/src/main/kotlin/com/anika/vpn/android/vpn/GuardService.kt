package com.anika.vpn.android.vpn

import android.app.Service
import android.content.Intent
import android.net.VpnService
import android.os.Binder
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.Parcel
import android.os.SystemClock
import android.util.Log
import androidx.core.content.ContextCompat
import com.anika.vpn.domain.ConnectionState

/**
 * The guard: a tiny process `:guard` that watches the `:vpn` process. Android does not
 * restart a dead VPN process, so when it dies while the user wants the tunnel (active
 * mark set) the guard starts the service again; the service restores the saved session.
 * The VPN service binds here and hands over a binder; its death = the process is gone.
 */
class GuardService : Service() {
    private val main = Handler(Looper.getMainLooper())

    private val binder = object : Binder() {
        override fun onTransact(code: Int, data: Parcel, reply: Parcel?, flags: Int): Boolean {
            if (code != WATCH) return super.onTransact(code, data, reply, flags)
            val t = data.readStrongBinder() ?: return true
            main.post { watch(t) }
            return true
        }
    }

    override fun onBind(intent: Intent?): IBinder = binder

    private fun watch(t: IBinder) {
        if (t == token) return
        token = t
        try {
            t.linkToDeath({ main.post { if (token == t) { token = null; onVpnDied() } } }, 0)
        } catch (_: Throwable) { // already dead
            token = null
            onVpnDied()
        }
    }

    private fun onVpnDied() {
        val ctx = applicationContext
        if (!VpnIpc.activeThisBoot(ctx)) return // the user disconnected: an idle process may die freely
        fun giveUp(state: ConnectionState, why: String) {
            VLog.e(TAG,"guard: VPN process died, not restarted: $why")
            VpnIpc.clearActive(ctx)
            ctx.sendBroadcast(VpnIpc.stateIntent(ctx, state), VpnIpc.permission(ctx))
            VpnTileService.refresh(ctx)
            Alerts.autoFailed(ctx, why) // the tunnel was on and is off now; the window may be closed
        }
        if (VpnService.prepare(ctx) != null) return giveUp(ConnectionState.Disconnected, "VPN permission is gone")
        val now = SystemClock.elapsedRealtime()
        restarts.removeAll { now - it > WINDOW_MS }
        if (restarts.size >= MAX_RESTARTS) return giveUp(ConnectionState.Error("VPN stopped unexpectedly"), "crash loop")
        restarts += now
        VLog.i(TAG,"guard: VPN process died, restarting (${restarts.size} of $MAX_RESTARTS)")
        ctx.sendBroadcast(VpnIpc.stateIntent(ctx, ConnectionState.Connecting), VpnIpc.permission(ctx))
        try {
            ContextCompat.startForegroundService(ctx, Intent(ctx, AnikaVpnService::class.java).setAction(VpnIpc.ACTION_RESTORE))
        } catch (e: Throwable) {
            giveUp(ConnectionState.Error("VPN stopped unexpectedly"), "start refused: ${e.message}")
        }
    }

    companion object {
        /** Binder call code: the parcel carries the binder to watch. */
        const val WATCH = IBinder.FIRST_CALL_TRANSACTION

        private const val TAG = "AnikaVpn"
        private const val MAX_RESTARTS = 3
        private const val WINDOW_MS = 60_000L
        private val restarts = ArrayList<Long>()

        /**
         * The binder being watched (main thread). Per process, not per service object: this service is
         * destroyed and created again with every unbind / bind while the VPN process and its binder stay.
         */
        private var token: IBinder? = null
    }
}
